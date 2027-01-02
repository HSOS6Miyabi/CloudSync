//! Shared synchronous storage interface. All paths are relative to a configured
//! destination. File publication uses a complete staging object before replacement.
use anyhow::{bail,ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::{collections::{BTreeMap,HashMap},fs::{self,File},io::{Read,Seek,SeekFrom,Write},path::{Path,PathBuf},sync::{Arc,Mutex},time::Duration};
use opendal::{Operator,ErrorKind};
pub use cloudsync_base::storage_config::{Config,ResticRepositoryFormat,Stat,initialize_tls};
#[doc(hidden)] pub use cloudsync_base::storage_config::SftpHostIdentityError;
use cloudsync_base::storage_config::{DIRECT_SFTP_CONFINEMENT_HOLD,ConnectionSecurity};
#[path="webdav_transport.rs"]
mod webdav_transport;
#[doc(hidden)] pub use webdav_transport::reqwest13_builder as storage_http_builder;
#[doc(hidden)] pub use cloudsync_base::storage_path::local_path;
use cloudsync_base::storage_path::{checked_relative,MAX_DELETE_DEPTH};
#[cfg(windows)] #[doc(hidden)] pub use cloudsync_base::storage_path::{direct_local_file_id,direct_local_path_lease};
#[path="sftp_path_mapping.rs"]
mod sftp_path_mapping;
#[path="remote_full_read.rs"]
mod remote_full_read;

#[cfg(all(test,windows))]
#[path="direct_local_recycle_held.rs"]
mod direct_local_recycle_held;
/// The storage directory lies inside the workspace or its state, or the other way round.
#[doc(hidden)] #[derive(Debug)]
pub struct DestinationOverlap;
impl std::fmt::Display for DestinationOverlap{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("storage, source and state must not overlap")}
}
impl std::error::Error for DestinationOverlap{}
/// Opens the store that a `Config` names. A trait, because `Config` belongs to a
/// lower layer than `Store`.
pub trait OpenStore{
    fn open(&self)->Result<Store>;
}
impl OpenStore for Config{
    fn open(&self)->Result<Store>{open_store(self,false,true,None)}
}
/// Existing destination inspection only. The normal Store opener may create
/// a missing Local root; an authority proof must never perform that creation.
/// Keep ordinary Windows ancestor handles during the read. On Unix reobserve
/// the actual held directory identities after the read; this is not a writer
/// lease or a claim that external namespace writers are excluded.
#[doc(hidden)] pub fn inspect_existing_store<T>(config:&Config,inspect:impl FnOnce(&Store)->Result<T>)->Result<T>{
    config.validate_processor_family()?;
    if config.backend!="local"{return inspect(&config.open()?)}
    let value=if let Some(reference)=config.credentials.get("root"){
        std::env::var(reference).context("missing configured Local root")?
    }else{config.options.get("root").context("local storage requires root")?.clone()};
    let root=PathBuf::from(value);
    ensure!(root.is_absolute()&&!root.components().any(|c|matches!(c,std::path::Component::ParentDir)),"existing Local proof requires an absolute ordinary path");
    // The folder may be reached through a link, on macOS even /var is one. Resolve
    // it once as open_store does; from here on no link is followed.
    #[cfg(unix)] let root=root.canonicalize()?;
    let ancestors=root.ancestors().filter(|p|p.is_absolute()).collect::<Vec<_>>();
    ensure!(!ancestors.is_empty()&&ancestors.len()<=128,"existing Local root ancestry unavailable");
    #[cfg(windows)]
    let leases=ancestors.iter().rev().map(|p|cloudsync_base::model::ordinary_directory_lease(p)).collect::<Result<Vec<_>>>()?;
    #[cfg(unix)]
    let leases={
        use std::os::unix::fs::OpenOptionsExt;
        ancestors.iter().rev().map(|p|Ok(fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC).open(p)?)).collect::<Result<Vec<_>>>()?
    };
    #[cfg(not(any(windows,unix)))]
    anyhow::bail!("existing Local root proof unavailable on this platform");
    #[cfg(any(windows,unix))]{
        let verify=||->Result<()>{
            for (path,held) in ancestors.iter().rev().zip(&leases){
                #[cfg(windows)]
                ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(held)?==cloudsync_base::model::ordinary_directory_full_identity(path)?,"existing Local directory identity changed");
                #[cfg(unix)]{
                    use std::os::unix::fs::MetadataExt;
                    let a=held.metadata()?;let b=fs::symlink_metadata(path)?;
                    ensure!(a.is_dir()&&b.is_dir()&&a.dev()==b.dev()&&a.ino()==b.ino(),"existing Local directory identity changed");
                }
            }
            Ok(())
        };
        verify()?;
        let result=inspect(&Store::Local(root.canonicalize()?))?;
        verify()?;Ok(result)
    }
}
#[doc(hidden)] pub trait OpenDirectStore{
    fn open_direct(&self)->Result<Store>;
    fn reopen_sftp_direct(&self,previous:&Store)->Result<Store>;
}
impl OpenDirectStore for Config{
    fn open_direct(&self)->Result<Store>{open_store(self,true,true,None)}
    fn reopen_sftp_direct(&self,previous:&Store)->Result<Store>{
        ensure!(self.backend=="sftp","only SFTP supports this reconnect path");
        let Store::Sftp(previous)=previous else{bail!("SFTP reconnect requires an established SFTP binding")};
        open_store(self,true,false,Some(previous.as_ref()))
    }
}
fn open_store(config:&Config,direct:bool,report:bool,previous:Option<&Sftp>)->Result<Store>{
    config.validate_processor_family()?;
    let security=config.connection_security()?;
    if direct{config.require_ordinary_direct_admission()?;}
    if config.backend=="onedrive"{
        ensure!(!direct,"use the native onedrive command for OneDrive synchronization");
        config.destination_fingerprint()?;
        return Ok(Store::OneDrive(Arc::new(cloudsync_drives::onedrive::Drive::open(config)?)));
    }
    if config.backend=="google-drive"{
        ensure!(!direct,"use the native google-drive command for Google Drive synchronization");
        config.destination_fingerprint()?;
        return Ok(Store::GoogleDrive(Arc::new(cloudsync_drives::google_drive::Drive::open(config)?)));
    }
    // Strict lexical mapping validation precedes credential resolution and
    // connection. The mapping is saved only; ordinary SFTP stays in use.
    let mapping=sftp_path_mapping::LexicalMapping::from_options(&config.backend,&config.options,&config.credentials)?;
    initialize_tls();
    let mut options:HashMap<String,String>=config.options.iter()
        .filter(|(k,_)|!k.starts_with("transform_")&&!k.starts_with("policy_sync_")&&!cloudsync_transfer_io::connection_security::CONNECTION_SECURITY_OPTION_KEYS.contains(&k.as_str()))
        .map(|(k,v)|(k.clone(),v.clone()))
        .collect();
    for (k,v) in &config.credentials{
        if k.starts_with("transform_")||k.starts_with("policy_sync_"){continue;}
        options.insert(k.clone(),std::env::var(v).with_context(||format!("missing credential environment variable {v}"))?);
    }
    let multipart=if config.backend=="s3"{
        if options.get("region").is_some_and(|v|v.trim().is_empty()){options.remove("region");}
        // Compatible endpoints may not advertise a bucket region. SigV4
        // still needs a signing region; an explicit region takes priority.
        if let Some(endpoint)=options.get("endpoint").filter(|v|!v.is_empty()){
            let url=reqwest::Url::parse(&if endpoint.contains("://"){endpoint.clone()}else{format!("https://{endpoint}")})?;
            ensure!(matches!(url.scheme(),"http"|"https")&&url.host_str().is_some()&&url.username().is_empty()&&url.password().is_none()&&url.query().is_none()&&url.fragment().is_none(),"invalid S3 endpoint");
            let host=url.host_str().unwrap();
            let aws=host=="s3.amazonaws.com"||host.ends_with(".amazonaws.com")||host.ends_with(".amazonaws.com.cn");
            if !options.contains_key("region")&&!aws{
                options.insert("region".into(),"us-east-1".into());
            }
        }
        Some(Multipart::from_options(&mut options)?)
    }else{None};
    if config.backend=="local"{
        let root=PathBuf::from(options.remove("root").context("local storage requires root")?);
        fs::create_dir_all(&root)?;
        return Ok(Store::Local(root.canonicalize()?))
    }
    if config.backend=="sftp"{
        return Ok(Store::Sftp(Arc::new(Sftp::connect(&options,direct,report,previous,mapping,config.connection_security()?)?)));
    }
    if matches!(config.backend.as_str(),"ftp"|"ftps"){return Ok(Store::Ftp(Arc::new(Ftp::new(&options,&config.backend,security)?)));}
    // OpenDAL shares its HTTP transport across operators. Keep its executor
    // alive when one of several simultaneous storage sessions is closed.
    let runtime=cloudsync_transfer_io::runtime()?.clone();
    let guard=runtime.enter();
    if config.backend!="webdav"{ensure!(!options.contains_key("tls_ca_file"),"tls_ca_file is a WebDAV or FTPS certificate option");}
    let webdav_plan=if config.backend=="webdav"{
        let url=reqwest::Url::parse(options.get("endpoint").context("WebDAV endpoint required")?)?;
        ensure!(matches!(url.scheme(),"http"|"https")&&url.host_str().is_some()&&url.username().is_empty()&&url.password().is_none()&&url.query().is_none()&&url.fragment().is_none(),"invalid WebDAV endpoint");
                    let ca_file=options.remove("tls_ca_file");
        Some(webdav_transport::ProtocolPlan::new_with_security(webdav_transport::Prefs::take(&mut options)?,url.as_str(),ca_file.as_deref(),security)?)
    }else{None};
    let webdav_trust=webdav_plan.as_ref().and_then(|p|p.https_trust_binding());
    let webdav_empty=webdav_plan.clone().map(|p|webdav_empty::EmptyCollection::new_with_plan(&options,p)).transpose()?.flatten().map(Arc::new);
    let op=match config.backend.as_str(){
        "s3"=>Operator::from_iter::<opendal::services::S3>(options)?,
        "webdav"=>Operator::from_iter::<opendal::services::Webdav>(options)?,

        _=>bail!("unsupported storage backend"),
    };
    let op=webdav_transport::attach(op,webdav_plan,security)?
        .layer(
            opendal::layers::TimeoutLayer::default()
                .with_timeout(Duration::from_secs(60))
                .with_io_timeout(Duration::from_secs(120)),
        );
    drop(guard);
    Ok(Store::Remote{op,runtime,multipart,webdav_empty,webdav_trust,connection_security:security,s3_condition_qualification:Arc::new(tokio::sync::Mutex::new(S3ConditionQualification::default()))})
}

/// Read-only RFC 4331 probe. Do not print transport diagnostics in storage-usage JSON.
#[doc(hidden)] pub fn webdav_capacity(config:&Config)->Result<Option<(u64,u64)>>{
    ensure!(config.backend=="webdav","quota-config-invalid");
    let store=config.open().map_err(|_|anyhow::anyhow!("quota-config-invalid"))?;
    let Store::Remote{runtime,webdav_empty:Some(control),..}=store else{bail!("quota-config-invalid")};
    cloudsync_transfer_io::wait_on(&runtime, control.quota())
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[doc(hidden)] pub enum S3UsageOutcome{
    Complete{used_bytes:u64},
    Truncated,
    Timeout,
}

const S3_USAGE_DEFAULT_MAX_OBJECTS:u64=100_000;
const S3_USAGE_DEFAULT_TIMEOUT:Duration=Duration::from_secs(15);

/// Bounded, read-only S3 prefix listing to sum remote object byte sizes.
/// Never fabricates a bucket/account total quota and stops cleanly on object
/// count or timeout caps.
#[doc(hidden)] pub fn s3_used_bytes(config:&Config)->Result<S3UsageOutcome>{
    s3_used_bytes_bounded(config,S3_USAGE_DEFAULT_MAX_OBJECTS,S3_USAGE_DEFAULT_TIMEOUT)
}

#[doc(hidden)] pub fn s3_used_bytes_bounded(config:&Config,max_objects:u64,total_timeout:Duration)->Result<S3UsageOutcome>{
    ensure!(config.backend=="s3","quota-config-invalid");
    let mut cfg=config.clone();
    // Avoid EC2 IMDS or ambient profile hangs during read-only usage probes
    // unless explicitly configured by the caller.
    cfg.options.entry("disable_ec2_metadata".into()).or_insert_with(||"true".into());
    cfg.options.entry("disable_config_load".into()).or_insert_with(||"true".into());
    if !cfg.options.contains_key("access_key_id")&&!cfg.credentials.contains_key("access_key_id"){
        cfg.options.entry("allow_anonymous".into()).or_insert_with(||"true".into());
    }
    let store=cfg.open().map_err(|_|anyhow::anyhow!("quota-config-invalid"))?;
    let Store::Remote{op,runtime,..}=store else{bail!("quota-config-invalid")};
    let req_timeout=total_timeout.saturating_add(Duration::from_secs(1)).min(Duration::from_secs(10));
    let conn_timeout=total_timeout.min(Duration::from_secs(3)).max(Duration::from_millis(200));
    let http=webdav_transport::reqwest13_builder(cfg.connection_security()?)
        .no_proxy()
        .connect_timeout(conn_timeout)
        .timeout(req_timeout)
        .build()
        .map_err(|_|anyhow::anyhow!("quota-config-invalid"))?;
    let transport=opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(http));
    let isolated=op.clone().with_context(opendal::OperationContext::new().with_http_transport(transport));
    cloudsync_transfer_io::wait_on(&runtime, async move{
        use futures_util::StreamExt;
        let result=tokio::time::timeout(total_timeout,async{
            let mut listing=isolated
                .lister_with("")
                .recursive(true)
                .await?;
            let mut used_bytes=0u64;
            let mut object_count=0u64;
            while let Some(item)=listing.next().await{
                let entry=item?;
                if entry.metadata().is_dir()||entry.path().ends_with('/'){continue;}
                object_count=object_count.saturating_add(1);
                if object_count>max_objects{
                    return Ok::<_,anyhow::Error>(S3UsageOutcome::Truncated);
                }
                let size=entry.metadata().content_length();
                used_bytes=used_bytes.checked_add(size).ok_or_else(||anyhow::anyhow!("quota-invalid"))?;
            }
            Ok(S3UsageOutcome::Complete{used_bytes})
        }).await;
        match result{
            Ok(Ok(outcome))=>Ok(outcome),
            Ok(Err(e))=>{
                if let Some(oe)=e.downcast_ref::<opendal::Error>(){
                    return match oe.kind(){
                        ErrorKind::PermissionDenied=>bail!("quota-access-denied"),
                        ErrorKind::RateLimited=>bail!("quota-rate-limit"),
                        _=>{
                            let msg=format!("{e:#}").to_ascii_lowercase();
                            if msg.contains("timed out")||msg.contains("timeout"){
                                Ok(S3UsageOutcome::Timeout)
                            }else{
                                bail!("quota-connection-failed")
                            }
                        }
                    };
                }
                if e.to_string()=="quota-invalid"{bail!("quota-invalid");}
                bail!("quota-connection-failed")
            }
            Err(_)=>Ok(S3UsageOutcome::Timeout),
        }
    })
}

#[doc(hidden)] pub struct DirectWebdavMoveWitness{
    pub stage:String,pub target:String,pub size:u64,pub digest:String,
    pub stage_strong_etag:Option<String>,pub prior_observation:String,
}
#[doc(hidden)] pub struct DirectWebdavStage{
    verified:DirectWebdavMoveWitness,prepared:webdav_empty::PreparedDirectMove,
}
#[doc(hidden)] pub struct DirectWebdavPublished{
    pub stamp:Stat,target:String,digest:String,strong_etag:Option<String>,
}
impl DirectWebdavPublished{
    #[doc(hidden)] pub fn target(&self)->&str{&self.target}
    #[doc(hidden)] pub fn digest(&self)->&str{&self.digest}
    #[doc(hidden)] pub fn strong_etag(&self)->Option<&str>{self.strong_etag.as_deref()}
}
/// Exact single-PUT body already consumed and checked against the scan.
/// Private fields ensure the same verified buffer, held source, target and
/// operator are used for dispatch; no reopened file or second content pass.
#[doc(hidden)] pub struct PreparedDirectS3Small{
    store:Store,
    target:String,
    source:Arc<cloudsync_base::upload_source::StableUploadSource>,
    body:Vec<u8>,
    additions:bool,
}
impl PreparedDirectS3Small{
    /// Recheck the shared source after predecessor observation, then arm the
    /// durable file-publication witness. No network mutations before arm.
    /// All failures *after* arm, even a later source change or refusal, retain
    /// the existing conservative uncertainty fence. Never infer safe replay.
    #[doc(hidden)] pub fn publish<T>(self,arm:impl FnOnce()->Result<T>)->Result<T>{
        let Self{store,target,source,body,additions}=self;
        let Store::Remote{op,runtime,..}=&store else{bail!("prepared S3 store unavailable")};
        source.verify_unchanged()?;
        let attempt=arm()?;
        if !additions{
            // Preserve the ordinary explicit S3 directory marker behavior,
            // but never create it before the verified single-PUT admission.
            if let Some((parent,_))=target.rsplit_once('/'){store.mkdir(parent)?;}
        }
        source.verify_unchanged()?;
        cloudsync_transfer_io::wait_on(runtime,async{
            if additions{op.write_with(&target,body).if_not_exists(true).await?;}
            else{op.write(&target,body).await?;}
            Ok::<_,anyhow::Error>(())
        })?;
        Ok(attempt)
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Multipart{#[doc(hidden)] pub part:usize,#[doc(hidden)] pub concurrency:usize}
/// Additive diagnostic for the configured and size-adjusted S3 wire upload.
/// Does not describe portable split chunks, change upload behavior, or reserve memory.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[non_exhaustive]
pub struct S3MultipartWirePlan{
    pub configured_part_bytes:u64,
    pub configured_concurrency:usize,
    pub effective_part_bytes:u64,
    pub effective_concurrency:usize,
    /// Zero for the single PUT route; otherwise the planned multipart part count.
    pub multipart_part_count:u64,
    /// Modeled payload-buffer allowance, not a measured process RSS or hard cap.
    /// Excludes HTTP/TLS, allocator, metadata and other simultaneous uploads.
    pub estimated_payload_buffer_bytes:u64,
}
// Keep the payload on a completion-backed handle. Read right through EOF so
// the one-byte growth probes below are meaningful even when size was zero.
fn payload_read(file:&File) -> Result<impl tokio::io::AsyncRead + Unpin + Send + 'static> {
    let reader=cloudsync_transfer_io::file::Reader::new(file,0)?;
    let chunks=futures_util::stream::try_unfold((reader,0u64),|(reader,at)| async move {
        let data=reader.read_at(at,128*1024).await?;
        if data.is_empty() { return Ok::<_,std::io::Error>(None); }
        let next=at+data.len() as u64;
        Ok(Some((bytes::Bytes::from(data),(reader,next))))
    });
    Ok(tokio_util::io::StreamReader::new(Box::pin(chunks)))
}

async fn write_probe(path:&Path,data:&[u8])->Result<()>{
    let file=File::create(path)?;
    let sink=cloudsync_transfer_io::file::Writer::new(&file,0)?;
    let mut at=0;
    while at<data.len(){
        at+=sink.write_at(at as u64,data[at..(at+128*1024).min(data.len())].to_vec()).await?;
    }
    Ok(())
}
// Small writes must read the same handle that supplied the threshold size.
// Never reopen its path or allocate/read through an unbounded EOF scan.
async fn read_small_publish_source(mut source:impl tokio::io::AsyncRead+Unpin,expected:u64)->Result<Vec<u8>>{
    use tokio::io::AsyncReadExt;
    let len=usize::try_from(expected).context("small publication source size does not fit memory")?;
    let mut data=Vec::new();
    data.try_reserve_exact(len).context("reserve small publication source buffer")?;
    data.resize(len,0);
    source.read_exact(&mut data).await.context("read exact small publication source")?;
    let mut extra=[0u8;1];
    ensure!(source.read(&mut extra).await?==0,"small publication source exceeds expected size");
    Ok(data)
}
// The S3 multipart plan is based on the size observed from the held handle.
// Never pass excess bytes to the writer or permit close after a short read.
async fn read_s3_publish_chunk(source:&mut (impl tokio::io::AsyncRead+Unpin),buffer:&mut [u8],remaining:&mut u64)->Result<Option<usize>>{
    use tokio::io::AsyncReadExt;
    if *remaining==0{
        let mut extra=[0u8;1];
        ensure!(source.read(&mut extra).await?==0,"S3 publication source exceeds expected size");
        return Ok(None);
    }
    ensure!(!buffer.is_empty(),"S3 publication source buffer unavailable");
    let want=(*remaining).min(buffer.len() as u64) as usize;
    let n=source.read(&mut buffer[..want]).await?;
    ensure!(n>0,"S3 publication source ended before expected size");
    *remaining=remaining.checked_sub(n as u64).context("S3 publication source length overflow")?;
    Ok(Some(n))
}
fn s3_multipart_abort_notice(s3:bool,abort_confirmed:bool)->Option<&'static str>{
    (s3&&!abort_confirmed).then_some("S3 multipart upload failed; cleanup of temporary upload state could not be confirmed.")
}
impl Multipart{
    #[doc(hidden)] pub fn from_options(options:&mut HashMap<String,String>)->Result<Self>{
        let part=options.remove("multipart_part_mib").map(|v|v.parse::<usize>()).transpose().context("S3 multipart part size must be an integer in MiB")?.unwrap_or(16);
        let concurrency=options.remove("multipart_concurrency").map(|v|v.parse::<usize>()).transpose().context("S3 multipart concurrency must be an integer")?
            .unwrap_or_else(||cloudsync_base::transfer::configured_limits().map_or(4,|_|16.min(1024/part.max(1))));
        ensure!((5..=512).contains(&part),"S3 multipart part size must be 5–512 MiB");
        ensure!((1..=16).contains(&concurrency),"S3 multipart concurrency must be 1–16");
        ensure!(part*concurrency<=1024,"S3 multipart buffers must not exceed 1024 MiB");
        Ok(Self{part:part*1024*1024,concurrency})
    }
    #[doc(hidden)] pub fn for_size(self,size:u64)->Result<Self>{
        const MIB:u64=1024*1024;
        let required=size.div_ceil(10000).div_ceil(MIB)*MIB;
        let part=self.part.max(usize::try_from(required)?);
        ensure!(part<=1024*1024*1024,"S3 object is too large for the 1024 MiB multipart buffer limit");
        // An explicitly configured backend limit is a ceiling. Account for the
        // aggregate buffers of a full file window as well as part geometry.
        let mut concurrency=self.concurrency.min((1024*1024*1024/part).max(1));
        if let Some(policy)=cloudsync_base::transfer::configured_limits(){
            concurrency=concurrency.min(policy.threads_for(size))
                .min(size.div_ceil(part as u64).max(1) as usize)
                .min((1024*1024*1024/part/policy.files).max(1));
        }
        Ok(Self{part,concurrency})
    }
    fn wire_plan(self,size:u64)->Result<S3MultipartWirePlan>{
        // Preserve the existing adaptive calculation and route threshold exactly.
        let effective=self.for_size(size)?;
        let part=effective.part as u64;
        let count=if size<=part{0}else{size.div_ceil(part)};
        let estimated=if count==0{
            // Single PUT retains the exact input allocation and a one-byte EOF check.
            size.checked_add(1)
        }else{
            // OpenDAL 0.59.5 has both a WriteGenerator assembly QueueBuf and a
            // MultipartWriter pending cache, in addition to concurrent part tasks.
            // Add the reusable 1 MiB source scratch and an owned input copy which
            // can coexist with pending work. This is a payload allowance only.
            part.checked_mul(effective.concurrency as u64+2)
                .and_then(|n|n.checked_add(2*1024*1024))
        }.context("S3 wire plan payload estimate overflow")?;
        Ok(S3MultipartWirePlan{
            configured_part_bytes:self.part as u64,
            configured_concurrency:self.concurrency,
            effective_part_bytes:part,
            effective_concurrency:effective.concurrency,
            multipart_part_count:count,
            estimated_payload_buffer_bytes:estimated,
        })
    }
}
// One journal attempt, one target. Mark immediately before the first call
// that can mutate that target, never for a probe, stage or archive copy.
#[derive(Default)]
#[doc(hidden)] pub struct DirectDispatch(std::cell::Cell<bool>);
impl DirectDispatch{
    #[doc(hidden)] pub fn begin(&self){self.0.set(true)}
    #[doc(hidden)] pub fn started(&self)->bool{self.0.get()}
}

// Bind the S3 mutation to the freshly verified strong object validator.
// The per-request transport does not redirect/retry a potentially applied
// mutation; existing ordinary storage authentication stays with the Operator.
#[cfg(test)]
async fn conditional_direct_s3_delete(op: &Operator, p: &str, etag: &str) -> Result<()> {
    conditional_direct_s3_delete_tracked(op,p,etag,&DirectDispatch::default(),ConnectionSecurity::default()).await
}
async fn conditional_direct_s3_delete_tracked(op:&Operator,p:&str,etag:&str,dispatch:&DirectDispatch,security:ConnectionSecurity)->Result<()>{
    checked_relative(p)?;
    ensure!(
        (p.starts_with("files/")||s3_session_probe_path(p))
            && op.info().scheme() == "s3"
            && op.info().capability().delete_with_if_match
            && remote_full_read::strong_etag(etag),
        "Direct S3 conditional file version unavailable; preserve remote object"
    );
    let isolated=s3_direct_isolated_reader(op,security)?;
    dispatch.begin();
    isolated.delete_with(p).if_match(etag).await.context(
        "Direct conditional S3 deletion refused or outcome unknown; retain pending operation",
    )
}
// A conditional S3 write binds mutation to the original observation.
// Never refresh the tag, retry a conditional completion, or fall back to a plain PUT.
pub(crate) fn s3_session_probe_path(p:&str)->bool{
    p.strip_prefix(".cloudsync-direct/s3-condition-probe/").and_then(|p|p.strip_suffix("/object"))
        .is_some_and(|id|id.len()==32&&id.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)))
}
#[cfg(test)]
async fn conditional_direct_s3_publish(op:&Operator,p:&str,source:&Path,
    desired:&cloudsync_base::ordinary_file::Identity,prior:Option<&str>,multipart:Multipart,probe:bool)->Result<Option<String>>{
    conditional_direct_s3_publish_tracked(op,p,source,desired,prior,multipart,probe,&DirectDispatch::default(),None,None,None,ConnectionSecurity::default()).await
}
async fn conditional_direct_s3_publish_tracked(op:&Operator,p:&str,source:&Path,
    desired:&cloudsync_base::ordinary_file::Identity,prior:Option<&str>,multipart:Multipart,probe:bool,dispatch:&DirectDispatch,held_source:Option<&cloudsync_base::upload_source::StableUploadSource>,mut wire:Option<&mut(dyn Read+Send)>,remote_source:Option<(&str,&str)>,security:ConnectionSecurity)->Result<Option<String>>{
    checked_relative(p)?;
    let info=op.info();let caps=info.capability();
    let owned_archive=p.strip_prefix(".cloudsync-direct/bidirectional-archive/").is_some_and(|leaf|
        leaf.strip_prefix("previous-").or_else(||leaf.strip_prefix("deleted-")).is_some_and(|id|
            id.len()==32&&id.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))));
    ensure!((p.starts_with("files/")||owned_archive&&prior.is_none()||probe&&s3_session_probe_path(p))&&info.scheme()=="s3"&&caps.read_with_if_match
        &&match prior{Some(tag)=>caps.write_with_if_match&&remote_full_read::strong_etag(tag),
                      None=>caps.write_with_if_not_exists},"Direct S3 native conditional write unavailable; preserve pending operation");
    let isolated=s3_direct_isolated_reader(op,security)?;
    let result=async{
        let held=if wire.is_none()&&remote_source.is_none(){Some(match held_source{Some(s)=>s.open_reader()?,None=>File::open(source)?})}else{None};
        let mut source=if let Some(held)=held.as_ref(){
            ensure!(held.metadata()?.len()==desired.size,"S3 source size changed");Some(payload_read(held)?)
        }else{None};
        if let Some((path,tag))=remote_source{
            ensure!(owned_archive&&remote_full_read::strong_etag(tag),"archive read requires original strong generation");
            checked_relative(path)?;ensure!(path.starts_with("files/"),"archive read outside file scope");
            let stat=isolated.stat(path).await?;
            ensure!(stat.is_file()&&stat.content_length()==desired.size&&stat.etag()==Some(tag),"archive predecessor changed");
        }
        let plan=multipart.for_size(desired.size)?;
        let metadata=if desired.size<=plan.part as u64 {
            let data=if let Some((path,tag))=remote_source{
                let result=if desired.size==0{isolated.read_with(path).if_match(tag).await?}
                    else{isolated.read_with(path).if_match(tag).range(0..desired.size).await?};
                ensure!(result.len() as u64==desired.size,"archive predecessor size changed");
                result.to_vec()
            }else if let Some(wire)=wire.as_deref_mut(){remote_store_parts::read_wire_small(wire,desired)?}else{
                read_small_publish_source(source.as_mut().context("S3 source missing")?,desired.size).await?
            };
            ensure!(cloudsync_base::model::digest(&data)==desired.digest,"S3 source digest changed");
            if let Some(s)=held_source{s.verify_unchanged()?;}
            if let Some((path,tag))=remote_source{
                let stat=isolated.stat(path).await?;
                ensure!(stat.is_file()&&stat.content_length()==desired.size&&stat.etag()==Some(tag),"archive predecessor changed");
            }
            let writer=isolated.write_with(p,data);
            dispatch.begin();
            match prior{Some(tag)=>writer.if_match(tag).await?,None=>writer.if_not_exists(true).await?}
        }else{
            let writer=isolated.writer_with(p).chunk(plan.part).concurrent(plan.concurrency);
            let mut writer=match prior{Some(tag)=>writer.if_match(tag).await?,None=>writer.if_not_exists(true).await?};
            let transfer=async{
                let mut buffer=vec![0u8;1024*1024];let mut remaining=desired.size;let mut digest=blake3::Hasher::new();
                while remaining>0{
                    let n=if let Some((path,tag))=remote_source{
                        let n=remaining.min(buffer.len() as u64) as usize;
                        let start=desired.size-remaining;
                        let chunk=isolated.read_with(path).if_match(tag).range(start..start+n as u64).await?;
                        ensure!(chunk.len()==n,"short archive predecessor range");
                        let mut offset=0usize;
                        for part in chunk{buffer[offset..offset+part.len()].copy_from_slice(&part);offset+=part.len();}
                        remaining-=n as u64;n
                    }else if let Some(wire)=wire.as_deref_mut(){
                        let n=remaining.min(buffer.len() as u64) as usize;
                        wire.read_exact(&mut buffer[..n])?;remaining-=n as u64;n
                    }else{read_s3_publish_chunk(source.as_mut().context("S3 source missing")?,&mut buffer,&mut remaining).await?
                        .context("S3 truncated stream")?};
                    digest.update(&buffer[..n]);writer.write(bytes::Bytes::copy_from_slice(&buffer[..n])).await?;
                }
                if let Some((path,tag))=remote_source{
                    let stat=isolated.stat(path).await?;
                    ensure!(stat.is_file()&&stat.content_length()==desired.size&&stat.etag()==Some(tag),"archive predecessor changed");
                }else if let Some(wire)=wire.as_deref_mut(){let mut probe=[0u8;1];ensure!(wire.read(&mut probe)?==0,"S3 prepared wire grew");}
                else{ensure!(read_s3_publish_chunk(source.as_mut().context("S3 source missing")?,&mut buffer,&mut remaining).await?.is_none(),"S3 source grew");}
                ensure!(digest.finalize().to_hex().as_str()==desired.digest,"S3 multipart source digest changed");
                if let Some(s)=held_source{s.verify_unchanged()?;}
                // Uploading parts does not publish the object; completion can.
                dispatch.begin();
                Ok::<_,anyhow::Error>(writer.close().await?)
            }.await;
            match transfer{
                Ok(metadata)=>metadata,
                Err(error)=>{
                    // Only abort the upload ID owned by this writer; never remove the object.
                    let abort_confirmed=writer.abort().await.is_ok();
                    if let Some(notice)=s3_multipart_abort_notice(true,abort_confirmed){eprintln!("{notice}");}
                    return Err(error)
                }
            }
        };
        let tag=metadata.etag().filter(|tag|remote_full_read::strong_etag(tag))
            .context("S3 successful response has no strong publication validator")?.to_owned();
        Ok::<String,anyhow::Error>(tag)
    }.await;
    match result{
        Ok(tag)=>Ok(Some(tag)),
        Err(error) if error.downcast_ref::<opendal::Error>().is_some_and(|e|e.kind()==ErrorKind::ConditionNotMatch)=>Ok(None),
        Err(error) if owned_archive=>Err(error.context("Direct S3 archive publication failed; target not dispatched")),
        Err(error) if !dispatch.started()=>Err(error),
        Err(error)=>Err(error.context("Direct S3 conditional publication outcome unknown; retain pending operation")),
    }
}
#[derive(Default,Debug)]
pub struct S3ConditionQualification { small:Option<bool>, #[doc(hidden)] pub multipart:Option<bool>, delete:Option<bool> }
// Prove conditions on this exact authenticated operator, not merely its static backend flags.
// Unknown/refused service keeps its own synthetic probe evidence, never touches ordinary files.
#[cfg(test)]
async fn qualify_s3_session_conditions(op:&Operator,multipart:bool)->Result<bool>{
    qualify_s3_session_conditions_with_security(op,multipart,ConnectionSecurity::default()).await
}
async fn qualify_s3_session_conditions_with_security(op:&Operator,multipart:bool,security:ConnectionSecurity)->Result<bool>{
    let isolated=s3_direct_isolated_reader(op,security)?;
    let op=&isolated;
    let info=op.info();let caps=info.capability();
    ensure!(info.scheme()=="s3"&&caps.stat&&caps.read_with_if_match&&caps.write_with_if_match
        &&caps.write_with_if_not_exists,"S3 session condition support unavailable");
    let key=format!(".cloudsync-direct/s3-condition-probe/{}/object",cloudsync_base::model::new_id());
    ensure!(s3_session_probe_path(&key),"invalid S3 probe scope");
    match op.stat(&key).await{
        Err(e) if e.kind()==ErrorKind::NotFound=>{},
        _=>bail!("S3 probe namespace not confirmed absent; preserve existing object"),
    }
    let temp=tempfile::tempdir()?;
    let source=temp.path().join("probe");
    let plan=Multipart{part:5*1024*1024,concurrency:1};
    let initial_multipart=if multipart{Some(vec![0x19u8;5*1024*1024+1])}else{None};
    let a=initial_multipart.as_deref().unwrap_or(b"cloudsync-condition-probe-a");let b=b"cloudsync-condition-probe-b";
    let alternate=if multipart{vec![0x37u8;5*1024*1024+1]}else{b"cloudsync-condition-probe-c".to_vec()};
    let id=|bytes:&[u8]|cloudsync_base::ordinary_file::Identity{size:bytes.len() as u64,digest:cloudsync_base::model::digest(bytes)};
    async fn read_tag(op:&Operator,security:ConnectionSecurity,key:&str,want:&cloudsync_base::ordinary_file::Identity,tag:Option<&str>)->Result<String>{
        let o=s3_copy_conditional_observed_with_security(op,security,key,want.size,tag,&mut std::io::sink()).await?;
        ensure!(o.digest==want.digest,"S3 probe bytes changed");
        o.strong_etag.context("S3 probe did not return a strong validator")
    }
    write_probe(&source,a).await?;
    let receipt=conditional_direct_s3_publish_tracked(op,&key,&source,&id(a),None,plan,true,&DirectDispatch::default(),None,None,None,security).await?.context("S3 probe create refused")?;
    let tag_a=read_tag(op,security,&key,&id(a),Some(&receipt)).await?;
    write_probe(&source,b).await?;
    let receipt=conditional_direct_s3_publish_tracked(op,&key,&source,&id(b),Some(&tag_a),plan,true,&DirectDispatch::default(),None,None,None,security).await?.context("S3 exact small condition refused")?;
    let tag_b=read_tag(op,security,&key,&id(b),Some(&receipt)).await?;
    ensure!(tag_a!=tag_b,"S3 probe different content returned identical tag");
    write_probe(&source,&alternate).await?;
    ensure!(conditional_direct_s3_publish_tracked(op,&key,&source,&id(&alternate),None,plan,true,&DirectDispatch::default(),None,None,None,security).await?.is_none(),"S3 occupied conditional creation not enforced");
    ensure!(read_tag(op,security,&key,&id(b),Some(&tag_b)).await?==tag_b,"S3 occupied probe predecessor changed");
    ensure!(conditional_direct_s3_publish_tracked(op,&key,&source,&id(&alternate),Some(&tag_a),plan,true,&DirectDispatch::default(),None,None,None,security).await?.is_none(),"S3 stale conditional replacement not enforced");
    ensure!(read_tag(op,security,&key,&id(b),Some(&tag_b)).await?==tag_b,"S3 stale probe predecessor changed");
    let receipt=conditional_direct_s3_publish_tracked(op,&key,&source,&id(&alternate),Some(&tag_b),plan,true,&DirectDispatch::default(),None,None,None,security).await?.context("S3 exact conditional replacement refused")?;
    let tag_c=read_tag(op,security,&key,&id(&alternate),Some(&receipt)).await?;
    ensure!(tag_c!=tag_b&&tag_c!=tag_a,"S3 probe differing content reused a validator");
    // Publication proof is independent of permission to delete. Only the
    // exact own synthetic probe is eligible for the stale-delete oracle.
    let deletion=async {
        ensure!(caps.delete_with_if_match,"S3 conditional delete unsupported");
        let stale=conditional_direct_s3_delete_tracked(op,&key,&tag_b,&DirectDispatch::default(),security).await;
        ensure!(stale.is_err_and(|e|e.downcast_ref::<opendal::Error>().is_some_and(|e|e.kind()==ErrorKind::ConditionNotMatch)),
            "S3 stale conditional delete not proved refused");
        ensure!(read_tag(op,security,&key,&id(&alternate),Some(&tag_c)).await?==tag_c,"S3 stale delete changed probe");
        conditional_direct_s3_delete_tracked(op,&key,&tag_c,&DirectDispatch::default(),security).await?;
        match op.stat(&key).await{
            Err(e) if e.kind()==ErrorKind::NotFound=>Ok(()),
            _=>bail!("S3 exact probe cleanup not proved"),
        }
    }.await;
    if deletion.is_err(){eprintln!("SYNC S3 CONDITIONAL DELETE UNQUALIFIED; synthetic probe retained when present");}
    Ok(deletion.is_ok())
}
#[derive(Clone)]
pub enum Store{
    Local(PathBuf),
    Remote{op:Operator,runtime:Arc<tokio::runtime::Runtime>,multipart:Option<Multipart>,webdav_empty:Option<Arc<webdav_empty::EmptyCollection>>,webdav_trust:Option<(String,bool)>,connection_security:ConnectionSecurity,s3_condition_qualification:Arc<tokio::sync::Mutex<S3ConditionQualification>>},
    Sftp(Arc<Sftp>),
    GoogleDrive(Arc<cloudsync_drives::google_drive::Drive>),
    OneDrive(Arc<cloudsync_drives::onedrive::Drive>),
    Ftp(Arc<Ftp>),
}

static LOCAL_DIR_UPLOAD_LIMITS_ACTIVE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static LOCAL_DIR_UPLOAD_LIMITS: std::sync::OnceLock<Mutex<HashMap<PathBuf, BTreeMap<String, u64>>>> =
    std::sync::OnceLock::new();

/// Test-only RAII guard attaching synthetic per-directory single-file upload
/// limits to a `Store::Local(root)` without altering production `Store` layout
/// or adding overhead when unused (single relaxed atomic check in production).
#[doc(hidden)]
pub struct ScopedLocalDirectoryUploadLimits {
    root: PathBuf,
}

impl ScopedLocalDirectoryUploadLimits {
    #[doc(hidden)]
    pub fn install(root: &Path, limits: BTreeMap<String, u64>) -> Result<Self> {
        let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let normalized = limits
            .into_iter()
            .map(|(k, v)| (k.trim_matches('/').to_owned(), v))
            .collect();
        let map = LOCAL_DIR_UPLOAD_LIMITS.get_or_init(|| Mutex::new(HashMap::new()));
        {
            let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
            if guard.insert(canonical.clone(), normalized).is_none() {
                LOCAL_DIR_UPLOAD_LIMITS_ACTIVE.fetch_add(1, std::sync::atomic::Ordering::Release);
            }
        }
        Ok(Self { root: canonical })
    }
}

impl Drop for ScopedLocalDirectoryUploadLimits {
    fn drop(&mut self) {
        if let Some(map) = LOCAL_DIR_UPLOAD_LIMITS.get() {
            let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
            if guard.remove(&self.root).is_some() {
                LOCAL_DIR_UPLOAD_LIMITS_ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::Release);
            }
        }
    }
}

impl cloudsync_base::storage_capability::DirectoryUploadLimit for Store {
    fn max_single_file_upload_bytes(&self, rel_dir: &str) -> u64 {
        match self {
            Store::Local(root) => {
                if LOCAL_DIR_UPLOAD_LIMITS_ACTIVE.load(std::sync::atomic::Ordering::Acquire) == 0 {
                    return cloudsync_base::storage_capability::UNLIMITED_SINGLE_FILE_UPLOAD_BYTES;
                }
                let Some(map) = LOCAL_DIR_UPLOAD_LIMITS.get() else {
                    return cloudsync_base::storage_capability::UNLIMITED_SINGLE_FILE_UPLOAD_BYTES;
                };
                let guard = map.lock().unwrap_or_else(|e| e.into_inner());
                let Some(rules) = guard.get(root) else {
                    return cloudsync_base::storage_capability::UNLIMITED_SINGLE_FILE_UPLOAD_BYTES;
                };
                let mut cur = rel_dir.trim_matches('/');
                loop {
                    if let Some(&limit) = rules.get(cur) {
                        return limit;
                    }
                    if cur.is_empty() {
                        break;
                    }
                    cur = cur.rsplit_once('/').map_or("", |(p, _)| p);
                }
                cloudsync_base::storage_capability::UNLIMITED_SINGLE_FILE_UPLOAD_BYTES
            }
            Store::OneDrive(drive) => drive.max_single_file_upload_bytes(rel_dir),
            Store::GoogleDrive(drive) => drive.max_single_file_upload_bytes(rel_dir),
            Store::Remote { .. } | Store::Sftp(_) | Store::Ftp(_) => {
                cloudsync_base::storage_capability::UNLIMITED_SINGLE_FILE_UPLOAD_BYTES
            }
        }
    }
}
// A prepared local Direct removal owns the exact open regular file and
// non-delete/non-write-shared ordinary ancestor handles until disposition.
// Empty/unsupported backends never receive a pathname-only unlink fallback.
#[doc(hidden)] pub enum DirectDeleteLease {
    #[cfg(windows)]
    Local { file:cloudsync_transfer_io::file::Exclusive, path:PathBuf, _parents:Vec<File>, physical:String },
}
impl DirectDeleteLease {
    #[doc(hidden)] pub fn held_handles(&self)->usize {
        #[cfg(windows)]
        {match self{Self::Local{_parents,..}=>1+_parents.len()}}
        #[cfg(not(windows))]
        {let _=self;0}
    }
    #[doc(hidden)] pub fn commit(self)->Result<()> {
        match self {
            #[cfg(windows)]
            Self::Local{file,path,_parents,physical}=>{
                ensure!(direct_local_file_id(&file)?==physical,"Direct locked file identity changed");
                cloudsync_base::managed_local_security::delete_locked(&file)?;
                drop(file);
                ensure!(fs::symlink_metadata(&path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
                    "Direct file disappearance not confirmed; retain pending baseline");
                drop(_parents);
                Ok(())
            }
        }
    }
}
#[cfg(windows)]
fn direct_local_delete_lease(root:&Path,p:&str,expected:&cloudsync_base::ordinary_file::Identity,
    physical:&str)->Result<Option<DirectDeleteLease>>{
    let Some((path,parents))=direct_local_path_lease(root,p)? else{return Ok(None)};
    // The final file uses share_mode(0) before digest read and cannot be
    // replaced during it. The physical token must be from publication.
    match fs::symlink_metadata(&path){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(e.into()),
        Ok(_)=>{}
    }
    let file=cloudsync_base::managed_local_security::open_move_io(&path,false)?;
    let id=direct_local_file_id(&file)?;
    ensure!(physical==id,"Direct physical generation changed; preserve current object");
    let actual=cloudsync_base::ordinary_file::copy_checked(&mut file.reader(),&mut std::io::sink(),expected.size)?;
    ensure!(&actual==expected&&direct_local_file_id(&file)?==id,
        "Direct content identity changed; preserve current object");
    Ok(Some(DirectDeleteLease::Local{file,path,_parents:parents,physical:id}))
}
// The publication handle and every ancestor remain pinned through the
// caller's baseline transaction. No pathname stat or reopened object can
// manufacture a successful new-generation acknowledgement.
#[doc(hidden)] pub struct DirectPublishedLease {
    #[cfg(windows)] file:cloudsync_transfer_io::file::Exclusive,
    #[cfg(windows)] _parents:Vec<File>,
    #[cfg(windows)] physical:String,
    #[cfg(windows)] _retained_predecessor:Option<cloudsync_transfer_io::file::Exclusive>,
    #[cfg(windows)] expected:cloudsync_base::ordinary_file::Identity,
}
impl DirectPublishedLease {
    #[doc(hidden)] pub fn physical(&self)->Result<&str>{
        #[cfg(windows)]
        {ensure!(direct_local_file_id(&self.file)?==self.physical,"Direct published identity changed");Ok(&self.physical)}
        #[cfg(not(windows))]
        {bail!("Direct qualified local publication unavailable")}
    }
    /// Final committed generation must be measured after the native writable
    /// publication handle closes: NTFS can advance USN at CLOSE. Keep the
    /// same ancestor pins; re-admit the same full native ID and independently
    /// compare B3 under a new read-only, write/delete-excluding handle. This
    /// explicit management operation never writes another payload copy.
    #[cfg(windows)]
    #[doc(hidden)] pub fn history_publication_receipt(self,root:&Path,logical:&str,stored:&str,expected:&cloudsync_base::ordinary_file::Identity)
      ->Result<(Self,cloudsync_base::remote_history::HistoryObjectReceipt)>{
        use std::os::windows::fs::{MetadataExt,OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OVERLAPPED,FILE_FLAG_OPEN_REPARSE_POINT};
        ensure!(cloudsync_base::extension_rules::ordinary_files_namespace_path(logical)?==stored,"history published stored path differs");
        let dest=local_path(root,stored)?;
        cloudsync_base::managed_local_security::locked_path_matches(&self.file,&dest)?;
        let _=self.baseline_stamp(expected)?;
        let before=self.file.metadata()?;
        ensure!(self._retained_predecessor.is_none(),"history requires fresh no-clobber publisher");
        let DirectPublishedLease{file,_parents,physical,_retained_predecessor,expected:identity}=self;
        drop(file);
        // No cleanup/retry if reopening fails: the armed publication remains
        // uncertain and preserves the original archive and final target.
        let raw=File::options().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OVERLAPPED|FILE_FLAG_OPEN_REPARSE_POINT).open(&dest)?;
        let file=unsafe{cloudsync_transfer_io::file::Exclusive::from_overlapped(raw)}?;
        let lease=Self{file,_parents,physical,_retained_predecessor,expected:identity};
        let _=lease.physical()?;
        cloudsync_base::managed_local_security::locked_path_matches(&lease.file,&dest)?;
        let meta=lease.file.metadata()?;
        ensure!(meta.is_file()&&meta.len()==expected.size&&meta.creation_time()==before.creation_time()
          &&meta.file_attributes()==before.file_attributes(),
          "history published identity metadata changed after close");
        // Last write timestamp can also finalize on writable CLOSE; only the
        // actual read-only post-close stamp is committed.
        let stamp=lease.baseline_stamp(expected)?;
        let version=cloudsync_transfer_io::source::ordinary_generation_exclusive(&lease.file)?;
        let actual=cloudsync_base::ordinary_file::copy_checked(&mut lease.file.reader(),&mut std::io::sink(),expected.size)?;
        ensure!(&actual==expected&&lease.baseline_stamp(expected)?==stamp
          &&cloudsync_transfer_io::source::ordinary_generation_exclusive(&lease.file)?==version,
          "history published content or generation changed after close");
        cloudsync_base::managed_local_security::locked_path_matches(&lease.file,&dest)?;
        let physical=lease.physical()?.to_owned();
        let receipt=cloudsync_base::remote_history::HistoryObjectReceipt{relative:logical.into(),object_id:physical,object_version:version,stored_bytes:Some(stamp.size)};
        Ok((lease,receipt))
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn verify_history_publication_receipt(&self,root:&Path,logical:&str,stored:&str,expected:&cloudsync_base::ordinary_file::Identity)
      ->Result<cloudsync_base::remote_history::HistoryObjectReceipt>{
        ensure!(cloudsync_base::extension_rules::ordinary_files_namespace_path(logical)?==stored,"history publication stored path differs");
        let dest=local_path(root,stored)?;
        cloudsync_base::managed_local_security::locked_path_matches(&self.file,&dest)?;
        let stamp=self.baseline_stamp(expected)?;
        let physical=self.physical()?.to_owned();
        let object_version=cloudsync_transfer_io::source::ordinary_generation_exclusive(&self.file)?;
        cloudsync_base::managed_local_security::locked_path_matches(&self.file,&dest)?;
        Ok(cloudsync_base::remote_history::HistoryObjectReceipt{relative:logical.into(),object_id:physical,object_version,stored_bytes:Some(stamp.size)})
    }
    /// Recovery of a positively settled publication only: read back exact
    /// already-committed content under the held destination without replay.
    #[cfg(windows)]
    #[doc(hidden)] pub fn open_committed_history(root:&Path,logical:&str,stored:&str,expected:&cloudsync_base::ordinary_file::Identity,
      committed:&cloudsync_base::remote_history::HistoryObjectReceipt)->Result<Self>{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OVERLAPPED,FILE_FLAG_OPEN_REPARSE_POINT};
        let(dest,parents)=direct_local_path_lease(root,stored)?.context("confirmed publication ancestor absent")?;
        let raw=File::options().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OVERLAPPED|FILE_FLAG_OPEN_REPARSE_POINT).open(&dest)?;
        let file=unsafe{cloudsync_transfer_io::file::Exclusive::from_overlapped(raw)}?;
        let lease=Self{file,_parents:parents,physical:committed.object_id.clone(),_retained_predecessor:None,expected:expected.clone()};
        ensure!(&lease.verify_history_publication_receipt(root,logical,stored,expected)?==committed,"confirmed publication native receipt changed");
        Ok(lease)
    }
    /// Stream the exact held committed object into its one final destination
    /// stage or bounded sink. Positive B3 and native version before/after
    /// body are mandatory; no wire spool or path re-open.
    #[cfg(windows)]
    #[doc(hidden)] pub fn stream_committed_history(&self,root:&Path,logical:&str,stored:&str,expected:&cloudsync_base::ordinary_file::Identity,
      committed:&cloudsync_base::remote_history::HistoryObjectReceipt,mut out:&mut dyn Write)->Result<cloudsync_base::ordinary_file::Identity>{
        ensure!(&self.verify_history_publication_receipt(root,logical,stored,expected)?==committed,"confirmed publication native receipt changed");
        let actual=cloudsync_base::ordinary_file::copy_checked(&mut self.file.reader(),&mut out,expected.size)?;
        ensure!(&actual==expected&&&self.verify_history_publication_receipt(root,logical,stored,expected)?==committed,"confirmed publication content changed");
        Ok(actual)
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn reobserve_committed_history(root:&Path,logical:&str,stored:&str,expected:&cloudsync_base::ordinary_file::Identity,
      committed:&cloudsync_base::remote_history::HistoryObjectReceipt)->Result<Self>{
        let lease=Self::open_committed_history(root,logical,stored,expected,committed)?;
        lease.stream_committed_history(root,logical,stored,expected,committed,&mut std::io::sink())?;
        Ok(lease)
    }
    #[doc(hidden)] pub fn baseline_stamp(&self,expected:&cloudsync_base::ordinary_file::Identity)->Result<Stat>{
        #[cfg(windows)]
        {
            ensure!(&self.expected==expected,"Direct baseline content differs from verified publication");
            let _=self.physical()?;
            let m=self.file.metadata()?;
            ensure!(m.is_file()&&m.len()==expected.size,"Direct held publication length changed");
            let modified=m.modified().ok().and_then(|t|t.duration_since(std::time::UNIX_EPOCH).ok()).map(|t|t.as_nanos().to_string());
            Ok(Stat{file:true,size:m.len(),modified})
        }
        #[cfg(not(windows))]
        {let _=expected;bail!("Direct qualified local publication unavailable")}
    }
}
#[cfg(windows)]
fn direct_local_publish_new(root:&Path,p:&str,source:&Path,expected:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch,
    held_source:Option<&cloudsync_base::upload_source::StableUploadSource>, mut wire:Option<&mut dyn Read>, expected_parent:Option<&str>)->Result<DirectPublishedLease>{
    let Some((dest,parents))=direct_local_path_lease(root,p)? else{bail!("Direct publish parent absent")};
    // A management publication must consume the actual preflight parent
    // native identity, not merely reopen a same-named destination. These
    // existing ancestor handles deny DELETE through final projection.
    if let Some(expected)=expected_parent{
        ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("Direct bound publish parent")?)?==expected,
            "Direct bound publication parent changed");
    }
    ensure!(fs::symlink_metadata(&dest).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        "Direct new target already exists or is unknown; no replacement");
    let parent=dest.parent().context("Direct publish parent")?;
    let stage_path=parent.join(format!(".cloudsync-upload-{}",cloudsync_base::model::new_id()));
    // create_new, regular single-link, non-reparse, read/write/DELETE
    // handle with share_mode(0); no reopening of a path to adopt identity.
    let stage=cloudsync_base::managed_local_security::open_move_io(&stage_path,true)?;
    let prepare=(||->Result<String>{
        let id=direct_local_file_id(&stage)?;
        let actual=if let Some(reader)=wire.as_mut(){
            cloudsync_base::ordinary_file::copy_checked(reader,&mut stage.writer(),expected.size)?
        }else{
            let input=match held_source{Some(s)=>s.open_reader()?,None=>File::open(source)?};
            cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&input)?,&mut stage.writer(),expected.size)?
        };
        if &actual!=expected{
            if held_source.is_some(){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
            bail!("Direct source differs from staged identity")
        }
        if let Some(s)=held_source{s.verify_unchanged()?;}
        cloudsync_transfer_io::file::sync(&stage)?;
        let readback=cloudsync_base::ordinary_file::copy_checked(&mut stage.reader(),&mut std::io::sink(),expected.size)?;
        ensure!(&readback==expected&&direct_local_file_id(&stage)?==id,"Direct publication stage changed");
        if let Some(s)=held_source{s.verify_unchanged()?;}
        Ok(id)
    })();
    let physical=match prepare{
        Ok(p)=>p,
        Err(e)=>{
            // Only the never-published newly owned handle may be disposed.
            if cloudsync_base::managed_local_security::delete_locked(&stage).is_err(){
                return Err(e.context("Direct preparation failed; owned stage retained"));
            }
            return Err(e)
        }
    };
    // Actual native FileRenameInfo with ReplaceIfExists=0; this routine also
    // verifies the resulting path using the still-held source handle.
    // Any uncertain outcome retains both candidate/target; never clean up a
    // pathname or invoke an overwrite fallback.
    dispatch.begin();
    cloudsync_base::managed_local_security::rename_locked(&stage,&dest)?;
    ensure!(direct_local_file_id(&stage)?==physical,"Direct published stage identity changed");
    cloudsync_base::model::sync_dir(parent)?;
    Ok(DirectPublishedLease{file:stage,_parents:parents,physical,expected:expected.clone(),_retained_predecessor:None})
}
// Bidir Local replacement moves the verified predecessor itself to history;
// it never copies an old name then overwrites a potentially newer pathname.
#[cfg(windows)]
fn direct_local_publish_replacement(root:&Path,p:&str,source:&Path,desired:&cloudsync_base::ordinary_file::Identity,
    prior:&DirectRemoteObservation,op_id:&str,dispatch:&DirectDispatch,
    held_source:Option<&cloudsync_base::upload_source::StableUploadSource>,mut wire:Option<&mut dyn Read>)->Result<Option<DirectPublishedLease>>{
    checked_relative(p)?;
    ensure!(p.starts_with("files/")&&op_id.len()==32&&op_id.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)),
        "invalid Local peer replacement scope");
    let Some(prior_physical)=prior.local_file_id.as_deref() else{return Ok(None)};
    let Some((dest,mut parents))=direct_local_path_lease(root,p)? else{return Ok(None)};
    let (_,metadata_parents)=direct_local_path_lease(root,".cloudsync-direct/owner.json")?
        .context("missing Local peer metadata parent")?;
    parents.extend(metadata_parents);
    let archive_dir=root.join(".cloudsync-direct/bidirectional-archive");
    match fs::create_dir(&archive_dir){
        Ok(())=>{},
        Err(error) if error.kind()==std::io::ErrorKind::AlreadyExists=>{},
        Err(error)=>return Err(error.into()),
    }
    let archive_rel=format!(".cloudsync-direct/bidirectional-archive/previous-{op_id}");
    let (archive,archive_parents)=direct_local_path_lease(root,&archive_rel)?.context("missing Local peer archive parent")?;
    parents.extend(archive_parents);
    ensure!(fs::symlink_metadata(&archive).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        "Local peer archive occupied or unknown; preserve it");
    let parent=dest.parent().context("missing Local peer target parent")?;
    let candidate=parent.join(format!(".cloudsync-upload-{op_id}-candidate"));
    let stage=cloudsync_base::managed_local_security::open_move_io(&candidate,true)?;
    let physical=direct_local_file_id(&stage)?;
    // Nothing was published or moved until `dispatch.begin()`. Every way out before
    // it removes the candidate: another program may hold the target for hours, and
    // each attempt would leave a full copy behind.
    let prepare=(||->Result<Option<cloudsync_transfer_io::file::Exclusive>>{
        let actual=if let Some(reader)=wire.as_mut(){
            cloudsync_base::ordinary_file::copy_checked(reader,&mut stage.writer(),desired.size)?
        }else{
            let source=match held_source{Some(s)=>s.open_reader()?,None=>File::open(source)?};
            cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&source)?,&mut stage.writer(),desired.size)?
        };
        if &actual!=desired{
            if held_source.is_some(){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
            bail!("Local peer staged source changed")
        }
        if let Some(s)=held_source{s.verify_unchanged()?;}
        cloudsync_transfer_io::file::sync(&stage)?;
        let readback=cloudsync_base::ordinary_file::copy_checked(&mut stage.reader(),&mut std::io::sink(),desired.size)?;
        ensure!(&readback==desired&&direct_local_file_id(&stage)?==physical,"Local peer publication stage changed");
        let old=cloudsync_base::managed_local_security::open_move_io(&dest,false)?;
        if direct_local_file_id(&old)?!=prior_physical||old.metadata()?.len()!=prior.identity.size{return Ok(None)}
        let actual_old=cloudsync_base::ordinary_file::copy_checked(&mut old.reader(),&mut std::io::sink(),prior.identity.size)?;
        if actual_old!=prior.identity||direct_local_file_id(&old)?!=prior_physical{return Ok(None)}
        if let Some(s)=held_source{s.verify_unchanged()?;}
        Ok(Some(old))
    })();
    let old=match prepare{
        Ok(Some(old))=>old,
        Ok(None)=>{cloudsync_base::managed_local_security::delete_locked(&stage)?;return Ok(None)}
        Err(error)=>{
            if cloudsync_base::managed_local_security::delete_locked(&stage).is_err(){return Err(error.context("owned candidate retained"))}
            return Err(error)
        }
    };
    // Both no-replace moves use exclusively held files. If interrupted,
    // candidate and predecessor remain recoverable; never overwrite a recreated target.
    dispatch.begin();
    cloudsync_base::managed_local_security::rename_locked(&old,&archive)?;
    cloudsync_base::managed_local_security::rename_locked(&stage,&dest)?;
    cloudsync_base::model::sync_dir(parent)?;
    cloudsync_base::model::sync_dir(&archive_dir)?;
    Ok(Some(DirectPublishedLease{file:stage,_parents:parents,physical,expected:desired.clone(),_retained_predecessor:Some(old)}))
}
#[cfg(windows)]
#[doc(hidden)] pub struct DirectPeerArchiveLease{_file:cloudsync_transfer_io::file::Exclusive,_parents:Vec<File>}
#[cfg(windows)]
fn direct_local_peer_delete(root:&Path,p:&str,prior:&DirectRemoteObservation,op_id:&str,dispatch:&DirectDispatch)->Result<Option<DirectPeerArchiveLease>>{
    checked_relative(p)?;
    ensure!(p.starts_with("files/")&&op_id.len()==32&&op_id.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)),
        "invalid Local peer deletion scope");
    let Some(prior_physical)=prior.local_file_id.as_deref() else{return Ok(None)};
    let Some((target,mut parents))=direct_local_path_lease(root,p)? else{return Ok(None)};
    let (_,metadata_parents)=direct_local_path_lease(root,".cloudsync-direct/owner.json")?
        .context("missing Local peer metadata parent")?;
    parents.extend(metadata_parents);
    let archive_dir=root.join(".cloudsync-direct/bidirectional-archive");
    match fs::create_dir(&archive_dir){
        Ok(())=>{},
        Err(error) if error.kind()==std::io::ErrorKind::AlreadyExists=>{},
        Err(error)=>return Err(error.into()),
    }
    let archive_rel=format!(".cloudsync-direct/bidirectional-archive/deleted-{op_id}");
    let (archive,archive_parents)=direct_local_path_lease(root,&archive_rel)?.context("missing Local peer archive parent")?;
    parents.extend(archive_parents);
    ensure!(fs::symlink_metadata(&archive).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        "Local peer archive occupied or unknown; preserve it");
    let held=cloudsync_base::managed_local_security::open_move_io(&target,false)?;
    if direct_local_file_id(&held)?!=prior_physical||held.metadata()?.len()!=prior.identity.size{return Ok(None)}
    let actual=cloudsync_base::ordinary_file::copy_checked(&mut held.reader(),&mut std::io::sink(),prior.identity.size)?;
    if actual!=prior.identity||direct_local_file_id(&held)?!=prior_physical{return Ok(None)}
    dispatch.begin();
    cloudsync_base::managed_local_security::rename_locked(&held,&archive)?;
    cloudsync_base::model::sync_dir(target.parent().context("missing Local target parent")?)?;
    cloudsync_base::model::sync_dir(&archive_dir)?;
    Ok(Some(DirectPeerArchiveLease{_file:held,_parents:parents}))
}
impl Store {
    /// Qualified, native no-clobber publication for a new Local entry only.
    /// No token is produced by an unqualified ordinary overwrite or by any
    /// remotely observed same-content replacement.
    pub(crate) fn direct_publish_local_new(&self,p:&str,source:&Path,
        expected:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch)->Result<Option<DirectPublishedLease>>{
        #[cfg(windows)]
        if let Self::Local(root)=self {
            checked_relative(p)?;
            if let Some((parent,_))=p.rsplit_once('/'){self.mkdir(parent)?;}
            return Ok(Some(direct_local_publish_new(root,p,source,expected,dispatch,None,None,None)?))
        }
        let _=(p,source,expected,dispatch);
        Ok(None)
    }
    /// Same final native stage and no-clobber move, conditioned on an
    /// already verified real destination parent; never creates ancestors.
    #[cfg(windows)]
    #[doc(hidden)] pub fn direct_publish_local_new_bound_parent(&self,p:&str,parent_id:&str,source:&cloudsync_base::upload_source::StableUploadSource,
        expected:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch)->Result<DirectPublishedLease>{
        let Self::Local(root)=self else{bail!("actual bound Local publisher unavailable")};
        checked_relative(p)?;
        ensure!(!parent_id.is_empty(),"bound publication parent identity absent");
        direct_local_publish_new(root,p,source.path(),expected,dispatch,Some(source),None,Some(parent_id))
    }
    /// Same existing final native stage, streaming prepared wire reader,
    /// and exact held destination parent. Never creates a missing parent or
    /// falls back to an ordinary overwrite after unknown publication.
    #[cfg(windows)]
    pub(crate) fn direct_publish_local_new_wire_bound_parent(&self,p:&str,parent_id:&str,source:&cloudsync_base::upload_source::StableUploadSource,
        expected:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch,wire:&mut dyn Read)->Result<DirectPublishedLease>{
        let Self::Local(root)=self else{bail!("actual bound Local wire publisher unavailable")};
        checked_relative(p)?;
        ensure!(!parent_id.is_empty(),"bound wire publication parent identity absent");
        direct_local_publish_new(root,p,source.path(),expected,dispatch,Some(source),Some(wire),Some(parent_id))
    }
    #[doc(hidden)] pub fn direct_publish_local_new_checked(&self,p:&str,source:&cloudsync_base::upload_source::StableUploadSource,
        expected:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch)->Result<Option<DirectPublishedLease>>{
        #[cfg(windows)]
        if let Self::Local(root)=self{
            checked_relative(p)?;
            if let Some((parent,_))=p.rsplit_once('/'){self.mkdir(parent)?;}
            return Ok(Some(direct_local_publish_new(root,p,source.path(),expected,dispatch,Some(source),None,None)?))
        }
        let _=(p,source,expected,dispatch);
        Ok(None)
    }
    #[doc(hidden)] pub fn direct_publish_local_new_wire(&self,p:&str,source:&cloudsync_base::upload_source::StableUploadSource,
        expected:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch,wire:&mut dyn Read)->Result<Option<DirectPublishedLease>>{
        #[cfg(windows)]
        if let Self::Local(root)=self{
            checked_relative(p)?;
            if let Some((parent,_))=p.rsplit_once('/'){self.mkdir(parent)?;}
            return Ok(Some(direct_local_publish_new(root,p,source.path(),expected,dispatch,Some(source),Some(wire),None)?));
        }
        let _=(p,source,expected,dispatch,wire);
        Ok(None)
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn direct_publish_local_peer_replacement(&self,p:&str,source:&Path,desired:&cloudsync_base::ordinary_file::Identity,
        prior:&DirectRemoteObservation,op_id:&str,dispatch:&DirectDispatch)->Result<Option<DirectPublishedLease>>{
        let Self::Local(root)=self else{bail!("Local peer replacement requires Local backend")};
        direct_local_publish_replacement(root,p,source,desired,prior,op_id,dispatch,None,None)
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn direct_publish_local_peer_replacement_checked(&self,p:&str,source:&cloudsync_base::upload_source::StableUploadSource,desired:&cloudsync_base::ordinary_file::Identity,
        prior:&DirectRemoteObservation,op_id:&str,dispatch:&DirectDispatch,wire:Option<&mut dyn Read>)->Result<Option<DirectPublishedLease>>{
        let Self::Local(root)=self else{bail!("Local peer replacement requires Local backend")};
        direct_local_publish_replacement(root,p,source.path(),desired,prior,op_id,dispatch,Some(source),wire)
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn local_peer_replacement_archive(&self,op_id:&str)->Result<Option<cloudsync_base::ordinary_file::Identity>>{
        let Self::Local(_)=self else{bail!("Local peer archive requires Local backend")};
        ensure!(op_id.len()==32&&op_id.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)),
            "invalid Local peer history operation");
        Ok(self.observe_direct_verified(&format!(".cloudsync-direct/bidirectional-archive/previous-{op_id}"),4*1024*1024*1024)?.map(|v|v.identity))
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn direct_archive_local_peer_delete(&self,p:&str,prior:&DirectRemoteObservation,op_id:&str,dispatch:&DirectDispatch)->Result<Option<DirectPeerArchiveLease>>{
        let Self::Local(root)=self else{bail!("Local peer removal requires Local backend")};
        direct_local_peer_delete(root,p,prior,op_id,dispatch)
    }
    #[cfg(windows)]
    fn local_peer_archive_present(&self,kind:&str,op_id:&str)->Result<bool>{
        let Self::Local(root)=self else{bail!("Local peer archive requires Local backend")};
        ensure!(matches!(kind,"previous"|"deleted")&&op_id.len()==32&&op_id.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)),
            "invalid Local peer archive operation");
        let path=local_path(root,&format!(".cloudsync-direct/bidirectional-archive/{kind}-{op_id}"))?;
        // Wrong type, unknown or occupied history is never absence.
        match fs::symlink_metadata(path){
            Ok(_)=>Ok(true),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
            Err(e)=>Err(e.into()),
        }
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn local_peer_delete_archive_present(&self,op_id:&str)->Result<bool>{
        self.local_peer_archive_present("deleted",op_id)
    }
    #[cfg(windows)]
    #[doc(hidden)] pub fn local_peer_replacement_archive_present(&self,op_id:&str)->Result<bool>{
        self.local_peer_archive_present("previous",op_id)
    }
    /// Return `true` when this store supports qualified identity-bound remote
    /// file deletion in Direct one-way mode (currently Local storage; remote
    /// S3/WebDAV/SFTP/FTP backends retain deleted files rather than stranding
    /// `client_pending`).
    #[doc(hidden)] pub fn direct_identity_delete_supported(&self)->bool{
        matches!(self,Self::Local(_))
    }
    #[doc(hidden)] pub fn direct_prepare_delete(&self,p:&str,expected:&cloudsync_base::ordinary_file::Identity,
        physical:Option<&str>)->Result<Option<DirectDeleteLease>>{
        #[cfg(windows)]
        if let Self::Local(root)=self {
            let physical=physical.context("Direct legacy baseline has no verified physical delete identity")?;
            return direct_local_delete_lease(root,p,expected,physical)
        }
        let _=(p,expected,physical);
        // S3 may have native conditional delete, but no qualified endpoint
        // receipt and persisted condition token are installed in this path.
        // SFTP v3 check/unlink and FTP/WebDAV ordinary delete are not atomic.
        bail!("Direct identity-bound delete unavailable for this backend; preserve object and pending baseline")
    }
}
#[cfg(all(test,windows))]
#[test]
fn bidirectional_local_peer_held_replace_rejects_new_generation_and_retains_archive()->Result<()>{
    let temp=tempfile::tempdir()?;
    let root=temp.path().join("peer");fs::create_dir(&root)?;
    fs::create_dir(root.join("files"))?;fs::create_dir(root.join(".cloudsync-direct"))?;
    let root=root.canonicalize()?;let store=Store::Local(root.clone());
    let item=root.join("files/item");let old_elsewhere=temp.path().join("old");
    let src=temp.path().join("source");fs::write(&item,b"predecessor")?;fs::write(&src,b"new-version")?;
    let desired=cloudsync_base::ordinary_file::Identity{size:11,digest:cloudsync_base::model::digest(b"new-version")};
    let prior=store.observe_direct_verified("files/item",64)?.context("missing predecessor")?;
    fs::rename(&item,&old_elsewhere)?;fs::write(&item,b"predecessor")?;
    let op1="0123456789abcdef0123456789abcdef";
    assert!(store.direct_publish_local_peer_replacement("files/item",&src,&desired,&prior,op1,&Default::default())?.is_none());
    assert_eq!(fs::read(&item)?,b"predecessor");
    assert_eq!(fs::read(&old_elsewhere)?,b"predecessor");
    assert!(!root.join(format!(".cloudsync-direct/bidirectional-archive/previous-{op1}")).exists());
    let prior=store.observe_direct_verified("files/item",64)?.context("missing current")?;
    let op2="1123456789abcdef0123456789abcdef";
    let archive=root.join(format!(".cloudsync-direct/bidirectional-archive/previous-{op2}"));
    let lease=store.direct_publish_local_peer_replacement("files/item",&src,&desired,&prior,op2,&Default::default())?.context("verified replacement refused")?;
    assert_eq!(lease.baseline_stamp(&desired)?.size,desired.size);
    assert!(fs::rename(&item,temp.path().join("blocked-target")).is_err());
    assert!(fs::rename(&archive,temp.path().join("blocked-archive")).is_err());
    drop(lease);
    assert_eq!(fs::read(&item)?,b"new-version");
    assert_eq!(fs::read(&archive)?,b"predecessor");
    assert_eq!(store.local_peer_replacement_archive(op2)?.context("archive missing")?,prior.identity);
    Ok(())
}
/// Before the old file is moved, every failure leaves the folder as it was. The
/// same operation can then run again.
#[cfg(debug_assertions)]
#[cfg(all(test,windows))]
#[test]
fn a_failed_identity_bound_publication_leaves_nothing_behind()->Result<()>{
    use cloudsync_transfer_io::fault::{arm,hold_open,Fault};
    let new=vec![b'n';300_000];
    let desired=cloudsync_base::ordinary_file::Identity{size:new.len() as u64,digest:cloudsync_base::model::digest(&new)};
    for replace in [false,true]{
        // None: another program holds the old file open.
        for fault in [Some(Fault::Full(0)),Some(Fault::Full(200_000)),Some(Fault::NoProgress),Some(Fault::Sync),None]{
            if fault.is_none()&&!replace{continue;}
            let what=format!("replace={replace} {fault:?}");
            let temp=tempfile::tempdir()?;let root=temp.path().join("peer");
            fs::create_dir_all(root.join("files"))?;fs::create_dir(root.join(".cloudsync-direct"))?;
            let root=root.canonicalize()?;let store=Store::Local(root.clone());
            let item=root.join("files/item");let source=temp.path().join("source");fs::write(&source,&new)?;
            if replace{fs::write(&item,b"old")?;}
            let prior=store.observe_direct_verified("files/item",64)?;
            let publish=||->Result<bool>{Ok(match &prior{
                Some(prior)=>store.direct_publish_local_peer_replacement("files/item",&source,&desired,prior,"0123456789abcdef0123456789abcdef",&Default::default())?,
                None=>store.direct_publish_local_new("files/item",&source,&desired,&Default::default())?,
            }.is_some())};
            let names=||fs::read_dir(root.join("files")).unwrap().map(|e|e.unwrap().file_name()).collect::<Vec<_>>();
            let before=names();
            {
                let _held=fault.is_none().then(||hold_open(&item)).transpose()?;
                let disk=fault.map(|fault|arm(&root,fault));
                assert!(publish().is_err(),"{what} was not reported");
                assert!(disk.is_none_or(|disk|disk.hits()>0),"{what} did not happen");
                assert_eq!(names(),before,"{what}");
                if replace{assert_eq!(fs::read(&item)?,b"old","{what}");}
            }
            assert!(publish()?,"{what}: the retry was refused");
            assert!(fs::read(&item)?==new,"{what}");
            assert_eq!(names(),["item"],"{what}");
        }
    }
    Ok(())
}
#[cfg(all(test,windows))]
#[test]
fn bidirectional_local_peer_delete_rejects_same_bytes_new_generation()->Result<()>{
    let temp=tempfile::tempdir()?;let root=temp.path().join("peer");
    fs::create_dir(&root)?;fs::create_dir(root.join("files"))?;
    fs::create_dir(root.join(".cloudsync-direct"))?;
    let root=root.canonicalize()?;let store=Store::Local(root.clone());
    let item=root.join("files/item");let old=temp.path().join("observed");
    fs::write(&item,b"owned predecessor")?;
    let prior=store.observe_direct_verified("files/item",64)?.context("missing prior")?;
    fs::rename(&item,&old)?;fs::write(&item,b"owned predecessor")?;
    let op1="0123456789abcdef0123456789abcdef";
    assert!(store.direct_archive_local_peer_delete("files/item",&prior,op1,&Default::default())?.is_none());
    assert_eq!(fs::read(&item)?,b"owned predecessor");
    assert_eq!(fs::read(&old)?,b"owned predecessor");
    assert!(!store.local_peer_delete_archive_present(op1)?);
    let prior=store.observe_direct_verified("files/item",64)?.context("missing current")?;
    let op2="1123456789abcdef0123456789abcdef";
    let lease=store.direct_archive_local_peer_delete("files/item",&prior,op2,&Default::default())?.context("verified deletion refused")?;
    let archive=root.join(format!(".cloudsync-direct/bidirectional-archive/deleted-{op2}"));
    assert!(!item.exists());assert!(fs::rename(&archive,temp.path().join("blocked")).is_err());
    drop(lease);
    assert_eq!(fs::read(&archive)?,b"owned predecessor");
    assert!(store.local_peer_delete_archive_present(op2)?);
    let wrong="2123456789abcdef0123456789abcdef";
    fs::create_dir(root.join(format!(".cloudsync-direct/bidirectional-archive/deleted-{wrong}")))?;
    assert!(store.local_peer_delete_archive_present(wrong)?);
    fs::create_dir(root.join(format!(".cloudsync-direct/bidirectional-archive/previous-{wrong}")))?;
    assert!(store.local_peer_replacement_archive_present(wrong)?);
    Ok(())
}
#[cfg(all(test,windows))]
#[test]
fn direct_local_parent_name_held_until_last_lease_drops()->Result<()>{
    let t=tempfile::tempdir()?;
    let root=t.path().canonicalize()?;
    let parent=root.join("files");
    let moved=root.join("moved");
    fs::create_dir(&parent)?;
    // Leave the leaf unopened so only the ancestor handles can block rename.
    let (_,first)=direct_local_path_lease(&root,"files/one")?.context("missing first lease")?;
    let (_,second)=direct_local_path_lease(&root,"files/two")?.context("missing sibling lease")?;
    drop(first);
    assert!(fs::rename(&parent,&moved).is_err());
    assert!(parent.is_dir()&&!moved.exists());
    drop(second);
    fs::rename(&parent,&moved)?;
    Ok(())
}
#[cfg(all(test,windows))]
#[test]
fn direct_local_new_publish_token_does_not_adopt_same_byte_replacement()->Result<()>{
    let t=tempfile::tempdir()?;
    let root=t.path().join("remote");fs::create_dir(&root)?;
    let source=t.path().join("source");fs::write(&source,b"same new bytes")?;
    let expected=cloudsync_base::ordinary_file::copy_checked(&mut File::open(&source)?,&mut std::io::sink(),14)?;
    let store=Store::Local(root.canonicalize()?);
    let lease=store.direct_publish_local_new("files/name",&source,&expected,&Default::default())?
        .context("missing actual native publication lease")?;
    let physical=lease.physical()?.to_owned();
    assert_eq!(lease.baseline_stamp(&expected)?.size,expected.size);
    fs::write(root.join("replacement"),b"same new bytes")?;
    // A concurrent pathname replacement before acknowledgement cannot
    // remove the source while the publisher and ancestor lease are held.
    assert!(fs::remove_file(root.join("files/name")).is_err());
    assert_eq!(lease.physical()?,physical);
    drop(lease);
    assert_eq!(fs::read(root.join("files/name"))?,b"same new bytes");
    // After acknowledgement releases the lease, a distinct same-byte
    // physical object still cannot be adopted for the earlier delete pin.
    fs::remove_file(root.join("files/name"))?;
    fs::rename(root.join("replacement"),root.join("files/name"))?;
    assert!(store.direct_prepare_delete("files/name",&expected,Some(&physical)).is_err());
    assert_eq!(fs::read(root.join("files/name"))?,b"same new bytes");
    assert!(store.direct_publish_local_new("files/name",&source,&expected,&Default::default()).is_err());
    assert_eq!(fs::read(root.join("files/name"))?,b"same new bytes");
    Ok(())
}
/// Recognizable upload stage name only, never authority to reclaim an object.
pub(crate) const DIRECT_STAGE:&str=".cloudsync-upload-";
fn required<'a>(opts:&'a HashMap<String,String>,key:&str)->Result<&'a str>{
    Ok(opts.get(key).filter(|s|!s.is_empty()).with_context(||format!("missing storage option {key}"))?)
}
#[derive(Debug)]
#[doc(hidden)] pub struct SftpLockParentDisconnected;
impl std::fmt::Display for SftpLockParentDisconnected{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("SFTP transport disconnected before lock parent mutation")}
}
impl std::error::Error for SftpLockParentDisconnected{}
/// Read the selected SFTP filesystem, never an account quota. Reject other
/// backends before dispatch: opening a local store may create directories.
#[doc(hidden)] pub fn sftp_capacity(config:&Config)->anyhow::Result<Option<(u64,u64)>>{
    ensure!(config.backend=="sftp","SFTP capacity requires an SFTP configuration");
    #[cfg(not(windows))]
    {Ok(None)}
    #[cfg(windows)]
    {
        // Reuse the verified host pair and canonical directory agreement.
        // Suppress capability events so storage-usage emits only its JSON reply.
        let Store::Sftp(s)=open_store(config,true,false,None)? else{
            bail!("SFTP capacity requires a verified SFTP session")
        };
        let native=s.native.as_ref().context("native SFTP session unavailable")?;
        let client=cloudsync_transfer_io::wait(native.lock());
        if !client.caps.statvfs{return Ok(None)}
        let sample=client.capacity_root()?.context("SFTP filesystem capacity could not be verified")?;
        Ok(Some(sample))
    }
}

pub struct Sftp{session:crate::ssh_io::Sftp,root:String,canonical_root:PathBuf,host_binding:String,mapping:Option<sftp_path_mapping::LexicalMapping>,no_replace_rename:std::sync::OnceLock<bool>,#[cfg(windows)] native:Option<tokio::sync::Mutex<crate::sftp_native::NativeSftp>>,#[cfg(windows)] native_binding:Option<(String,crate::sftp_native::Caps)>}
impl Sftp{
    // URL serialization brackets IPv6 literals; OpenSSH known_hosts owns
    // its own port brackets. Keep the canonical bare address for both
    // resolution and the existing exact host-key gate.
    fn endpoint_host(endpoint:&reqwest::Url)->Result<&str>{
        let host=endpoint.host_str().context("SFTP host required")?;
        if let Some(literal)=host.strip_prefix('[').and_then(|h|h.strip_suffix(']')){
            ensure!(literal.parse::<std::net::Ipv6Addr>().is_ok(),"invalid SFTP IPv6 host");
            Ok(literal)
        }else{Ok(host)}
    }
    fn verify_known_host(known:&ssh2::KnownHosts,host:&str,port:u16,key:&[u8])->Result<()>{
        if !matches!(known.check_port(host,port,key),ssh2::CheckResult::Match){return Err(SftpHostIdentityError::Unverified.into());}
        Ok(())
    }
    // Mismatch opt-in requires evidence of a real configured old public key,
    // not a malformed base64/SSH blob that libssh2 may store as text.
    fn valid_known_public_pin(algorithm:&str,blob:&[u8])->Result<bool>{
        fn field<'a>(rest:&mut &'a [u8])->Option<&'a [u8]>{
            let bytes=*rest;
            let length=u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
            let payload=bytes.get(4..)?;
            let part=payload.get(..length)?;
            *rest=payload.get(length..)?;
            Some(part)
        }
        fn positive_mpint(rest:&mut &[u8])->bool{
            field(rest).is_some_and(|v|!v.is_empty()&&v[0]&0x80==0&&
                (v[0]!=0||v.get(1).is_some_and(|next|*next&0x80!=0)))
        }
        let mut rest=blob;
        ensure!(field(&mut rest)==Some(algorithm.as_bytes())&&!rest.is_empty(),"malformed known_hosts public key");
        let valid=match algorithm{
            "ssh-ed25519"=>field(&mut rest).is_some_and(|v|v.len()==32),
            "ssh-rsa"=>positive_mpint(&mut rest)&&positive_mpint(&mut rest),
            "ssh-dss"=>(0..4).all(|_|positive_mpint(&mut rest)),
            "ecdsa-sha2-nistp256"|"ecdsa-sha2-nistp384"|"ecdsa-sha2-nistp521"=>{
                let curve=algorithm.strip_prefix("ecdsa-sha2-").unwrap();
                let coordinate_bytes=match curve{"nistp256"=>32,"nistp384"=>48,_=>66};
                field(&mut rest)==Some(curve.as_bytes())&&field(&mut rest).is_some_and(|point|
                    (point.first()==Some(&4)&&point.len()==1+2*coordinate_bytes)||
                    (matches!(point.first().copied(),Some(2|3))&&point.len()==1+coordinate_bytes))
            },
            // A recognized trusted key is required for the relaxation. An
            // unsupported algorithm in an otherwise readable file isn't it.
            _=>return Ok(false),
        };
        ensure!(valid&&rest.is_empty(),"malformed known_hosts public key");
        Ok(true)
    }
    // libssh2 check_port falls back to a bare host at *any* port. Preserve
    // ordinary strict exact-key matches, but a change must be witnessed by
    // an explicit [host]:port pin (bare host is the standard port 22 only).
    fn verify_changed_known_host(known:&ssh2::KnownHosts,source:&str,host:&str,port:u16,key:&[u8])->Result<()>{
        use base64::Engine as _;
        use ssh2::CheckResult::*;
        let bracketed=format!("[{host}]:{port}");
        let scope=match known.check(&bracketed,key){
            Mismatch=>bracketed.as_str(),
            NotFound if port==22&&matches!(known.check(host,key),Mismatch)=>host,
            _=>return Err(SftpHostIdentityError::Unverified.into()),
        };
        let mut valid_pin=false;
        for line in source.lines(){
            let line=line.trim();
            if line.is_empty()||line.starts_with('#'){continue;}
            let mut parts=line.split_ascii_whitespace();
            let names=parts.next().context("malformed known_hosts entry")?;
            // This relaxation cannot waive revocation/CA or other marker
            // semantics which the ordinary libssh2 parser doesn't prove.
            ensure!(!names.starts_with('@'),"unsupported known_hosts trust marker");
            let algorithm=parts.next().context("malformed known_hosts key type")?;
            let encoded=parts.next().context("missing known_hosts public key")?;
            let pin=base64::engine::general_purpose::STANDARD.decode(encoded).context("malformed known_hosts public key")?;
            if !Self::valid_known_public_pin(algorithm,&pin)?{continue;}
            match known.check(scope,&pin){
                Match=>valid_pin=true,
                Failure=>return Err(SftpHostIdentityError::Unverified.into()),
                _=>{},
            }
        }
        if !valid_pin{return Err(SftpHostIdentityError::Unverified.into());}
        Ok(())
    }
    fn verify_configured_host(session:&ssh2::Session,path:&Path,host:&str,port:u16,key:&[u8],security:cloudsync_base::storage_config::ConnectionSecurity)->Result<()>{
        let mut known=session.known_hosts()?;
        if !security.ignore_tls_certificate_errors{
            known.read_file(path,ssh2::KnownHostFileKind::OpenSSH)?;
            return Self::verify_known_host(&known,host,port,key);
        }
        // Read one immutable snapshot: proof of the trusted old pin and the
        // libssh2 lookup must refer to the same bytes, with any I/O failure
        // and malformed line propagated before authenticating. No trust file
        // is ever written as a side effect of this explicit session opt-in.
        const MAX_KNOWN_HOSTS_BYTES:u64=16*1024*1024;
        let mut source=String::new();
        File::open(path)?.take(MAX_KNOWN_HOSTS_BYTES+1).read_to_string(&mut source)?;
        ensure!(source.len() as u64<=MAX_KNOWN_HOSTS_BYTES,"known_hosts snapshot too large");
        for line in source.lines(){known.read_str(line,ssh2::KnownHostFileKind::OpenSSH)?;}
        match known.check_port(host,port,key){
            ssh2::CheckResult::Match=>Ok(()),
            ssh2::CheckResult::Mismatch=>Self::verify_changed_known_host(&known,&source,host,port,key),
            _=>Err(SftpHostIdentityError::Unverified.into()),
        }
    }
    fn require_reconnect_host_key(key:&[u8],expected:Option<&str>)->Result<()>{
        if let Some(expected)=expected{
            if cloudsync_base::model::digest(key)!=expected{return Err(SftpHostIdentityError::Changed.into());}
        }
        Ok(())
    }
    // A second session cannot select a separately trusted peer. Pin the
    // ordinary authenticated host before native authentication on first open
    // and every reconnect; an old divergent pair is not silently rebound.
    #[cfg(any(windows,test))]
    fn native_expected_host_binding<'a>(ordinary:&'a str,previous_native:Option<&str>)->Result<&'a str>{
        if previous_native.is_some_and(|prior|prior!=ordinary){
            return Err(SftpHostIdentityError::Changed.into())
        }
        Ok(ordinary)
    }
    // Keep resolver order within each family, but alternate families when
    // both are available. Only the configured endpoint's resolved addresses
    // are considered; no extra lookup or independent host identity is added.
    fn ordered_tcp_addresses(addresses:impl IntoIterator<Item=std::net::SocketAddr>)->Vec<std::net::SocketAddr>{
        use std::collections::{HashSet,VecDeque};
        let mut seen=HashSet::new();
        let (mut v4,mut v6)=(VecDeque::new(),VecDeque::new());
        let mut first_v6=None;
        for address in addresses{
            if !seen.insert(address){continue;}
            first_v6.get_or_insert(address.is_ipv6());
            if address.is_ipv6(){v6.push_back(address);}else{v4.push_back(address);}
        }
        let mut prefer_v6=first_v6.unwrap_or(false);
        let mut ordered=Vec::with_capacity(seen.len());
        while !v4.is_empty()||!v6.is_empty(){
            let next=if prefer_v6{v6.pop_front().or_else(||v4.pop_front())}else{v4.pop_front().or_else(||v6.pop_front())};
            if let Some(address)=next{ordered.push(address);}
            prefer_v6=!prefer_v6;
        }
        ordered
    }
    // This helper operates on TCP only. Return the first connected socket
    // immediately; the caller performs handshake, host verification and auth
    // once, outside this retry boundary. Divide the remaining connect budget
    // among untried addresses so a blackholed first family cannot spend all
    // 15 seconds. A single address receives the unchanged full timeout.
    fn connect_tcp_with_budget<T>(
        addresses:&[std::net::SocketAddr],budget:Duration,
        elapsed:impl FnMut()->Duration,
        dial:impl FnMut(&std::net::SocketAddr,Duration)->std::io::Result<T>,
    )->std::io::Result<T>{
        Self::connect_tcp_with_budget_for(addresses,budget,elapsed,dial,"SFTP")
    }
    fn connect_tcp_with_budget_for<T>(
        addresses:&[std::net::SocketAddr],budget:Duration,
        mut elapsed:impl FnMut()->Duration,
        mut dial:impl FnMut(&std::net::SocketAddr,Duration)->std::io::Result<T>,
        protocol:&str,
    )->std::io::Result<T>{
        use std::io::{Error,ErrorKind};
        if addresses.is_empty(){return Err(Error::new(ErrorKind::NotFound,format!("{protocol} host not found")));}
        let mut last_error=None;
        for (index,address) in addresses.iter().enumerate(){
            let remaining=budget.saturating_sub(elapsed());
            if remaining.is_zero(){return Err(Error::new(ErrorKind::TimedOut,format!("{protocol} TCP connection budget exhausted")));}
            let attempts_left=u32::try_from(addresses.len()-index).unwrap_or(u32::MAX);
            let timeout=(remaining/attempts_left).max(Duration::from_nanos(1));
            match dial(address,timeout){
                Ok(connected)=>return Ok(connected),
                Err(error)=>last_error=Some(error),
            }
        }
        Err(last_error.unwrap_or_else(||Error::new(ErrorKind::TimedOut,format!("{protocol} TCP connection budget exhausted"))))
    }
    fn connect_verified_session(opts:&HashMap<String,String>,expected_host:Option<&str>,security:cloudsync_base::storage_config::ConnectionSecurity)->Result<(ssh2::Session,crate::ssh_io::Socket)>{
        let endpoint=reqwest::Url::parse(required(opts,"endpoint")?)?;
        ensure!(endpoint.scheme()=="sftp"&&endpoint.username().is_empty()&&endpoint.password().is_none()&&endpoint.query().is_none()&&endpoint.fragment().is_none()&&matches!(endpoint.path(),""|"/"),"invalid SFTP endpoint");
        let host=Self::endpoint_host(&endpoint)?;
        let port=endpoint.port().unwrap_or(22);
        let addresses=Self::ordered_tcp_addresses(cloudsync_transfer_io::wait(tokio::net::lookup_host((host,port)))?);
        let start=std::time::Instant::now();
        let tcp=Self::connect_tcp_with_budget(&addresses,Duration::from_secs(15),||start.elapsed(),cloudsync_transfer_io::dial)?.into_std()?;
        let control=tcp.try_clone()?;let mut session=ssh2::Session::new()?;
        session.set_tcp_stream(tcp);session.set_timeout(120000);
        let control=crate::ssh_io::Socket::new(&session,control)?;
        control.call(||session.handshake())?;
        let (key,_)=session.host_key().context("missing SSH host key")?;
        Self::verify_configured_host(&session,Path::new(required(opts,"known_hosts")?),host,port,key,security)?;
        // Known-host policy may admit a changed configured pin for a newly
        // established connection. An active reconnect/pair still has to
        // prove the exact already authenticated actual identity before auth;
        // a different generation must not resume an unknown mutation.
        Self::require_reconnect_host_key(key,expected_host)?;
        let user=required(opts,"user")?;
        if let Some(key)=opts.get("private_key"){
            control.call(||session.userauth_pubkey_file(user,None,Path::new(key),opts.get("passphrase").map(String::as_str)))?;
        }else{let password=required(opts,"password")?;control.call(||session.userauth_password(user,password))?;}
        ensure!(session.authenticated(),"SFTP authentication failed");
        Ok((session,control))
    }
    fn connect(opts:&HashMap<String,String>,direct:bool,report:bool,previous:Option<&Self>,mapping:Option<sftp_path_mapping::LexicalMapping>,security:cloudsync_base::storage_config::ConnectionSecurity)->Result<Self>{
        // A private alternate caller must not bypass Direct admission.
        ensure!(!direct,"{DIRECT_SFTP_CONFINEMENT_HOLD}");
        let (session,control)=Self::connect_verified_session(opts,previous.map(|old|old.host_binding.as_str()),security)?;
        let host_binding=cloudsync_base::model::digest(session.host_key().context("missing verified SSH host key")?.0);
        let sftp=crate::ssh_io::Sftp::open_session(&session,control)?;
        let root=required(opts,"root")?.to_owned();
        ensure!(root.starts_with('/')&&!root.contains('\\')&&!root.chars().any(char::is_control),"SFTP root must be absolute");
        let root=if root.is_empty(){"/".to_owned()}else{root};
        ensure!(sftp.stat(Path::new(&root))?.is_dir(),"SFTP root must exist");
        let mapped_root=mapping.as_ref().map(|m|m.mapped_root()).transpose()?;
        let canonical_root=sftp.realpath(Path::new(&root))?;
        ensure!(canonical_root.to_str().is_some_and(|p|!p.is_empty()&&!p.chars().any(char::is_control)),"invalid canonical SFTP root");
        if let Some(expected_mapped)=&mapped_root{
            #[cfg(windows)]
            let matches_scope=crate::sftp_native::same_sftp_canonical(&canonical_root,Path::new(&root))
                ||crate::sftp_native::same_sftp_canonical(&canonical_root,Path::new(expected_mapped));
            #[cfg(not(windows))]
            let matches_scope=canonical_root==Path::new(&root)||canonical_root==Path::new(expected_mapped);
            ensure!(matches_scope,"SFTP canonical root conflicts with configured SFTP/SSH mapping roots");
        }
        #[cfg(windows)]
        let (native,native_binding)=if direct&&previous.is_none_or(|old|old.native_binding.is_some()){
            // No new native session is automatically opened for a prior
            // non-native connection. If already present, use its own old pin.
            let prior_native=previous.and_then(|old|old.native_binding.as_ref().map(|(binding,_)|binding.as_str()));
            let expected_native=Self::native_expected_host_binding(&host_binding,prior_native)?;
            match Self::connect_verified_session(opts,Some(expected_native),security).and_then(|(session,control)|{
                let binding=cloudsync_base::model::digest(session.host_key().context("missing verified native SSH host key")?.0);
                ensure!(binding==expected_native,"native SFTP paired host identity changed");
                let client=crate::sftp_native::NativeSftp::open_with_mapped_root(session,control,&root,mapped_root.as_deref())?;
                // Each session separately checks the configured/mapped root.
                // Require agreement of the actual canonical observations before
                // exposing native capabilities, capacity or any native operation.
                crate::sftp_native::require_paired_canonical_root(&canonical_root,client.canonical_root())?;
                Ok((client,binding))
            }){
                Ok((client,binding))=>{
                    let caps=client.caps;
                    if report{
                        let capacity=client.capacity_root().ok().flatten();
                        let mut info=serde_json::json!({"native_session":true,"copy_data":caps.copy_data,"fsync":caps.fsync,"statvfs":caps.statvfs,"posix_rename":caps.posix_rename});
                        if let Some((total,avail))=capacity{info["capacity_bytes"]=serde_json::json!(total);info["available_bytes"]=serde_json::json!(avail);}
                        if let (Some(m),Some(mr))=(mapping.as_ref(),mapped_root.as_ref()){
                            info["mapping"]=serde_json::json!({"sftp_root":m.selected_root(),"sftp_mapping_root":m.visible_root(),"ssh_mapping_root":m.host_root(),"ssh_mapped_root":mr,"canonical_root":client.canonical_root().to_string_lossy()});
                        }
                        println!("SYNC SFTP CAPABILITIES {info}");
                    }
                    (Some(tokio::sync::Mutex::new(client)),Some((binding,caps)))
                },
                Err(error) if previous.is_some()=>return Err(error.context("native SFTP reconnect failed")),
                Err(_)=>{if report{println!("SYNC SFTP CAPABILITIES {}",serde_json::json!({"native_session":false,"copy_data":false,"fsync":false,"statvfs":false,"posix_rename":false}));eprintln!("SYNC SFTP NATIVE UNAVAILABLE; existing-file replacements require verified native support");}(None,None)}
            }
        }else{(None,None)};
        #[cfg(not(windows))]if direct&&report{println!("SYNC SFTP CAPABILITIES {}",serde_json::json!({"native_session":false,"copy_data":false,"fsync":false,"statvfs":false,"posix_rename":false}));}
        Ok(Self{session:sftp,root,canonical_root,host_binding,mapping,no_replace_rename:std::sync::OnceLock::new(),#[cfg(windows)]native,#[cfg(windows)]native_binding})
    }
    fn path(&self,p:&str)->PathBuf{
        // Construct the remote path without applying Windows path separators.
        PathBuf::from(if p.is_empty(){self.root.clone()}else{format!("{}/{p}",self.root.trim_end_matches('/'))})
    }
    fn stat(&self,p:&str)->Result<Option<Stat>>{
        match self.session.lstat(&self.path(p)){
            Ok(m)=>{ensure!(m.is_file()||m.is_dir(),"unsupported SFTP file type");Ok(Some(Stat{file:m.is_file(),size:m.size.unwrap_or(0),modified:m.mtime.map(|t|t.to_string())}))}
            Err(e) if e.code()==ssh2::ErrorCode::SFTP(2)=>Ok(None),
            Err(e)=>Err(e.into()),
        }
    }
    fn mkdir(&self,p:&str)->Result<()>{self.mkdir_impl(p,false)}
    fn mkdir_impl(&self,p:&str,lock_parent:bool)->Result<()>{
        let mut path=String::new();
        for (index,part) in p.split('/').enumerate(){
            if !path.is_empty(){path.push('/');}path.push_str(part);
            // Existing first STAT is read-only; mark only this lock-parent call,
            // before a potential mkdir or lock-ticket mutation.
            let observed=self.stat(&path).map_err(|e|{
                if lock_parent&&index==0&&e.chain().any(|e|e.downcast_ref::<ssh2::Error>().is_some_and(|e|e.code()==ssh2::ErrorCode::Session(-7))){
                    e.context(SftpLockParentDisconnected)
                }else{e}
            })?;
            match observed{
                Some(s)=>ensure!(!s.file,"SFTP parent is not a directory"),
                None=>{
                    if let Err(error)=self.session.mkdir(&self.path(&path),0o700){
                        match self.stat(&path)?{
                            Some(s)=>ensure!(!s.file,"SFTP parent is not a directory"),
                            None=>return Err(error.into()),
                        }
                    }
                },
            }
        }
        Ok(())
    }
}
// Hash exactly the admitted bytes handed to native STOR; do not reopen
// the local path to guess which version was sent. Require a real EOF.
struct FtpUploadReader<R>{inner:R,expected:u64,remaining:u64,hash:blake3::Hasher,eof:bool}
impl<R:Read> FtpUploadReader<R>{
    fn new(inner:R,size:u64)->Self{Self{inner,expected:size,remaining:size,hash:blake3::Hasher::new(),eof:false}}
    fn finish(self,sent:u64)->Result<cloudsync_base::ordinary_file::Identity>{
        ensure!(self.remaining==0&&self.eof&&sent==self.expected,"FTP upload source length not confirmed");
        Ok(cloudsync_base::ordinary_file::Identity{size:self.expected,digest:self.hash.finalize().to_hex().to_string()})
    }
}
impl<R:Read> Read for FtpUploadReader<R>{
    fn read(&mut self,buf:&mut [u8])->std::io::Result<usize>{
        use std::io::{Error,ErrorKind};
        if buf.is_empty(){return Ok(0)}
        if self.remaining==0{
            if !self.eof{
                let mut extra=[0u8;1];
                if self.inner.read(&mut extra)?!=0{return Err(Error::new(ErrorKind::InvalidData,"FTP upload source exceeds admitted size"))}
                self.eof=true;
            }
            return Ok(0)
        }
        let take=self.remaining.min(buf.len() as u64) as usize;
        let n=self.inner.read(&mut buf[..take])?;
        if n==0{return Err(Error::new(ErrorKind::UnexpectedEof,"FTP upload source shorter than admitted size"))}
        self.remaining-=n as u64;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}
fn publish_verified_ftp_stage(expected:&cloudsync_base::ordinary_file::Identity,observed:Result<cloudsync_base::ordinary_file::Identity>,publish:impl FnOnce()->Result<()>)->Result<()>{
    let observed=observed.context("FTP stage readback failed; preserve stage and prior target")?;
    ensure!(&observed==expected,"FTP stage content differs; preserve stage and prior target");
    // Ordinary FTP has no version-bound rename CAS. This verifies the stage
    // before publication, without claiming protection against later writers.
    publish()
}
pub struct Ftp{port:u16,host:String,root:String,user:String,password:String,tls:bool,security:cloudsync_base::storage_config::ConnectionSecurity,ca:Vec<suppaftp::native_tls::Certificate>,trust:Option<(String,bool)>,connection:tokio::sync::Mutex<Option<NativeControl>>}
impl Ftp{
    fn endpoint_parts(endpoint:&str,scheme:&str)->Result<(String,u16)>{
        let u=reqwest::Url::parse(endpoint)?;
        ensure!(matches!(scheme,"ftp"|"ftps")&&u.scheme()==scheme&&u.username().is_empty()&&u.password().is_none()&&u.query().is_none()&&u.fragment().is_none()&&matches!(u.path(),""|"/"),"invalid FTP endpoint");
        let host=u.host_str().filter(|h|!h.is_empty()).context("FTP host required")?;
        // URL host_str serializes IPv6 with brackets. Resolve a tuple, not a
        // second formatted address, and retain the configured identity (bare
        // IP literal or original DNS name) for native TLS verification.
        let host=if let Some(literal)=host.strip_prefix('[').and_then(|h|h.strip_suffix(']')){
            ensure!(literal.parse::<std::net::Ipv6Addr>().is_ok(),"invalid FTP IPv6 host");
            literal
        }else{host};
        let port=u.port().unwrap_or(21);
        ensure!(port!=0,"invalid FTP port");
        Ok((host.to_owned(),port))
    }
    fn connect_tcp_with_budget<T>(
        addresses:impl IntoIterator<Item=std::net::SocketAddr>,budget:Duration,
        elapsed:impl FnMut()->Duration,
        dial:impl FnMut(&std::net::SocketAddr,Duration)->std::io::Result<T>,
    )->std::io::Result<T>{
        let addresses=Sftp::ordered_tcp_addresses(addresses);
        Sftp::connect_tcp_with_budget_for(&addresses,budget,elapsed,dial,"FTP")
    }
    fn passive_mode(peer:std::net::SocketAddr)->suppaftp::Mode{
        // RFC 2428 EPSV supplies only a port and uses the control peer's
        // address. IPv4 retains its existing PASV/NAT compatibility.
        if peer.is_ipv6(){suppaftp::Mode::ExtendedPassive}else{suppaftp::Mode::Passive}
    }
    fn new(opts:&HashMap<String,String>,scheme:&str,security:cloudsync_base::storage_config::ConnectionSecurity)->Result<Self>{
        let (host,port)=Self::endpoint_parts(required(opts,"endpoint")?,scheme)?;
        let root=opts.get("root").cloned().unwrap_or_else(||"/".into());
        ensure!(root.starts_with('/')&&!root.chars().any(char::is_control),"FTP root must be absolute");
        let trust=if scheme=="ftps"{
            let snapshot=cloudsync_base::trust_binding::TrustSnapshot::load(opts.get("tls_ca_file").map(String::as_str))?;
            if snapshot.has_explicit_roots(){
                if let Some(environment)=std::env::var_os("SSL_CERT_FILE"){
                    let environment=environment.to_str().context("invalid FTPS subprocess trust reference")?;
                    let reference=cloudsync_base::trust_binding::TrustSnapshot::load(Some(environment))?;
                    ensure!(reference.identity()==snapshot.identity(),"FTPS custom CA does not match the subprocess trust file");
                }
                ensure!(std::env::var_os("SSL_CERT_DIR").is_none_or(|v|v.is_empty()),"FTPS custom CA cannot use an unrelated SSL_CERT_DIR");
            }
            Some(snapshot)
        }else{ensure!(!opts.contains_key("tls_ca_file"),"tls_ca_file is only valid for FTPS");None};
        let ca=trust.as_ref().map(|t|t.certificates().iter().map(|der|suppaftp::native_tls::Certificate::from_der(der).context("invalid FTPS CA DER")).collect::<Result<Vec<_>>>()).transpose()?.unwrap_or_default();
        let trust=trust.map(|t|(t.identity_for_connection_security(security),t.has_explicit_roots()||security.ignore_tls_certificate_errors));
        Ok(Self{port,host,root,user:required(opts,"user")?.into(),password:required(opts,"password")?.into(),tls:scheme=="ftps",security,ca,trust,connection:tokio::sync::Mutex::new(None)})
    }
    fn connect(&self)->Result<NativeControl>{NativeControl::connect(self)}
    fn read(&self,path:&str,offset:u64,len:u64)->Result<Vec<u8>>{
        // Serialize range reads and reuse a control connection only after a
        // completed transfer. REST cannot limit the number of returned bytes.
        let mut guard=cloudsync_transfer_io::wait(self.connection.lock());
        let end=offset.checked_add(len).context("invalid FTP range")?;
        for attempt in 0..3{
            let result=(||->Result<Vec<u8>>{
                let mut c=match guard.take(){Some(c)=>c,None=>self.connect()?};
                let size=c.size(path)? as u64;
                ensure!(end<=size,"FTP range outside file");
                if offset!=0{c.resume_transfer(usize::try_from(offset)?)?;}
                let mut stream=c.retr_as_stream(path)?;
                let mut buf=vec![0;usize::try_from(len)?];
                stream.read_exact(&mut buf)?;
                // Drain small tails so short reads of pack headers and blobs
                // can share the same session without aborting the data stream.
                if size-end<=1024*1024{
                    let remaining=size-end;
                    ensure!(std::io::copy(&mut (&mut stream).take(remaining+1),&mut std::io::sink())?==remaining,"FTP file changed during read");
                    c.finalize_retr_stream(stream)?;
                    *guard=Some(c);
                }else{drop(stream);}
                Ok(buf)
            })();
            match result{
                Ok(buf)=>return Ok(buf),
                Err(e)=>{
                    *guard=None;
                    let transient=e.chain().any(|cause|{
                        if let Some(io)=cause.downcast_ref::<std::io::Error>(){
                            return matches!(io.kind(),std::io::ErrorKind::ConnectionReset|std::io::ErrorKind::ConnectionAborted|std::io::ErrorKind::BrokenPipe|std::io::ErrorKind::UnexpectedEof|std::io::ErrorKind::TimedOut|std::io::ErrorKind::WouldBlock);
                        }
                        matches!(cause.downcast_ref::<suppaftp::FtpError>(),Some(suppaftp::FtpError::ConnectionError(_)))
                    });
                    if !transient||attempt==2{return Err(e).with_context(||format!("read FTP range {path} at {offset}"));}
                    cloudsync_transfer_io::sleep(Duration::from_millis(100*(attempt+1) as u64));
                }
            }
        }
        unreachable!()
    }
    fn rename(&self,from:&str,to:&str)->Result<()>{
        let mut guard=cloudsync_transfer_io::wait(self.connection.lock());
        let mut c=match guard.take(){Some(c)=>c,None=>self.connect()?};
        let mut reusable=true;
        let result=(||->Result<()>{
            match c.rename(from,to){
                Ok(())=>Ok(()),
                // Windows-hosted FTP servers (pyftpdlib's RNTO uses os.rename)
                // refuse to overwrite an existing destination with "550 File
                // exists". Remove the destination and retry once; this is not
                // atomic, but the staging object is complete before we get here.
                Err(first) if {
                    let lower=first.to_string().to_ascii_lowercase();
                    let source_missing=lower.contains("no such")||lower.contains("not exist")||lower.contains("not found");
                    let dest_exists=lower.contains("file exists")||lower.contains("already exists")||lower.contains("destination exists");
                    dest_exists&&!source_missing&&c.size(from).is_ok()&&c.size(to).is_ok()
                }=>{
                    // Preserve the old destination under a sibling backup name
                    // instead of deleting it outright. If the retry still fails,
                    // restore it; if restoration fails, the error names where the
                    // old contents remain. Staging (`from`) is also never removed
                    // here, so both versions survive a failed overwrite.
                    let backup=format!("{to}.cloudsync-old-{}",cloudsync_base::model::new_id());
                    c.rename(to,&backup).map_err(|e|anyhow::anyhow!("FTP rename {from} -> {to}: destination exists but could not be staged at {backup}: {e}"))?;
                    match c.rename(from,to){
                        Ok(())=>{if c.rm(&backup).is_err(){reusable=false;let _=writeln!(std::io::stderr().lock(),"FTP/FTPS replacement was acknowledged; cleanup of the previous destination copy could not be confirmed.");}Ok(())}
                        Err(e2) if !matches!(&e2,suppaftp::FtpError::UnexpectedResponse(r) if (400..600).contains(&(r.status as u16)))=>{
                            // A late RNTO reply could otherwise be mistaken for
                            // the restore command and overwrite a successful upload.
                            bail!("FTP rename outcome unknown for {to}; previous destination retained at {backup}: {e2}")
                        }
                        Err(e2)=>{
                            match c.rename(&backup,&to.to_owned()){
                                Ok(())=>Err(anyhow::anyhow!("FTP rename {from} -> {to} failed after staging destination; old destination restored: {e2}")),
                                Err(e3)=>Err(anyhow::anyhow!("FTP rename {from} -> {to} failed; old destination retained at {backup}, restore failed: {e3}")),
                            }
                        }
                    }
                }
                Err(e)=>Err(anyhow::anyhow!("FTP rename {from} -> {to}: {e}")),
            }
        })();
        if result.is_ok()&&reusable{*guard=Some(c);}
        result
    }
    /// Upload a local file to a staging path on the serialized suppaftp
    /// session used for reads and renames.
    ///
    /// OpenDAL's FTP writer issues APPE on a temporary root-level object and
    /// opens a fresh rustls data channel on its pooled control connection.
    /// Against pyftpdlib/OpenSSL a reused FTPS data channel can be torn down
    /// right after its TLS handshake (server sees WSAECONNABORTED with zero
    /// bytes, then spins in TLS shutdown), so overwrite uploads hang before
    /// any APPE payload reaches the server. A native-tls STOR on our own
    /// connection avoids that path for FTP and FTPS (the FTPS session is
    /// additionally pinned to TLS 1.2 in `connect`, because TLS 1.3 upload
    /// data channels also reset against pyftpdlib/OpenSSL); a failed attempt
    /// drops the possibly desynchronized control connection and retries once
    /// with a fresh session (STOR truncates the staging object, so a retry
    /// is safe before it is renamed into place).
    fn upload(&self,path:&str,source:&Path,mut progress:Option<&mut cloudsync_base::transfer::FileProgress>,
        held_source:Option<&cloudsync_base::upload_source::StableUploadSource>)->Result<cloudsync_base::ordinary_file::Identity>{
        let size=match held_source{Some(s)=>s.len(),None=>fs::metadata(source)?.len()};
        let mut guard=cloudsync_transfer_io::wait(self.connection.lock());
        for attempt in 0..2{
            let result=(||->Result<cloudsync_base::ordinary_file::Identity>{
                let mut c=match guard.take(){Some(c)=>c,None=>self.connect()?};
                let file=match held_source{Some(s)=>s.open_reader()?,None=>File::open(source)?};
                let mut reader=FtpUploadReader::new(cloudsync_transfer_io::file::Reader::new(&file,0)?,size);
                let sent=c.put_file(path,&mut reader,progress.as_deref_mut())?;
                let identity=reader.finish(sent)?;
                *guard=Some(c);
                Ok(identity)
            })();
            match result{
                Ok(identity)=>return Ok(identity),
                Err(e)=>{
                    *guard=None;
                    if attempt==1{return Err(e).with_context(||format!("upload FTP object {path}"));}
                }
            }
        }
        unreachable!()
    }
}
impl Store{
    pub(crate) fn mkdir_lock_parent(&self,p:&str)->Result<()>{
        if let Self::Sftp(s)=self{
            if p.is_empty(){return Ok(())}
            checked_relative(p)?;
            s.mkdir_impl(p,true)
        }else{self.mkdir(p)}
    }
    #[doc(hidden)] pub fn same_sftp_binding(&self,next:&Self)->bool{
        let (Self::Sftp(old),Self::Sftp(new))=(self,next) else{return false};
        if old.root!=new.root||old.canonical_root!=new.canonical_root||old.host_binding!=new.host_binding||old.mapping!=new.mapping{return false}
        #[cfg(windows)]if old.native_binding!=new.native_binding{return false}
        true
    }
    /// HTTPS WebDAV trust marker for the exact immutable certificate snapshot in this Store.
    pub(crate) fn webdav_trust_binding(&self)->Option<(&str,bool)>{
        match self{Self::Remote{webdav_trust:Some((marker,explicit)),..}=>Some((marker,*explicit)),_=>None}
    }
    #[doc(hidden)] pub fn tls_trust_binding(&self)->Option<(&str,bool)>{
        match self{Self::Ftp(ftp)=>ftp.trust.as_ref().map(|(id,explicit)|(id.as_str(),*explicit)),_=>self.webdav_trust_binding()}
    }
    pub fn check_disjoint(&self,root:&Path,state:&Path)->Result<()>{
        if let Self::Local(p)=self{
            for d in [root,state]{ensure!(!p.starts_with(d)&&!d.starts_with(p),DestinationOverlap);}
        }
        Ok(())
    }
    pub fn stat(&self,p:&str)->Result<Option<Stat>>{
        checked_relative(p)?;
        match self{
            Self::Local(root)=>{
                let m=match fs::symlink_metadata(local_path(root,p)?){Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into())};
                ensure!(m.is_file()||m.is_dir(),"unsupported storage entry");
                let modified=m.modified().ok().and_then(|t|t.duration_since(std::time::UNIX_EPOCH).ok()).map(|t|t.as_nanos().to_string());
                Ok(Some(Stat{file:m.is_file(),size:m.len(),modified}))
            }
            Self::Sftp(s)=>s.stat(p),
            Self::GoogleDrive(d)=>d.store_stat(p),
            Self::OneDrive(d)=>d.store_stat(p),
            Self::Ftp(ftp)=>ftp.stat_native(p),
            Self::Remote{op,runtime,..}=>{
                match cloudsync_transfer_io::wait_on(&runtime, op.stat(p)){
                    Ok(m)=>Ok(Some(Stat{file:m.is_file(),size:m.content_length(),modified:m.last_modified().map(|v|v.to_string())})),
                    Err(e) if e.kind()==ErrorKind::NotFound=>Ok(None),
                    Err(e)=>Err(e.into()),
                }
            }
        }
    }
    /// Stat a path, also recognizing object-store "directories".
    ///
    /// S3 has no directory inodes: a common prefix is a directory only while
    /// it has children (or an explicit `dir/` marker object). `stat` alone
    /// therefore reports `None` for directories such as the mount root
    /// `files`; the mount bridge needs a real directory answer so that WinFsp
    /// can expose them. Other backends delegate to `stat`.
    pub fn stat_dir_or_file(&self,p:&str)->Result<Option<Stat>>{
        if let Some(stat)=self.stat(p)?{return Ok(Some(stat));}
        if !matches!(self,Self::Remote{op,..} if op.info().scheme()=="s3"){return Ok(None);}
        if let Self::Remote{op,runtime,..}=self{
            match cloudsync_transfer_io::wait_on(&runtime, op.stat(&format!("{p}/"))){
                Ok(m) if m.is_dir()=>return Ok(Some(Stat{file:false,size:0,modified:m.last_modified().map(|v|v.to_string())})),
                Ok(_)=>{},
                Err(e) if e.kind()==ErrorKind::NotFound=>{},
                Err(e)=>return Err(e.into()),
            }
        }
        if !self.list(p)?.is_empty(){return Ok(Some(Stat{file:false,size:0,modified:None}));}
        // An empty S3 directory is only a `dir/` marker, and a lister may
        // skip the marker itself. The parent listing still reports it as a
        // common prefix (e.g. `files/bridge-dir/`), so look there before
        // declaring the directory absent.
        if let Self::Remote{op,runtime,..}=self{
            let (parent,_)=p.rsplit_once('/').unwrap_or(("",p));
            let prefix=if parent.is_empty(){String::new()}else{format!("{parent}/")};
            let entries=cloudsync_base::storage_capability::observed_directory_listing(
                cloudsync_transfer_io::wait_on(&runtime,op.list(&prefix)),
                |e|e.kind()==ErrorKind::NotFound)?;
            if entries.is_some_and(|entries|entries.into_iter().any(|e|e.path().trim_end_matches('/')==p&&e.metadata().is_dir())){
                return Ok(Some(Stat{file:false,size:0,modified:None}));
            }
        }
        Ok(None)
    }
    pub fn mkdir(&self,p:&str)->Result<()>{
        if p.is_empty(){return Ok(())}checked_relative(p)?;
        match self{
            Self::Local(root)=>{fs::create_dir_all(local_path(root,p)?)?;Ok(())}
            Self::Sftp(s)=>s.mkdir(p),
            Self::GoogleDrive(d)=>d.store_mkdir(p),
            Self::OneDrive(d)=>d.store_mkdir(p),
            Self::Ftp(ftp)=>ftp.mkdir_native(p),
            Self::Remote{op,runtime,..}=>{
                if op.info().capability().create_dir {
                    let path=format!("{p}/");
                    let webdav=op.info().scheme()=="webdav";
                    for attempt in 0..8 {
                        match cloudsync_transfer_io::wait_on(&runtime, op.create_dir(&path)) {
                            Ok(())=>return Ok(()),
                            Err(error)=>{
                                // Concurrent MKCOL requests can receive HTTP 423 until
                                // the other request finishes creating this directory.
                                if cloudsync_transfer_io::wait_on(&runtime, op.stat(&path)).is_ok_and(|entry|entry.is_dir()){
                                    return Ok(());
                                }
                                if !webdav || !error.is_temporary() || attempt==7 {
                                    return Err(error.into());
                                }
                                cloudsync_transfer_io::sleep(Duration::from_millis((40u64<<attempt).min(1000)));
                            }
                        }
                    }
                    unreachable!()
                }
                if op.info().scheme()=="s3"{
                    // S3 cannot create real directories. Persist an empty
                    // `dir/` marker so empty directories survive remounts and
                    // `stat_dir_or_file` can find them.
                    let marker=format!("{p}/");
                    match cloudsync_transfer_io::wait_on(&runtime, op.stat(&marker)){
                        Ok(m) if m.is_dir()=>return Ok(()),
                        Ok(_)=>{},
                        Err(e) if e.kind()==ErrorKind::NotFound=>{},
                        Err(e)=>return Err(e.into()),
                    }
                    cloudsync_transfer_io::wait_on(&runtime, op.write(&marker,Vec::<u8>::new()))?;
                }
                Ok(())
            }
        }
    }
    pub fn list(&self,p:&str)->Result<Vec<String>>{
        if !p.is_empty(){checked_relative(p)?;}
        match self{
            Self::Local(root)=>{
                let iter=match fs::read_dir(local_path(root,p)?){Ok(i)=>i,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(Vec::new()),Err(e)=>return Err(e.into())};
                let mut out=Vec::new();
                for item in iter{let item=item?;ensure!(!item.file_type()?.is_symlink(),"symbolic link in storage");let name=item.file_name().into_string().map_err(|_|anyhow::anyhow!("non-Unicode storage path"))?;out.push(if p.is_empty(){name}else{format!("{p}/{name}")});}
                Ok(out)
            }
            Self::Sftp(s)=>{
                let entries=match s.session.readdir(&s.path(p)){Ok(v)=>v,Err(e) if e.code()==ssh2::ErrorCode::SFTP(2)=>return Ok(Vec::new()),Err(e)=>return Err(e.into())};
                entries.into_iter().map(|(path,m)|{
                    ensure!(m.is_file()||m.is_dir(),"unsupported SFTP file type");
                    let name=path.file_name().and_then(|s|s.to_str()).context("invalid SFTP filename")?;
                    Ok(if p.is_empty(){name.into()}else{format!("{p}/{name}")})
                }).collect()
            }
            Self::GoogleDrive(d)=>Ok(d.store_list(p)?.into_iter().map(|(path,_)|path).collect()),
            Self::OneDrive(d)=>Ok(d.store_list(p)?.into_iter().map(|(path,_)|path).collect()),
            Self::Ftp(ftp)=>Ok(ftp.list_native(p)?.into_iter().map(|(path,_)|path).collect()),
            Self::Remote{op,runtime,..}=>{
                let path=if p.is_empty(){String::new()}else{format!("{p}/")};
                match cloudsync_transfer_io::wait_on(&runtime, op.list(&path)){
                    Ok(v)=>Ok(v.into_iter().map(|e|e.path().trim_end_matches('/').to_owned()).filter(|n|!n.is_empty()&&n!=p).collect()),
                    Err(e) if e.kind()==ErrorKind::NotFound=>Ok(Vec::new()),
                    Err(e)=>Err(e.into()),
                }
            }
        }
    }
    pub fn read(&self,p:&str,offset:u64,len:u64)->Result<Vec<u8>>{
        checked_relative(p)?;
        ensure!(len<=128*1024*1024,"storage read exceeds memory limit");
        if len==0{return Ok(Vec::new())}
        let end=offset.checked_add(len).context("invalid read range")?;
        let v=match self{
            Self::Local(root)=>{
                let f=cloudsync_transfer_io::file::Reader::new(&File::open(local_path(root,p)?)?,0)?;
                cloudsync_transfer_io::wait(f.read_exact_at(offset,len as usize))?
            }
            Self::Sftp(s)=>{
                let mut f=s.session.open(&s.path(p))?;
                f.seek(SeekFrom::Start(offset))?;
                let mut b=vec![0;len as usize];f.read_exact(&mut b)?;f.close()?;b
            }
            Self::GoogleDrive(d)=>d.store_read(p,offset,len)?,
            Self::OneDrive(d)=>d.store_read(p,offset,len)?,
            Self::Ftp(ftp)=>ftp.read(p,offset,len)?,
            Self::Remote{op,runtime,..}=>cloudsync_transfer_io::wait_on(&runtime, async{op.read_with(p).range(offset..end).await})?.to_vec(),
        };
        ensure!(v.len() as u64==len,"short storage read");
        Ok(v)
    }
    pub fn read_all(&self,p:&str)->Result<Vec<u8>>{
        let s=self.stat(p)?.context("storage file missing")?;
        ensure!(s.file,"storage entry is not a file");
        self.read(p,0,s.size)
    }
    pub fn delete_file(&self,p:&str)->Result<()>{
        checked_relative(p)?;
        match self{
            Self::Local(root)=>match fs::remove_file(local_path(root,p)?){Ok(())=>Ok(()),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(e.into())},
            Self::GoogleDrive(d)=>d.store_delete(p,false),
            Self::OneDrive(d)=>d.store_delete(p,false),
            Self::Sftp(s)=>match s.session.unlink(&s.path(p)){Ok(())=>Ok(()),Err(e) if e.code()==ssh2::ErrorCode::SFTP(2)=>Ok(()),Err(e)=>Err(e.into())},
            Self::Ftp(ftp)=>{
                if let Some(stat)=self.stat(p)?{
                    ensure!(stat.file,"FTP target is not a regular file");
                    ftp.remove_file_checked(p)?;
                    ensure!(self.stat(p)?.is_none(),"FTP file still exists after deletion");
                }
                Ok(())
            },
            Self::Remote{op,runtime,..}=>{cloudsync_transfer_io::wait_on(&runtime, op.delete(p))?;Ok(())}
        }
    }
    /// Recursively delete a directory and everything below it, or a regular
    /// file at `p`. Missing paths are successful no-ops, so a deletion
    /// interrupted part-way can be retried. Symbolic links are never followed.
    pub fn delete_dir(&self,p:&str)->Result<()>{
        checked_relative(p)?;
        if let Self::GoogleDrive(d)=self{return d.store_delete(p,true)}
        if let Self::OneDrive(d)=self{return d.store_delete(p,true)}
        self.delete_dir_at(p,0)
    }
    fn delete_dir_at(&self,p:&str,depth:usize)->Result<()>{
        ensure!(depth<=MAX_DELETE_DEPTH,"storage directory nesting exceeds {MAX_DELETE_DEPTH} levels");
        let Some(stat)=self.stat(p)? else{
            // Object stores may represent a directory only as a common prefix
            // with no object of its own. Remove any children before returning.
            let children=self.list_typed(p)?;
            for(child,dir)in children{
                if dir{self.delete_dir_at(&child,depth+1)?;}else{self.delete_file(&child)?;}
            }
            return self.delete_empty_dir(p);
        };
        if stat.file{return self.delete_file(p);}
        for(child,dir)in self.list_typed(p)?{
            if dir{self.delete_dir_at(&child,depth+1)?;}else{self.delete_file(&child)?;}
        }
        self.delete_empty_dir(p)
    }
    /// Direct selection-aware deletion must never recursively remove a
    /// directory. Only expose backends with a known non-recursive primitive;
    /// other remote schemes keep data rather than risk deleting descendants.
    #[doc(hidden)] pub fn direct_nonrecursive_remove_supported(&self)->bool{
        match self{
            Self::OneDrive(_)|Self::GoogleDrive(_)=>false,
            Self::Local(_)|Self::Sftp(_)|Self::Ftp(_)=>true,
            Self::Remote{op,runtime,webdav_empty,..}=>{let scheme=op.info().scheme();scheme=="s3"||webdav_empty.as_ref().is_some_and(|v|v.supported(runtime))}
        }
    }
    #[doc(hidden)] pub fn direct_list_children(&self,p:&str)->Result<Vec<(String,bool)>>{
        Ok(self.direct_list_existing_children(p)?.unwrap_or_default())
    }
    #[doc(hidden)] pub fn direct_list_existing_children(&self,p:&str)->Result<Option<Vec<(String,bool)>>>{
        checked_relative(p)?;
        let prefix=format!("{p}/");let mut seen=std::collections::BTreeSet::new();
        let Some(entries)=self.list_existing_typed(p)? else{return Ok(None)};
        for(child,_)in &entries{
            let relative=child.strip_prefix(&prefix).context("unexpected storage child")?;
            ensure!(!relative.is_empty()&&!relative.contains('/')&&seen.insert(child),"ambiguous or non-direct storage child");
        }
        Ok(Some(entries))
    }
    #[doc(hidden)] pub fn direct_remove_empty_dir(&self,p:&str)->Result<()>{
        checked_relative(p)?;
        ensure!(self.direct_nonrecursive_remove_supported(),"non-recursive directory deletion is not supported by this storage backend");
        ensure!(self.direct_list_children(p)?.is_empty(),"remote directory is not empty; refusing recursive removal: {p}");
        if let Self::Remote{runtime,webdav_empty:Some(control),..}=self{return control.remove_empty(runtime,p);}
        self.delete_empty_dir(p)
    }
    fn delete_empty_dir(&self,p:&str)->Result<()>{
        match self{
            Self::Local(root)=>match fs::remove_dir(local_path(root,p)?){Ok(())=>Ok(()),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(e.into())},
            Self::Sftp(s)=>match s.session.rmdir(&s.path(p)){Ok(())=>Ok(()),Err(e) if e.code()==ssh2::ErrorCode::SFTP(2)=>Ok(()),Err(e)=>Err(e.into())},
            Self::GoogleDrive(_)=>bail!("Google Drive lacks atomic empty-directory removal"),
            Self::OneDrive(_)=>bail!("OneDrive lacks atomic empty-directory removal"),
            Self::Ftp(ftp)=>ftp.remove_empty_native(p),
            Self::Remote{op,runtime,..}=>{
                // FTP needs the trailing slash to choose RMD rather than DELE.
                // WebDAV accepts it for collections, and object stores treat
                // deleting an absent directory marker as a no-op.
                match cloudsync_transfer_io::wait_on(&runtime, op.delete(&format!("{p}/"))){
                    Ok(())=>Ok(()),
                    Err(e) if e.kind()==ErrorKind::NotFound=>Ok(()),
                    Err(e)=>Err(e.into()),
                }
            }
        }
    }
    /// List direct children of `p` along with their `Stat` metadata obtained
    /// directly from the underlying directory listing, avoiding N+1 `stat`
    /// round-trips on remote backends and per-entry path re-walks locally.
    pub fn list_with_stat(&self,p:&str)->Result<Vec<(String,Stat)>>{
        if !p.is_empty(){checked_relative(p)?;}
        match self{
            Self::Local(root)=>{
                let iter=match fs::read_dir(local_path(root,p)?){Ok(i)=>i,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(Vec::new()),Err(e)=>return Err(e.into())};
                let mut out=Vec::new();
                for item in iter{
                    let item=item?;
                    let ft=item.file_type()?;
                    ensure!(!ft.is_symlink(),"symbolic link in storage");
                    let m=item.metadata()?;
                    #[cfg(windows)]{
                        use std::os::windows::fs::MetadataExt;
                        ensure!(m.file_attributes()&0x400==0,"storage path contains a reparse point");
                    }
                    ensure!(m.is_file()||m.is_dir(),"unsupported storage entry");
                    let name=item.file_name().into_string().map_err(|_|anyhow::anyhow!("non-Unicode storage path"))?;
                    let modified=m.modified().ok().and_then(|t|t.duration_since(std::time::UNIX_EPOCH).ok()).map(|t|t.as_nanos().to_string());
                    let rel=if p.is_empty(){name}else{format!("{p}/{name}")};
                    out.push((rel,Stat{file:m.is_file(),size:if m.is_file(){m.len()}else{0},modified}));
                }
                Ok(out)
            }
            Self::Sftp(s)=>{
                let entries=match s.session.readdir(&s.path(p)){Ok(v)=>v,Err(e) if e.code()==ssh2::ErrorCode::SFTP(2)=>return Ok(Vec::new()),Err(e)=>return Err(e.into())};
                entries.into_iter().map(|(path,m)|{
                    ensure!(m.is_file()||m.is_dir(),"unsupported SFTP file type");
                    let name=path.file_name().and_then(|s|s.to_str()).context("invalid SFTP filename")?;
                    let rel=if p.is_empty(){name.into()}else{format!("{p}/{name}")};
                    Ok((rel,Stat{file:m.is_file(),size:if m.is_file(){m.size.unwrap_or(0)}else{0},modified:m.mtime.map(|t|t.to_string())}))
                }).collect()
            }
            Self::GoogleDrive(d)=>{
                let mut out=Vec::new();
                for (name,is_dir) in d.store_list(p)?{
                    if is_dir{
                        out.push((name,Stat{file:false,size:0,modified:None}));
                    }else if let Some(stat)=d.store_stat(&name)?{
                        out.push((name,stat));
                    }
                }
                Ok(out)
            }
            Self::OneDrive(d)=>{
                let mut out=Vec::new();
                for (name,is_dir) in d.store_list(p)?{
                    if is_dir{
                        out.push((name,Stat{file:false,size:0,modified:None}));
                    }else if let Some(stat)=d.store_stat(&name)?{
                        out.push((name,stat));
                    }
                }
                Ok(out)
            }
            Self::Ftp(ftp)=>ftp.list_detailed_native(p),
            Self::Remote{op,runtime,..}=>{
                let path=if p.is_empty(){String::new()}else{format!("{p}/")};
                let entries=match cloudsync_transfer_io::wait_on(&runtime, op.list(&path)){Ok(v)=>v,Err(e) if e.kind()==ErrorKind::NotFound=>return Ok(Vec::new()),Err(e)=>return Err(e.into())};
                let mut out=Vec::with_capacity(entries.len());
                for entry in entries{
                    let name=entry.path().trim_end_matches('/');
                    if name.is_empty()||name==p{continue;}
                    ensure!(p.is_empty()||name.starts_with(&format!("{p}/")),"unexpected storage listing entry");
                    let m=entry.metadata();
                    if !(m.is_file()||m.is_dir()){continue;}
                    out.push((name.to_owned(),Stat{file:m.is_file(),size:if m.is_file(){m.content_length()}else{0},modified:m.last_modified().map(|v|v.to_string())}));
                }
                Ok(out)
            }
        }
    }
    fn list_typed(&self,p:&str)->Result<Vec<(String,bool)>>{
        Ok(self.list_existing_typed(p)?.unwrap_or_default())
    }
    fn list_existing_typed(&self,p:&str)->Result<Option<Vec<(String,bool)>>>{
        if !p.is_empty(){checked_relative(p)?;}
        let entries=match self{
            Self::Local(root)=>{
                let iter=match fs::read_dir(local_path(root,p)?){Ok(i)=>i,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into())};
                let mut out=Vec::new();
                for item in iter{
                    let item=item?;let kind=item.file_type()?;
                    ensure!(!kind.is_symlink(),"symbolic link in storage");
                    ensure!(kind.is_file()||kind.is_dir(),"unsupported storage entry");
                    let name=item.file_name().into_string().map_err(|_|anyhow::anyhow!("non-Unicode storage path"))?;
                    out.push((if p.is_empty(){name}else{format!("{p}/{name}")},kind.is_dir()));
                }
                Ok(out)
            }
            Self::Sftp(s)=>{
                let entries=match s.session.readdir(&s.path(p)){Ok(v)=>v,Err(e) if e.code()==ssh2::ErrorCode::SFTP(2)=>return Ok(None),Err(e)=>return Err(e.into())};
                entries.into_iter().map(|(path,m)|{
                    ensure!(m.is_file()||m.is_dir(),"unsupported SFTP file type");
                    let name=path.file_name().and_then(|s|s.to_str()).context("invalid SFTP filename")?;
                    Ok((if p.is_empty(){name.into()}else{format!("{p}/{name}")},m.is_dir()))
                }).collect()
            }
            Self::GoogleDrive(d)=>d.store_list(p),
            Self::OneDrive(d)=>d.store_list(p),
            Self::Ftp(ftp)=>ftp.list_native(p),
            Self::Remote{op,runtime,..}=>{
                let path=if p.is_empty(){String::new()}else{format!("{p}/")};
                let listing=if self.is_webdav(){cloudsync_transfer_io::wait_on(&runtime, webdav_transport::list_existing(op,&path))}
                    else{cloudsync_transfer_io::wait_on(&runtime, op.list(&path))};
                let entries=match listing{
                    Ok(v)=>v,
                    // S3 has prefixes, not real directories. Keep its empty-prefix semantics.
                    Err(e) if e.kind()==ErrorKind::NotFound=>return Ok(self.is_s3().then(Vec::new)),
                    Err(e)=>return Err(e.into()),
                };
                let mut out=Vec::new();
                for entry in entries{
                    let name=entry.path().trim_end_matches('/');
                    // S3 directory markers (`dir/` objects) list as the directory
                    // itself when listing `dir/`; they are not a child entry.
                    if name.is_empty()||name==p{continue;}
                    ensure!(p.is_empty()||name.starts_with(&format!("{p}/")),"unexpected storage listing entry");
                    out.push((name.to_owned(),entry.metadata().is_dir()));
                }
                Ok(out)
            }
        }?;
        Ok(Some(entries))
    }
    #[doc(hidden)] pub fn qualify_s3_addition(&self,size:u64)->Result<()>{
        ensure!(size<=8*1024*1024,"Direct additions supports S3 uploads up to 8 MiB");
        ensure!(matches!(self,Self::Remote{op,..} if op.info().scheme()=="s3"&&op.info().capability().write_with_if_not_exists),"conditional S3 creation unavailable");
        Ok(())
    }
    pub(crate) fn create_s3_addition(&self,p:&str,source:&Path,size:u64)->Result<()>{
        self.create_s3_addition_inner(p,source,size,None)
    }
    #[doc(hidden)] pub fn create_s3_addition_checked(&self,p:&str,source:&cloudsync_base::upload_source::StableUploadSource,expected:&cloudsync_base::ordinary_file::Identity)->Result<()>{
        self.create_s3_addition_inner(p,source.path(),expected.size,Some((source,expected)))
    }
    fn create_s3_addition_inner(&self,p:&str,source:&Path,size:u64,checked:Option<(&cloudsync_base::upload_source::StableUploadSource,&cloudsync_base::ordinary_file::Identity)>)->Result<()>{
        self.qualify_s3_addition(size)?;
        checked_relative(p)?;
        ensure!(p.starts_with("files/"),"invalid Direct S3 creation target");
        let Self::Remote{op,runtime,..}=self else{bail!("S3 unavailable")};
        cloudsync_transfer_io::wait_on(&runtime, async{
            let file=match checked{Some((held,_))=>held.open_reader()?,None=>File::open(source)?};
            let data=read_small_publish_source(payload_read(&file)?,size).await?;
            if let Some((held,wanted))=checked{
                if !(cloudsync_base::model::digest(&data)==wanted.digest){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                held.verify_unchanged()?;
            }
            op.write_with(p,data).if_not_exists(true).await?;
            Ok::<_,anyhow::Error>(())
        })
    }
    /// A control connection cannot interleave FTP data commands. Give each
    /// worker a separate TLS/session state while retaining the same trust plan.
    #[doc(hidden)] pub fn file_worker(&self)->Self{
        match self {
            Self::Ftp(f)=>Self::Ftp(Arc::new(Ftp{port:f.port,host:f.host.clone(),root:f.root.clone(),
                user:f.user.clone(),password:f.password.clone(),tls:f.tls,security:f.security,ca:f.ca.clone(),trust:f.trust.clone(),
                connection:tokio::sync::Mutex::new(None)})),
            _=>self.clone(),
        }
    }
    #[doc(hidden)] pub fn direct_capabilities(&self)->cloudsync_base::transfer::Capabilities{
        use cloudsync_base::transfer::{Capabilities,Method::*};
        match self {
            Self::Remote{op,multipart,..}=>Capabilities{
                files:self.is_s3()||self.direct_webdav_supported(),
                upload:if multipart.is_some_and(|m|m.concurrency>1){Multipart}else{WholeObject},
                download:if op.info().capability().read_with_if_match{ConditionalRanges}else{WholeObject},
            },
            Self::Local(_)=>Capabilities{files:true,upload:ObjectCopy,download:ObjectCopy},
            Self::Ftp(_)=>Capabilities{files:true,upload:WholeObject,download:WholeObject},
            Self::Sftp(_)=>Capabilities{files:false,upload:ExclusiveSession,download:ExclusiveSession},
            _=>Capabilities{files:false,upload:WholeObject,download:WholeObject},
        }
    }
    #[doc(hidden)] pub fn remote_http_security(&self)->Option<ConnectionSecurity>{
        match self{Self::Remote{connection_security,..}=>Some(*connection_security),_=>None}
    }
    #[doc(hidden)] pub fn is_s3(&self)->bool{matches!(self,Self::Remote{op,..} if op.info().scheme()=="s3")}
    #[doc(hidden)] pub fn serve_write_stream(&self,path:&str,mut input:impl Read)->Result<()>{
        checked_relative(path)?;
        match self {
            Self::Sftp(s)=>{
                s.direct_path(path,true)?;
                let mut file=s.session.create(&s.path(path))?;
                std::io::copy(&mut input,&mut file)?;
                file.flush()?;
                file.close()?;
            }
            Self::Ftp(ftp)=>{
                let mut c=ftp.connect()?;
                let mut output=c.put_with_stream(path)?;
                std::io::copy(&mut input,&mut output)?;
                c.finalize_put_stream(output)?;
            }
            _=>bail!("unsupported stream destination"),
        }
        Ok(())
    }
    #[doc(hidden)] pub fn check_serve_path(&self,p:&str)->Result<()>{
        if let Self::Sftp(s)=self { s.direct_path(p,true)?; }
        Ok(())
    }
    /// Native namespace move is an independent capability, not an
    /// instruction to emulate move with copying/deleting. This only reports
    /// whether this adapter can issue its native operation. It does not
    /// claim a conditional overwrite or remote success.
    #[doc(hidden)] pub fn native_move_availability(&self)->cloudsync_base::storage_capability::NativeMoveAvailability{
        use cloudsync_base::storage_capability::NativeMoveAvailability::*;
        match self{
            Self::Local(_)|Self::Ftp(_)|Self::Sftp(_)=>Advertised,
            Self::Remote{op,..} if op.info().capability().rename=>Advertised,
            _=>Unsupported,
        }
    }
    /// Static-dispatch upload capability descriptor for shared Serve/Direct/VFS
    /// policy gates (OUT-22). Reports factual provider primitives without
    /// fabricating conditional rename or unbounded streaming support.
    #[doc(hidden)] pub fn upload_capabilities(&self)->cloudsync_base::storage_capability::ProviderUploadCapabilities{
        use cloudsync_base::storage_capability::{
            ConditionalPublishAuthority as Auth, ProviderUploadCapabilities as Caps,
            UploadLengthRequirement as Len, UploadMultipartCapability as Mp,
        };
        match self{
            Self::Local(_)=>Caps{
                provider:"local",
                reusable_source_no_spool:true,
                one_shot_known_length_crypt_only:cfg!(windows),
                one_shot_unknown_length_compress:false,
                length_requirement:Len::ChunkedOrUnknownSupported,
                multipart:Mp::BoundedSinglePassPut,
                conditional_create:if cfg!(windows){Auth::QualifiedAtomicCreate}else{Auth::HoldUnprovable("Unix native local ingress requires platform qualification; HOLD")},
                conditional_replace:Auth::HoldUnprovable("conditional local replace requires native identity CAS"),
                requires_protocol_legacy_hash:false,
                direct_wire_qualified:true,
                notes:"Local single-inode stage + atomic publish; reusable source streams directly without extra copy",
            },
            Self::Remote{op,webdav_empty,..} if op.info().scheme()=="webdav"=>{
                let qualified=webdav_empty.is_some()&&op.info().capability().rename;
                Caps{
                    provider:"webdav",
                    reusable_source_no_spool:qualified,
                    one_shot_known_length_crypt_only:qualified,
                    one_shot_unknown_length_compress:false,
                    length_requirement:Len::ExactLengthRequired,
                    multipart:if qualified{Mp::BoundedSinglePassPut}else{Mp::Unsupported},
                    conditional_create:if qualified{Auth::QualifiedAtomicCreate}else{Auth::HoldUnprovable("WebDAV authenticated staging/MOVE unavailable; HOLD")},
                    conditional_replace:Auth::HoldUnprovable("WebDAV conditional overwrite requires separately qualified If-Match authority; HOLD"),
                    requires_protocol_legacy_hash:false,
                    direct_wire_qualified:qualified,
                    notes:"WebDAV known-length single-pass PUT (If-None-Match: *) + readback + durable intent + MOVE Overwrite: F; unknown-length compression gated on verified server chunked/safe publish",
                }
            }
            Self::Remote{op,multipart,..} if op.info().scheme()=="s3"=>Caps{
                provider:"s3",
                reusable_source_no_spool:true,
                one_shot_known_length_crypt_only:false,
                one_shot_unknown_length_compress:false,
                length_requirement:Len::ExactLengthRequired,
                multipart:if multipart.is_some(){Mp::NativeMultipart}else{Mp::BoundedSinglePassPut},
                conditional_create:Auth::HoldUnprovable("S3 conditional create requires runtime endpoint qualification (supports_direct_s3_conditional_publish)"),
                conditional_replace:Auth::HoldUnprovable("S3 conditional replace requires runtime endpoint qualification (supports_direct_s3_conditional_publish)"),
                requires_protocol_legacy_hash:false,
                direct_wire_qualified:true,
                notes:"S3 native multipart / single PUT; conditional authority requires per-endpoint runtime probe",
            },
            Self::Ftp(_)=>Caps{
                provider:"ftp",
                reusable_source_no_spool:true,
                one_shot_known_length_crypt_only:false,
                one_shot_unknown_length_compress:false,
                length_requirement:Len::ChunkedOrUnknownSupported,
                multipart:Mp::BoundedSinglePassPut,
                conditional_create:Auth::HoldUnprovable("FTP conditional/no-clobber/receipt unprovable; refuse fake rename success"),
                conditional_replace:Auth::HoldUnprovable("FTP conditional replace/receipt unprovable; refuse fake rename success"),
                requires_protocol_legacy_hash:false,
                direct_wire_qualified:true,
                notes:"FTP Direct wire stages + readback; conditional/no-clobber Serve publication is explicit HOLD",
            },
            Self::Sftp(_)=>Caps{
                provider:"sftp",
                reusable_source_no_spool:false,
                one_shot_known_length_crypt_only:false,
                one_shot_unknown_length_compress:false,
                length_requirement:Len::ChunkedOrUnknownSupported,
                multipart:Mp::BoundedSinglePassPut,
                conditional_create:Auth::HoldUnprovable("SFTP generic conditional/no-clobber/receipt unprovable on Serve route; refuse fake rename success"),
                conditional_replace:Auth::HoldUnprovable("SFTP generic conditional replace/receipt unprovable on Serve route; refuse fake rename success"),
                requires_protocol_legacy_hash:false,
                direct_wire_qualified:false,
                notes:"SFTP Direct uses sftp_owned_stage/create/replace; prepared wire and generic conditional Serve rename are explicit HOLD",
            },
            Self::OneDrive(_)=>Caps{
                provider:"onedrive",
                reusable_source_no_spool:true,
                one_shot_known_length_crypt_only:false,
                one_shot_unknown_length_compress:false,
                length_requirement:Len::ExactLengthRequired,
                multipart:Mp::PerPartMemoryChunks,
                conditional_create:Auth::HoldUnprovable("OneDrive per-part memory chunks and conditional CAS unqualified for unbounded Serve streaming"),
                conditional_replace:Auth::HoldUnprovable("OneDrive conditional replace unqualified for unbounded Serve streaming"),
                requires_protocol_legacy_hash:true,
                direct_wire_qualified:false,
                notes:"OneDrive QuickXorHash only where protocol-required; per-part chunks are bounded memory",
            },
            Self::GoogleDrive(_)=>Caps{
                provider:"google_drive",
                reusable_source_no_spool:true,
                one_shot_known_length_crypt_only:false,
                one_shot_unknown_length_compress:false,
                length_requirement:Len::ExactLengthRequired,
                multipart:Mp::PerPartMemoryChunks,
                conditional_create:Auth::HoldUnprovable("Google Drive per-part memory chunks and conditional CAS unqualified for unbounded Serve streaming"),
                conditional_replace:Auth::HoldUnprovable("Google Drive conditional replace unqualified for unbounded Serve streaming"),
                requires_protocol_legacy_hash:false,
                direct_wire_qualified:false,
                notes:"Google Drive per-part chunks are bounded memory; internal BLAKE3 default",
            },
            Self::Remote{..}=>Caps{
                provider:"remote_other",
                reusable_source_no_spool:false,
                one_shot_known_length_crypt_only:false,
                one_shot_unknown_length_compress:false,
                length_requirement:Len::ExactLengthRequired,
                multipart:Mp::Unsupported,
                conditional_create:Auth::HoldUnprovable("remote backend conditional create unqualified; HOLD"),
                conditional_replace:Auth::HoldUnprovable("remote backend conditional replace unqualified; HOLD"),
                requires_protocol_legacy_hash:false,
                direct_wire_qualified:false,
                notes:"Unqualified remote backend; HOLD",
            },
        }
    }
    /// Remote COPY route classification for Serve. Never silently falls back
    /// to downloading a full `NamedTempFile` and re-uploading via `publish`.
    #[doc(hidden)] pub fn remote_copy_route(&self)->cloudsync_base::storage_capability::RemoteCopyRoute{
        use cloudsync_base::storage_capability::RemoteCopyRoute::*;
        match self{
            Self::Local(_)=>NativeServerSide,
            Self::Remote{op,multipart,webdav_empty,..}=>{
                let info=op.info();
                let cap=info.capability();
                if cap.copy{
                    NativeServerSide
                }else if info.scheme()=="s3"&&multipart.is_some()&&cap.read_with_if_match&&cap.write_with_if_not_exists&&cap.write_with_if_match{
                    ConditionalStream
                }else if info.scheme()=="webdav"&&webdav_empty.is_some()&&cap.rename&&cap.read_with_if_match{
                    ConditionalStream
                }else{
                    Unqualified
                }
            }
            Self::Sftp(_)|Self::Ftp(_)|Self::OneDrive(_)|Self::GoogleDrive(_)=>Unqualified,
        }
    }
    #[cfg(any(test, feature = "test-fixtures"))]
    #[doc(hidden)]
    pub fn without_native_copy(self) -> Self {
        #[derive(Debug)]
        struct DisableNativeCopyLayer;
        #[derive(Debug)]
        struct DisableNativeCopyService(opendal::raw::Servicer);
        impl opendal::raw::Layer for DisableNativeCopyLayer {
            fn apply_service(&self, srv: opendal::raw::Servicer) -> opendal::raw::Servicer {
                Arc::new(DisableNativeCopyService(srv))
            }
        }
        impl opendal::raw::Service for DisableNativeCopyService {
            type Reader = opendal::raw::oio::Reader;
            type Writer = opendal::raw::oio::Writer;
            type Lister = opendal::raw::oio::Lister;
            type Deleter = opendal::raw::oio::Deleter;
            type Copier = opendal::raw::oio::Copier;
            type Composer = opendal::raw::oio::Composer;
            fn info(&self) -> opendal::raw::ServiceInfo { self.0.info_dyn() }
            fn capability(&self) -> opendal::Capability {
                let mut cap = self.0.capability_dyn();
                cap.copy = false;
                cap
            }
            async fn create_dir(&self, ctx: &opendal::OperationContext, path: &str, args: opendal::raw::OpCreateDir) -> opendal::Result<opendal::raw::RpCreateDir> { self.0.create_dir_dyn(ctx, path, args).await }
            async fn stat(&self, ctx: &opendal::OperationContext, path: &str, args: opendal::raw::OpStat) -> opendal::Result<opendal::raw::RpStat> { self.0.stat_dyn(ctx, path, args).await }
            fn read(&self, ctx: &opendal::OperationContext, path: &str, args: opendal::raw::OpRead) -> opendal::Result<Self::Reader> { self.0.read_dyn(ctx, path, args) }
            fn write(&self, ctx: &opendal::OperationContext, path: &str, args: opendal::raw::OpWrite) -> opendal::Result<Self::Writer> { self.0.write_dyn(ctx, path, args) }
            fn delete(&self, ctx: &opendal::OperationContext) -> opendal::Result<Self::Deleter> { self.0.delete_dyn(ctx) }
            fn list(&self, ctx: &opendal::OperationContext, path: &str, args: opendal::raw::OpList) -> opendal::Result<Self::Lister> { self.0.list_dyn(ctx, path, args) }
            fn copy(&self, ctx: &opendal::OperationContext, from: &str, to: &str, args: opendal::raw::OpCopy) -> opendal::Result<Self::Copier> { self.0.copy_dyn(ctx, from, to, args) }
            fn compose(&self, ctx: &opendal::OperationContext, to: &str, args: opendal::raw::OpCompose) -> opendal::Result<Self::Composer> { self.0.compose_dyn(ctx, to, args) }
            async fn rename(&self, ctx: &opendal::OperationContext, from: &str, to: &str, args: opendal::raw::OpRename) -> opendal::Result<opendal::raw::RpRename> { self.0.rename_dyn(ctx, from, to, args).await }
            async fn restore(&self, ctx: &opendal::OperationContext, path: &str, args: opendal::raw::OpRestore) -> opendal::Result<opendal::raw::RpRestore> { self.0.restore_dyn(ctx, path, args).await }
            async fn presign(&self, ctx: &opendal::OperationContext, path: &str, args: opendal::raw::OpPresign) -> opendal::Result<opendal::raw::RpPresign> { self.0.presign_dyn(ctx, path, args).await }
        }
        match self {
            Self::Remote { op, runtime, multipart, webdav_empty, webdav_trust, connection_security, s3_condition_qualification } => {
                Self::Remote {
                    op: op.layer(DisableNativeCopyLayer),
                    runtime,
                    multipart,
                    webdav_empty,
                    webdav_trust,
                    connection_security,
                    s3_condition_qualification,
                }
            }
            other => other,
        }
    }
    /// Bounded, conditional remote-source streaming copy to single target
    /// publication + strong-version readback. Zero local temp spool.
    /// Explicitly returns `NamespaceMutationHold::RemoteCopyUnqualified` when
    /// the backend or endpoint lacks verified conditional/length/ownership
    /// semantics. Never aborts multipart parts after completion is dispatched.
    #[doc(hidden)] pub fn serve_remote_copy_stream(&self,source:&str,dest:&str,observed_src:&Stat)->Result<()>{
        use cloudsync_base::storage_capability::NamespaceMutationHold;
        checked_relative(source)?;
        checked_relative(dest)?;
        ensure!(source!=dest,"remote copy source and destination are identical");
        match self{
            Self::Remote{op,runtime,multipart:Some(multipart),connection_security,..} if op.info().scheme()=="s3"=>{
                let caps=op.info().capability();
                if !(caps.read_with_if_match&&caps.write_with_if_not_exists&&caps.write_with_if_match){
                    return Err(NamespaceMutationHold::RemoteCopyUnqualified.into());
                }
                let isolated=s3_direct_isolated_reader(op,*connection_security)?;
                let size=observed_src.size;
                let (src_etag,prior)=cloudsync_transfer_io::wait_on(runtime,async{
                    let src_meta=isolated.stat(source).await?;
                    ensure!(src_meta.is_file()&&src_meta.content_length()==size,"S3 remote copy source changed");
                    let Some(src_etag)=src_meta.etag().filter(|t|remote_full_read::strong_etag(t)).map(str::to_owned) else{
                        return Err(NamespaceMutationHold::RemoteCopyUnqualified.into());
                    };
                    let prior=match isolated.stat(dest).await{
                        Ok(meta)=>{
                            ensure!(meta.is_file(),"S3 remote copy destination is not a file");
                            let Some(tag)=meta.etag().filter(|t|remote_full_read::strong_etag(t)).map(str::to_owned) else{
                                return Err(NamespaceMutationHold::RemoteCopyUnqualified.into());
                            };
                            Some(tag)
                        }
                        Err(e) if e.kind()==ErrorKind::NotFound=>None,
                        Err(e)=>return Err(e.into()),
                    };
                    Ok::<_,anyhow::Error>((src_etag,prior))
                })?;
                if !self.supports_direct_s3_conditional_publish(prior.as_deref(),size){
                    return Err(NamespaceMutationHold::RemoteCopyUnqualified.into());
                }
                let plan=multipart.for_size(size)?;
                cloudsync_transfer_io::wait_on(runtime,async{
                    let (streamed_digest,metadata)=if size<=plan.part as u64{
                        let data=if size==0{
                            let buf=isolated.read_with(source).if_match(&src_etag).await?;
                            ensure!(buf.is_empty(),"S3 remote copy source grew");
                            Vec::new()
                        }else{
                            let buf=isolated.read_with(source).if_match(&src_etag).range(0..size).await?;
                            ensure!(buf.len() as u64==size,"S3 remote copy short conditional read");
                            buf.to_vec()
                        };
                        let digest=cloudsync_base::model::digest(&data);
                        let after=isolated.stat(source).await?;
                        ensure!(after.is_file()&&after.content_length()==size&&after.etag()==Some(src_etag.as_str()),"S3 remote copy source changed");
                        let w=isolated.write_with(dest,data);
                        let meta=match prior.as_deref(){
                            Some(tag)=>w.if_match(tag).await?,
                            None=>w.if_not_exists(true).await?,
                        };
                        (digest,meta)
                    }else{
                        let w=isolated.writer_with(dest).chunk(plan.part).concurrent(plan.concurrency);
                        let mut writer=match prior.as_deref(){
                            Some(tag)=>w.if_match(tag).await?,
                            None=>w.if_not_exists(true).await?,
                        };
                        let mut close_dispatched=false;
                        let mut source_failed=false;
                        let mut digest=blake3::Hasher::new();
                        let result:Result<opendal::Metadata>=async{
                            let mut offset=0u64;
                            while offset<size{
                                let end=offset+(size-offset).min(S3_CONDITIONAL_RANGE_CHUNK);
                                let buf=match isolated.read_with(source).if_match(&src_etag).range(offset..end).await{
                                    Ok(buf)=>buf,
                                    Err(e)=>{source_failed=true;return Err(e.into());}
                                };
                                if buf.len() as u64!=end-offset{
                                    source_failed=true;
                                    bail!("S3 remote copy short conditional range");
                                }
                                for piece in buf.clone(){digest.update(&piece);}
                                writer.write(buf).await?;
                                offset=end;
                            }
                            let after=match isolated.stat(source).await{
                                Ok(meta)=>meta,
                                Err(e)=>{source_failed=true;return Err(e.into());}
                            };
                            if !(after.is_file()&&after.content_length()==size&&after.etag()==Some(src_etag.as_str())){
                                source_failed=true;
                                bail!("S3 remote copy source changed during stream");
                            }
                            // Once completion is dispatched, NEVER abort the
                            // multipart upload on error: recovery parts and
                            // unknown receipts must be preserved.
                            close_dispatched=true;
                            Ok(writer.close().await?)
                        }.await;
                        match result{
                            Ok(meta)=>(digest.finalize().to_hex().to_string(),meta),
                            Err(err)=>{
                                if !close_dispatched&&source_failed{
                                    let _=writer.abort().await;
                                }
                                return Err(if close_dispatched{
                                    err.context("S3 conditional remote copy completion outcome unknown; recovery multipart parts preserved")
                                }else{
                                    err
                                });
                            }
                        }
                    };
                    let published_etag=metadata.etag()
                        .filter(|t|remote_full_read::strong_etag(t))
                        .context("S3 remote copy response missing strong ETag validator")?
                        .to_owned();
                    let readback=s3_copy_conditional_observed_with_security(
                        op,*connection_security,dest,size,Some(&published_etag),&mut std::io::sink(),
                    ).await?;
                    ensure!(
                        readback.digest==streamed_digest&&readback.strong_etag.as_deref()==Some(published_etag.as_str()),
                        "S3 remote copy strong-version readback mismatch"
                    );
                    Ok(())
                })
            }
            Self::Remote{op,runtime,webdav_empty:Some(session),..} if op.info().scheme()=="webdav"=>{
                let caps=op.info().capability();
                if !(caps.rename&&caps.read_with_if_match){
                    return Err(NamespaceMutationHold::RemoteCopyUnqualified.into());
                }
                let size=observed_src.size;
                let stage=match dest.rsplit_once('/'){
                    Some((parent,_))=>format!("{parent}/.cloudsync-upload-{}",cloudsync_base::model::new_id()),
                    None=>format!(".cloudsync-upload-{}",cloudsync_base::model::new_id()),
                };
                cloudsync_transfer_io::wait_on(runtime,async{
                    let src_meta=op.stat(source).await?;
                    ensure!(src_meta.is_file()&&src_meta.content_length()==size,"WebDAV remote copy source changed");
                    let Some(src_etag)=src_meta.etag().filter(|t|remote_full_read::strong_etag(t)).map(str::to_owned) else{
                        return Err(NamespaceMutationHold::RemoteCopyUnqualified.into());
                    };
                    let overwrite=match op.stat(dest).await{
                        Ok(meta)=>{ensure!(meta.is_file(),"WebDAV remote copy destination is not a file");true}
                        Err(e) if e.kind()==ErrorKind::NotFound=>false,
                        Err(e)=>return Err(e.into()),
                    };
                    match op.stat(&stage).await{
                        Err(e) if e.kind()==ErrorKind::NotFound=>{},
                        Ok(_)=>bail!("WebDAV remote copy stage already exists; preserve stage"),
                        Err(e)=>return Err(e.into()),
                    }
                    const WEBDAV_COPY_CHUNK:u64=1<<20;
                    let op_stream=op.clone();
                    let src_path=source.to_owned();
                    let src_tag=src_etag.clone();
                    let stream=futures_util::stream::try_unfold((op_stream,src_path,src_tag,0u64,size),|(op,path,tag,offset,total)|async move{
                        if offset>=total{return Ok(None)}
                        let end=offset+(total-offset).min(WEBDAV_COPY_CHUNK);
                        let buf=op.read_with(&path).if_match(&tag).range(offset..end).await
                            .map_err(|e|std::io::Error::other(format!("WebDAV conditional source read failed: {e}")))?;
                        if buf.len() as u64!=end-offset{
                            return Err(std::io::Error::other("WebDAV conditional source short range"));
                        }
                        Ok::<_,std::io::Error>(Some((buf.to_bytes(),(op,path,tag,end,total))))
                    });
                    let streamed_digest=session.stage_put_stream(&stage,stream,size).await?;
                    let after=op.stat(source).await?;
                    ensure!(after.is_file()&&after.content_length()==size&&after.etag()==Some(src_etag.as_str()),"WebDAV remote copy source changed during stream");
                    let staged=remote_full_read::copy_observed(op,&stage,size,&mut std::io::sink()).await?;
                    ensure!(staged.digest==streamed_digest,"WebDAV remote copy staged readback differs; preserve stage");
                    let prepared=session.prepare_serve_move(&stage,dest,overwrite).await?;
                    session.dispatch_direct_move(prepared).await?;
                    // Never DELETE an unconfirmed stage after MOVE dispatch.
                    match op.stat(&stage).await{
                        Err(e) if e.kind()==ErrorKind::NotFound=>{},
                        _=>bail!("WebDAV remote copy MOVE stage disappearance unconfirmed; preserve stage"),
                    }
                    let final_obs=remote_full_read::copy_observed(op,dest,size,&mut std::io::sink()).await?;
                    ensure!(
                        final_obs.digest==streamed_digest&&final_obs.strong_etag.is_some(),
                        "WebDAV remote copy final strong-version readback mismatch"
                    );
                    Ok(())
                })
            }
            _=>Err(NamespaceMutationHold::RemoteCopyUnqualified.into()),
        }
    }
    #[doc(hidden)] pub fn serve_native_move(&self,from:&str,to:&str)->Result<bool>{
        checked_relative(from)?;
        checked_relative(to)?;
        match self {
            Self::Local(root)=>fs::rename(local_path(root,from)?,local_path(root,to)?)?,
            Self::Ftp(ftp)=>ftp.rename(from,to)?,
            Self::Sftp(s)=>{
                s.direct_path(from,false)?;
                s.direct_path(to,true)?;
                s.session.rename(&s.path(from),&s.path(to),None)?;
            }
            Self::Remote{op,runtime,..} if op.info().capability().rename=>cloudsync_transfer_io::wait_on(&runtime, op.rename(from,to))?,
            _=>return Ok(false),
        }
        Ok(true)
    }
    /// Direct data-file acknowledgement only. A successful PUT or multipart
    /// completion and equal length are not evidence of the current body.
    /// This full read verifies observed bytes, not a write CAS or protection
    /// from a writer after our final observation.
    #[doc(hidden)] pub fn supports_direct_s3_conditional_publish(&self,prior:Option<&str>,size:u64)->bool{
        let Self::Remote{op,runtime,multipart:Some(plan),s3_condition_qualification,connection_security,..}=self else{return false};
        let info=op.info();let caps=info.capability();
        if !(info.scheme()=="s3"&&caps.read_with_if_match&&match prior{
            Some(tag)=>caps.write_with_if_match&&remote_full_read::strong_etag(tag),None=>caps.write_with_if_not_exists}){return false}
        let Ok(plan)=plan.for_size(size) else{return false};
        let large=size>plan.part as u64;
        let mut qualification=cloudsync_transfer_io::wait(s3_condition_qualification.lock());
        if qualification.small.is_none(){
            match cloudsync_transfer_io::wait_on(&runtime, qualify_s3_session_conditions_with_security(op,false,*connection_security)){
                Ok(delete)=>{qualification.small=Some(true);qualification.delete=Some(delete);}
                Err(_)=>{qualification.small=Some(false);qualification.delete=Some(false);}
            }
        }
        if qualification.small!=Some(true){return false}
        if !large{return true}
        if qualification.multipart.is_none(){
            match cloudsync_transfer_io::wait_on(&runtime, qualify_s3_session_conditions_with_security(op,true,*connection_security)){
                Ok(delete)=>{qualification.multipart=Some(true);if !delete{qualification.delete=Some(false);}}
                Err(_)=>{qualification.multipart=Some(false);}
            }
        }
        qualification.multipart==Some(true)
    }
    #[doc(hidden)] pub fn supports_direct_s3_conditional_delete(&self)->bool{
        if !self.supports_direct_s3_conditional_publish(None,0){return false}
        let Self::Remote{s3_condition_qualification,..}=self else{return false};
        cloudsync_transfer_io::wait(s3_condition_qualification.lock()).delete==Some(true)
    }
    pub(crate) fn direct_s3_conditional_publish(&self,p:&str,source:&Path,
        desired:&cloudsync_base::ordinary_file::Identity,prior:Option<&str>,dispatch:&DirectDispatch)->Result<Option<String>>{
        ensure!(self.supports_direct_s3_conditional_publish(prior,desired.size),"S3 endpoint conditional semantics not qualified; preserve objects");
        let Self::Remote{op,runtime,multipart:Some(multipart),connection_security,..}=self else{bail!("S3 conditional publication unavailable")};
        cloudsync_transfer_io::wait_on(&runtime, conditional_direct_s3_publish_tracked(op,p,source,desired,prior,*multipart,false,dispatch,None,None,None,*connection_security))
    }
    #[doc(hidden)] pub fn direct_s3_conditional_publish_checked(&self,p:&str,source:&cloudsync_base::upload_source::StableUploadSource,
        desired:&cloudsync_base::ordinary_file::Identity,prior:Option<&str>,dispatch:&DirectDispatch,wire:Option<&mut(dyn Read+Send)>)->Result<Option<String>>{
        ensure!(self.supports_direct_s3_conditional_publish(prior,desired.size),"S3 endpoint conditional semantics not qualified; preserve objects");
        let Self::Remote{op,runtime,multipart:Some(multipart),connection_security,..}=self else{bail!("S3 conditional publication unavailable")};
        source.verify_unchanged()?;
        cloudsync_transfer_io::wait_on(&runtime,conditional_direct_s3_publish_tracked(op,p,source.path(),desired,prior,*multipart,false,dispatch,Some(source),wire,None,*connection_security))
    }
    #[doc(hidden)] pub fn direct_s3_archive_stream(&self,p:&str,remote_source:&str,observed:&DirectRemoteObservation)->Result<Option<String>>{
        let tag=observed.strong_etag.as_deref().context("archive requires exact original S3 generation")?;
        ensure!(self.supports_direct_s3_conditional_publish(None,observed.identity.size),"S3 archive route unqualified");
        let Self::Remote{op,runtime,multipart:Some(multipart),connection_security,..}=self else{bail!("S3 archive unavailable")};
        cloudsync_transfer_io::wait_on(runtime,conditional_direct_s3_publish_tracked(op,p,Path::new(""),&observed.identity,None,*multipart,false,
            &DirectDispatch::default(),None,None,Some((remote_source,tag)),*connection_security))
    }
    #[doc(hidden)] pub fn verify_direct_s3_receipt(&self,p:&str,desired:&cloudsync_base::ordinary_file::Identity,tag:&str)->Result<DirectRemoteObservation>{
        let Self::Remote{op,runtime,connection_security,..}=self else{bail!("S3 receipt verification unavailable")};
        ensure!(op.info().scheme()=="s3"&&remote_full_read::strong_etag(tag),"S3 actual strong publication receipt required");
        let observed=cloudsync_transfer_io::wait_on(&runtime, s3_copy_conditional_observed_with_security(op,*connection_security,p,desired.size,Some(tag),&mut std::io::sink()))?;
        ensure!(observed.digest==desired.digest&&observed.strong_etag.as_deref()==Some(tag),"S3 publication receipt no longer matches exact bytes");
        Ok(DirectRemoteObservation{identity:desired.clone(),strong_etag:observed.strong_etag,modified:observed.modified,local_file_id:None})
    }
    #[doc(hidden)] pub fn direct_s3_published_stamp(&self,p:&str,expected:&cloudsync_base::ordinary_file::Identity)->Result<Stat>{
        let Self::Remote{op,runtime,connection_security,..}=self else{bail!("Direct S3 readback unavailable")};
        ensure!(op.info().scheme()=="s3"&&p.strip_prefix("files/").is_some_and(|v|!v.is_empty()),"Direct S3 readback scope unavailable");
        checked_relative(p)?;
        cloudsync_transfer_io::wait_on(&runtime, async{
            let isolated=s3_direct_isolated_reader(op,*connection_security)?;
            let observed=remote_full_read::copy_observed(&isolated,p,expected.size,&mut std::io::sink()).await?;
            ensure!(observed.digest==expected.digest,"Direct S3 published target differs");
            Ok::<_,anyhow::Error>(Stat{file:true,size:expected.size,modified:observed.modified})
        }).context("Direct S3 publication not verified; retain local baseline and pending work")
    }
    #[doc(hidden)] pub fn is_webdav(&self)->bool{matches!(self,Self::Remote{op,..} if op.info().scheme()=="webdav")}
    #[doc(hidden)] pub fn direct_webdav_supported(&self)->bool{matches!(self,Self::Remote{op,webdav_empty:Some(_),..} if op.info().scheme()=="webdav"&&op.info().capability().rename)}
    /// Direct data-file publication only. Generic publication and Restic
    /// retain their existing routes. The callback must commit intent before
    /// this function sends the one prepared MOVE; no local pre-dispatch
    /// failure invokes it. Once invoked, unknown outcome survives restart.
    pub(crate) fn direct_webdav_publish<T>(&self,p:&str,source:&Path,expected:&cloudsync_base::ordinary_file::Identity,overwrite:bool,
        before_move:impl FnOnce(&DirectWebdavMoveWitness)->Result<T>)->Result<(T,DirectWebdavPublished)>{
        let stage=self.direct_webdav_stage(p,source,expected,overwrite)?;
        self.direct_webdav_finish(stage,before_move)
    }
    pub(crate) fn direct_webdav_stage(&self,p:&str,source:&Path,expected:&cloudsync_base::ordinary_file::Identity,overwrite:bool)->Result<DirectWebdavStage>{
        self.direct_webdav_stage_inner(p,source,expected,overwrite,None,None)
    }
    #[doc(hidden)] pub fn direct_webdav_stage_checked(&self,p:&str,source:&cloudsync_base::upload_source::StableUploadSource,
        expected:&cloudsync_base::ordinary_file::Identity,overwrite:bool)->Result<DirectWebdavStage>{
        self.direct_webdav_stage_inner(p,source.path(),expected,overwrite,Some(source),None)
    }
    #[doc(hidden)] pub fn direct_webdav_stage_wire(&self,p:&str,source:&cloudsync_base::upload_source::StableUploadSource,
        expected:&cloudsync_base::ordinary_file::Identity,overwrite:bool,wire:Box<dyn Read+Send>)->Result<DirectWebdavStage>{
        self.direct_webdav_stage_inner(p,source.path(),expected,overwrite,Some(source),Some(wire))
    }
    /// Single-pass async streaming stage PUT for known-length Serve routes
    /// (e.g. crypt-only fresh create). Streams bounded chunks directly to a
    /// unique `.cloudsync-upload-<32hex>` stage with exact `Content-Length`
    /// and `If-None-Match: *`, returning `(stage_path, wire_blake3)` without
    /// creating any local temporary file.
    #[doc(hidden)] pub async fn serve_webdav_stage_stream(
        &self,
        target: &str,
        wire_len: u64,
        stream: impl futures_util::Stream<Item = std::io::Result<bytes::Bytes>> + Send + 'static,
    ) -> Result<(String, String)> {
        let Self::Remote { op, webdav_empty: Some(session), .. } = self else {
            bail!("Serve WebDAV authenticated stage unavailable")
        };
        ensure!(op.info().scheme() == "webdav" && op.info().capability().rename, "Serve WebDAV MOVE unavailable");
        checked_relative(target)?;
        let stage = match target.rsplit_once('/') {
            Some((parent, _)) => {
                self.mkdir(parent)?;
                format!("{parent}/.cloudsync-upload-{}", cloudsync_base::model::new_id())
            }
            None => format!(".cloudsync-upload-{}", cloudsync_base::model::new_id()),
        };
        match op.stat(&stage).await {
            Err(e) if e.kind() == ErrorKind::NotFound => {},
            Ok(_) => bail!("Serve WebDAV stage already exists; preserve stage"),
            Err(e) => return Err(e.into()),
        }
        let digest = session.stage_async_stream_put(&stage, stream, wire_len).await?;
        Ok((stage, digest))
    }
    /// Independent full readback of an already-staged WebDAV object followed
    /// by preparing the single `MOVE` request (before durable intent arming).
    #[doc(hidden)] pub fn serve_webdav_prepare_stage_move(
        &self,
        stage: &str,
        target: &str,
        expected: &cloudsync_base::ordinary_file::Identity,
        overwrite: bool,
    ) -> Result<DirectWebdavStage> {
        let Self::Remote { op, runtime, webdav_empty: Some(session), .. } = self else {
            bail!("Serve WebDAV authenticated stage unavailable")
        };
        ensure!(op.info().scheme() == "webdav" && op.info().capability().rename, "Serve WebDAV MOVE unavailable");
        checked_relative(stage)?;
        checked_relative(target)?;
        let (verified, prepared) = cloudsync_transfer_io::wait_on(runtime, async {
            let observed = remote_full_read::copy_observed(op, stage, expected.size, &mut std::io::sink()).await?;
            ensure!(observed.digest == expected.digest, "Serve WebDAV staged readback differs; preserve stage");
            let prior = match op.stat(target).await {
                Ok(m) => serde_json::json!({"exists":true,"file":m.is_file(),"size":m.content_length(),"strong_etag":m.etag().filter(|tag|remote_full_read::strong_etag(tag))}),
                Err(e) if e.kind() == ErrorKind::NotFound => serde_json::json!({"exists":false}),
                Err(_) => serde_json::json!({"exists":null}),
            };
            let prepared = session.prepare_direct_move(stage, target, overwrite).await?;
            Ok::<_, anyhow::Error>((
                DirectWebdavMoveWitness {
                    stage: stage.to_owned(),
                    target: target.to_owned(),
                    size: expected.size,
                    digest: observed.digest,
                    stage_strong_etag: observed.strong_etag,
                    prior_observation: serde_json::to_string(&prior)?,
                },
                prepared,
            ))
        })?;
        Ok(DirectWebdavStage { verified, prepared })
    }
    fn direct_webdav_stage_inner(&self,p:&str,source:&Path,expected:&cloudsync_base::ordinary_file::Identity,overwrite:bool,
        held_source:Option<&cloudsync_base::upload_source::StableUploadSource>,wire:Option<Box<dyn Read+Send>>)->Result<DirectWebdavStage>{
        let Self::Remote{op,runtime,webdav_empty:Some(session),..}=self else{bail!("Direct WebDAV authenticated stage unavailable")};
        ensure!(op.info().scheme()=="webdav"&&op.info().capability().rename,"Direct WebDAV MOVE unavailable");
        checked_relative(p)?;let (parent,_)=p.rsplit_once('/').context("Direct WebDAV target parent missing")?;
        self.mkdir(parent)?;
        let stage=format!("{parent}/.cloudsync-upload-{}",cloudsync_base::model::new_id());
        let (verified,prepared)=cloudsync_transfer_io::wait_on(&runtime, async{
            match op.stat(&stage).await{
                Err(e) if e.kind()==ErrorKind::NotFound=>{},
                Ok(_)=>bail!("Direct WebDAV stage already exists; preserve stage"),
                Err(e)=>return Err(e.into()),
            }
            let size=expected.size;
            if let Some(mut wire)=wire{
                if size<=8*1024*1024{
                    let data=remote_store_parts::read_wire_small(wire.as_mut(),expected)?;
                    if let Some(s)=held_source{s.verify_unchanged()?;}
                    op.write(&stage,data).await?;
                }else{
                    let digest=session.stage_wire_put(&stage,wire,size).await?;
                    ensure!(digest==expected.digest,"Direct WebDAV prepared wire differs");
                }
            }else{
            let f=match held_source{Some(s)=>s.open_reader()?,None=>File::open(source)?};
            if f.metadata()?.len()!=size{
                if held_source.is_some(){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                bail!("Direct WebDAV stage source changed")
            }
            if size<=8*1024*1024{
                let data=read_small_publish_source(payload_read(&f)?,size).await?;ensure!(data.len() as u64==size,"Direct WebDAV stage source changed");
                if cloudsync_base::model::digest(&data)!=expected.digest{
                    if held_source.is_some(){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                    bail!("Direct WebDAV source differs before stage")
                }
                if let Some(s)=held_source{s.verify_unchanged()?;}
                op.write(&stage,data).await?;
            }else{
                let digest=session.stage_large_put(&stage,f,size).await?;
                if digest!=expected.digest{
                    if held_source.is_some(){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                    bail!("Direct WebDAV stage source digest changed")
                }
            }
            }
            let observed=remote_full_read::copy_observed(op,&stage,size,&mut std::io::sink()).await?;
            ensure!(observed.digest==expected.digest,"Direct WebDAV staged readback differs; preserve stage");
            if let Some(s)=held_source{s.verify_unchanged()?;}
            // Diagnostic evidence, NOT a condition on the first ordinary
            // write and never proof permitting unqualified recovery replay.
            let prior=match op.stat(p).await{
                Ok(m)=>serde_json::json!({"exists":true,"file":m.is_file(),"size":m.content_length(),"strong_etag":m.etag().filter(|tag|remote_full_read::strong_etag(tag))}),
                Err(e) if e.kind()==ErrorKind::NotFound=>serde_json::json!({"exists":false}),
                Err(_)=>serde_json::json!({"exists":null}),
            };
            let prepared=session.prepare_direct_move(&stage,p,overwrite).await?;
            Ok::<_,anyhow::Error>((DirectWebdavMoveWitness{stage,target:p.to_owned(),size,digest:observed.digest,stage_strong_etag:observed.strong_etag,prior_observation:serde_json::to_string(&prior)?},prepared))
        })?;
        Ok(DirectWebdavStage{verified,prepared})
    }
    #[doc(hidden)] pub fn direct_webdav_finish<T>(&self,stage:DirectWebdavStage,
        before_move:impl FnOnce(&DirectWebdavMoveWitness)->Result<T>)->Result<(T,DirectWebdavPublished)>{
        let Self::Remote{op,runtime,webdav_empty:Some(session),..}=self else{bail!("Direct WebDAV authenticated stage unavailable")};
        let DirectWebdavStage{verified,prepared}=stage;
        let p=verified.target.as_str();
        let expected=cloudsync_base::ordinary_file::Identity{size:verified.size,digest:verified.digest.clone()};
        // No await or request-building work between committing the intent
        // and executing the prepared request. A process crash in this
        // tiny window remains conservatively unknown, never auto-retired.
        let attempt=before_move(&verified)?;
        let published=cloudsync_transfer_io::wait_on(&runtime, async{
            session.dispatch_direct_move(prepared).await?;
            // No cleanup DELETE: a successful MOVE must consume its source.
            // A leftover/unknown stage retains the durable attempt instead of
            // deleting possibly significant remote data or replaying MOVE.
            match op.stat(&verified.stage).await{
                Err(e) if e.kind()==ErrorKind::NotFound=>{},
                _=>bail!("Direct WebDAV MOVE stage disappearance unconfirmed; preserve stage and versions"),
            }
            // A confirmed server response does not establish that a later
            // remote edit is ours. Verify actual current target content and
            // its observed metadata before admitting the local baseline.
            let observed=remote_full_read::copy_observed(op,p,expected.size,&mut std::io::sink()).await?;
            ensure!(observed.digest==expected.digest,"Direct WebDAV published target differs; preserve versions and witness");
            Ok::<_,anyhow::Error>(DirectWebdavPublished{stamp:Stat{file:true,size:expected.size,modified:observed.modified},target:p.to_owned(),digest:observed.digest,strong_etag:observed.strong_etag})
        }).context("Direct WebDAV MOVE protective conflict; preserve local and remote versions and witness")?;
        Ok((attempt,published))
    }
    #[doc(hidden)] pub fn verify_direct_webdav_published(&self,published:&DirectWebdavPublished)->Result<()>{
        let Self::Remote{op,runtime,..}=self else{bail!("Direct WebDAV verification unavailable")};
        ensure!(op.info().scheme()=="webdav","Direct WebDAV verification unavailable");
        cloudsync_transfer_io::wait_on(&runtime, async{
            // A quoted tag and an advertised conditional-read capability do
            // not establish peer-specific strong representation semantics.
            // Until a separately qualified authority exists, every Direct
            // WebDAV final check must verify the full current target bytes.
            // Keep a previously observed tag as an additional check only.
            let observed=remote_full_read::copy_observed(op,&published.target,published.stamp.size,&mut std::io::sink()).await?;
            ensure!(observed.digest==published.digest&&observed.modified==published.stamp.modified
                &&published.strong_etag.as_ref().is_none_or(|tag|observed.strong_etag.as_ref()==Some(tag)),
                "Direct WebDAV published target changed before baseline; preserve versions and witness");
            // This is an observation; no server-side CAS against a writer
            // after the final check is claimed.
            Ok(())
        }).context("Direct WebDAV MOVE protective conflict; target identity not confirmed before baseline")
    }
    pub fn publish(&self,p:&str,source:&Path)->Result<()>{
        self.publish_tracked(p,source,&DirectDispatch::default())
    }
    pub(crate) fn publish_tracked(&self,p:&str,source:&Path,dispatch:&DirectDispatch)->Result<()>{
        self.publish_tracked_observed(p,source,dispatch,None)
    }
    pub(crate) fn publish_tracked_observed(&self,p:&str,source:&Path,dispatch:&DirectDispatch,
        progress:Option<&mut cloudsync_base::transfer::FileProgress>)->Result<()>{
        self.publish_tracked_observed_inner(p,source,dispatch,progress,None)
    }
    /// Only the serial ordinary S3 single-PUT route can consume its existing
    /// bounded payload buffer before predecessor observation and journaling.
    /// Multipart and other protocols keep their existing streaming contracts.
    #[doc(hidden)] pub fn prepare_direct_s3_small(&self,p:&str,source:Arc<cloudsync_base::upload_source::StableUploadSource>,
        expected:&cloudsync_base::ordinary_file::Identity,additions:bool)->Result<Option<PreparedDirectS3Small>>{
        let Self::Remote{op,runtime,multipart,..}=self else{return Ok(None)};
        if op.info().scheme()!="s3"{return Ok(None)}
        checked_relative(p)?;
        ensure!(p.starts_with("files/"),"prepared Direct S3 target outside file namespace");
        let cap=op.info().capability();
        let threshold=if additions{
            self.qualify_s3_addition(expected.size)?;
            8*1024*1024
        }else{
            // Do not change a provider's distinct stage/rename or multipart
            // route. Only the exact single-target PUT already used by S3.
            if cap.rename||!cap.copy{return Ok(None)}
            multipart.map(|v|v.for_size(expected.size)).transpose()?.map_or(8*1024*1024,|v|v.part) as u64
        };
        if expected.size>threshold{return Ok(None)}
        if source.len()!=expected.size{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
        let body=cloudsync_transfer_io::wait_on(runtime,async{
            let file=source.open_reader()?;
            if file.metadata()?.len()!=expected.size{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
            let body=read_small_publish_source(payload_read(&file)?,expected.size).await?;
            if cloudsync_base::model::digest(&body)!=expected.digest{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
            source.verify_unchanged()?;
            Ok::<_,anyhow::Error>(body)
        })?;
        Ok(Some(PreparedDirectS3Small{store:self.clone(),target:p.to_owned(),source,body,additions}))
    }
    // An ordinary Direct source is not an immutable local spool. Every
    // candidate-producing route validates the transmitted logical/wire digest
    // and rechecks the shared held source BEFORE replacement/finish.
    #[doc(hidden)] pub fn publish_direct_checked(&self,p:&str,source:&cloudsync_base::upload_source::StableUploadSource,
        expected:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch,
        progress:Option<&mut cloudsync_base::transfer::FileProgress>)->Result<()>{
        if !(source.len()==expected.size){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
        source.verify_unchanged()?;
        self.publish_tracked_observed_inner(p,source.path(),dispatch,progress,Some((source,expected)))
    }
    fn publish_tracked_observed_inner(&self,p:&str,source:&Path,dispatch:&DirectDispatch,
        mut progress:Option<&mut cloudsync_base::transfer::FileProgress>,
        checked:Option<(&cloudsync_base::upload_source::StableUploadSource,&cloudsync_base::ordinary_file::Identity)>)->Result<()>{
        checked_relative(p)?;
        if let Some((parent,_))=p.rsplit_once('/'){self.mkdir(parent)?;}
        let name=match p.rsplit_once('/'){Some((d,_))=>format!("{d}/.cloudsync-upload-{}",cloudsync_base::model::new_id()),None=>format!(".cloudsync-upload-{}",cloudsync_base::model::new_id())};
        match self{
            Self::Local(root)=>{
                let dest=local_path(root,p)?;
                let parent=dest.parent().context("storage path has no parent")?;
                // A recognizable name for inspection. A killed run may leave it;
                // without a durable same-object owner receipt it stays untouched.
                let stage=format!("{DIRECT_STAGE}{}",cloudsync_base::model::new_id());
                let tmp=tempfile::Builder::new().prefix(&stage).rand_bytes(0).tempfile_in(parent)?;
                let input=match checked{Some((held,_))=>held.open_reader()?,None=>File::open(source)?};
                let mut reader=cloudsync_transfer_io::file::input(&input)?;
                let mut output=cloudsync_transfer_io::file::Writer::new(tmp.as_file(),0)?;
                if let Some((held,wanted))=checked{
                    let actual=if let Some(meter)=progress.as_deref_mut(){
                        cloudsync_base::ordinary_file::copy_checked(&mut reader,&mut meter.writer(&mut output),wanted.size)?
                    }else{
                        cloudsync_base::ordinary_file::copy_checked(&mut reader,&mut output,wanted.size)?
                    };
                    if !(&actual==wanted){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                    held.verify_unchanged()?;
                }else if let Some(meter)=progress.as_deref_mut(){
                    std::io::copy(&mut reader,&mut meter.writer(&mut output))?;
                }else{
                    std::io::copy(&mut reader,&mut output)?;
                }
                drop((reader,output));
                cloudsync_transfer_io::file::sync(tmp.as_file())?;
                if let Some((held,_))=checked{held.verify_unchanged()?;}
                dispatch.begin();
                tmp.persist(&dest).map_err(|e|e.error)?;
                cloudsync_base::model::sync_dir(parent)?;
                Ok(())
            }
            Self::Sftp(s)=>{
                ensure!(checked.is_none(),"Direct SFTP requires identity-bound owned stage route");
                let result=(||->Result<()>{
                    let mut f=s.session.create(&s.path(&name))?;
                    let mut reader=cloudsync_transfer_io::file::input(&File::open(source)?)?;
                    if let Some(meter)=progress.as_deref_mut(){
                        std::io::copy(&mut reader,&mut meter.writer(&mut f))?;
                    }else{std::io::copy(&mut reader,&mut f)?;}
                    f.flush()?;f.close()?;
                    dispatch.begin();
                    s.session.rename(&s.path(&name),&s.path(p),Some(ssh2::RenameFlags::OVERWRITE|ssh2::RenameFlags::ATOMIC|ssh2::RenameFlags::NATIVE))?;
                    Ok(())
                })();
                if result.is_err(){let _=s.session.unlink(&s.path(&name));}
                result
            }
            Self::Ftp(ftp)=>{
                let expected=ftp.upload(&name,source,progress.as_deref_mut(),checked.map(|(held,_)|held))?;
                if let Some((held,wanted))=checked{
                    if !(&expected==wanted){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                    held.verify_unchanged()?;
                }
                let observed=ftp.copy_full_checked(&name,expected.size,&mut std::io::sink());
                publish_verified_ftp_stage(&expected,observed,||{
                    if let Some((held,_))=checked{held.verify_unchanged()?;}
                    dispatch.begin();ftp.rename(&name,p)
                })
            }
            Self::GoogleDrive(d)=>{ensure!(checked.is_none(),"Direct checked publication unsupported by Google Drive route");d.store_publish(p,source)}
            Self::OneDrive(d)=>{ensure!(checked.is_none(),"Direct checked publication unsupported by OneDrive route");d.store_publish(p,source)}
            Self::Remote{op,runtime,multipart,webdav_empty,..}=>{
                let cap=op.info().capability();
                // S3 object replacement is atomic on completion of PUT/multipart.
                // WebDAV and FTP use a staging object followed by a server rename.
                let dest=if !cap.rename{ensure!(cap.copy,"storage cannot publish safely");p}else{&name};
                let result=cloudsync_transfer_io::wait_on(&runtime, async{
                    let held=match checked{Some((held,_))=>held.open_reader()?,None=>File::open(source)?};
                    let size=held.metadata()?.len();
                    if let Some((_,wanted))=checked{ensure!(size==wanted.size,"Direct remote source size changed");}
                    let mut f=payload_read(&held)?;
                    let upload=multipart.map(|v|v.for_size(size)).transpose()?;
                    let threshold=upload.map_or(8*1024*1024,|v|v.part) as u64;
                    if size<=threshold{
                        let data=read_small_publish_source(&mut f,size).await?;
                        if let Some((held,wanted))=checked{
                            if !(cloudsync_base::model::digest(&data)==wanted.digest){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                            held.verify_unchanged()?;
                        }
                        op.write(dest,data).await?;
                    }else if op.info().scheme()=="webdav"{
                        ensure!(cap.rename&&dest==name,"WebDAV large-file staging requires rename support");
                        let session=webdav_empty.as_ref().context("WebDAV large-file authenticated staging scope unavailable")?;
                        match op.stat(&name).await{
                            Err(error) if error.kind()==ErrorKind::NotFound=>{},
                            Ok(_)=>bail!("WebDAV staging path already exists; preserve existing object: {name}"),
                            Err(error)=>return Err(anyhow::Error::from(error).context("WebDAV stage absence not confirmed"))
                        }
                        let digest=session.stage_large_put(&name,held,size).await.with_context(||format!("WebDAV large staging PUT: {name}"))?;
                        if let Some((held,wanted))=checked{
                            if !(digest==wanted.digest){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                            held.verify_unchanged()?;
                        }
                        let mut sink=std::io::sink();
                        let received=remote_full_read::copy(op,&name,size,&mut sink).await.with_context(||format!("WebDAV large staging readback: {name}"))?;
                        ensure!(received==digest,"WebDAV staged file readback differs; preserve stage and old target: {name}");
                    }else{
                        use tokio::io::AsyncReadExt;
                        let mut w=if let Some(v)=upload{
                            op.writer_with(dest).chunk(v.part).concurrent(v.concurrency).await?
                        }else{op.writer(dest).await?};
                        let transfer=async{
                            let mut buf=vec![0u8;1024*1024];
                            if upload.is_some()||checked.is_some(){
                                let mut remaining=size;
                                let mut digest=checked.map(|_|blake3::Hasher::new());
                                while let Some(n)=read_s3_publish_chunk(&mut f,&mut buf,&mut remaining).await?{
                                    if let Some(hash)=digest.as_mut(){hash.update(&buf[..n]);}
                                    w.write(bytes::Bytes::copy_from_slice(&buf[..n])).await?;
                                    if let Some(meter)=progress.as_deref_mut(){meter.position(size-remaining);}
                                }
                                if let Some((held,wanted))=checked{
                                    if !(digest.expect("checked source hasher").finalize().to_hex().as_str()==wanted.digest){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                                    held.verify_unchanged()?;
                                }
                            }else{
                                loop{let n=f.read(&mut buf).await?;if n==0{break}w.write(bytes::Bytes::copy_from_slice(&buf[..n])).await?;}
                            }
                            w.close().await?;
                            Ok::<(),anyhow::Error>(())
                        }.await;
                        if let Err(error)=transfer{
                            let abort_confirmed=w.abort().await.is_ok();
                            if let Some(notice)=s3_multipart_abort_notice(upload.is_some(),abort_confirmed){
                                let _=writeln!(std::io::stderr().lock(),"{notice}");
                            }
                            return Err(error);
                        }
                    }
                    Ok::<(),anyhow::Error>(())
                }).and_then(|_|{
                    if cap.rename{
                        if let Some((held,_))=checked{held.verify_unchanged()?;}
                        cloudsync_transfer_io::wait_on(&runtime, op.rename(&name,p))?;Ok(())
                    }
                    else{Ok(())}
                });
                // Only remove the staging object once publish succeeded. On a
                // failed rename it is the only surviving copy of the new data.
                if dest==name&&result.is_ok(){let _=cloudsync_transfer_io::wait_on(&runtime, op.delete(&name));}
                result
            }
        }
    }
    pub fn put_bytes(&self,p:&str,data:&[u8])->Result<()>{
        // The borrowed byte API is retained. No input file is created.
        self.publish_parts(p,&[bytes::Bytes::copy_from_slice(data)])
    }
}
#[path="remote_store_parts.rs"]
mod remote_store_parts;

#[path="storage_lock.rs"]
mod storage_lock;
pub use storage_lock::StorageLock;
#[doc(hidden)] pub use storage_lock::staging as is_upload_stage;

#[cfg(test)]
mod multipart_tests{
    #[test]
    fn ftp_endpoint_literal_port_and_passive_mode_are_canonical(){
        use super::Ftp;
        use std::net::SocketAddr;
        for (scheme,url,host,port) in [
            ("ftp","ftp://[::1]:2121","::1",2121),
            ("ftps","ftps://[2001:db8::1]/","2001:db8::1",21),
            ("ftps","ftps://[::1]:2121","::1",2121),
            ("ftp","ftp://127.0.0.1:21","127.0.0.1",21),
            ("ftps","ftps://example.invalid:2121/","example.invalid",2121),
            ("ftp","ftp://example.invalid","example.invalid",21),
        ]{
            assert_eq!(Ftp::endpoint_parts(url,scheme).unwrap(),(host.to_owned(),port));
        }
        for url in ["ftp://[::1","ftp://[invalid]","ftp://example.invalid:0","ftp://example.invalid:65536",
            "ftp://user:pass@example.invalid","ftp://example.invalid/path","ftp://example.invalid?q=1",
            "ftp://example.invalid#fragment","https://example.invalid"]{
            assert!(Ftp::endpoint_parts(url,"ftp").is_err(),"unexpected valid endpoint {url}");
        }
        assert!(Ftp::endpoint_parts("ftp://example.invalid","ftps").is_err());
        assert!(Ftp::endpoint_parts("ftps:///","ftps").is_err());
        assert!(matches!(Ftp::passive_mode("[::1]:2121".parse::<SocketAddr>().unwrap()),suppaftp::Mode::ExtendedPassive));
        assert!(matches!(Ftp::passive_mode("127.0.0.1:2121".parse::<SocketAddr>().unwrap()),suppaftp::Mode::Passive));
    }
    #[test]
    fn ftps_shared_connection_security_binds_trust_and_file_workers(){
        use super::{Config,OpenStore,Store};
        use cloudsync_base::storage_config::ConnectionSecurity;
        let mut cfg:Config=serde_json::from_value(serde_json::json!({
            "backend":"ftps","processor_family":"cloudsync",
            "options":{"endpoint":"ftps://fixture.invalid:2121","user":"dummy","password":"dummy"}
        })).unwrap();
        let strict_store=cfg.open().unwrap();
        let Store::Ftp(strict)=&strict_store else{panic!("FTPS store required")};
        assert!(strict.tls&&strict.security==ConnectionSecurity::default());
        let strict_trust=strict_store.tls_trust_binding().unwrap();
        assert_eq!(strict_trust.0,cloudsync_base::trust_binding::TrustSnapshot::system_only().identity());
        assert!(!strict_trust.1);
        cfg.options.insert("ignore_tls_certificate_errors".into(),"true".into());
        let relaxed_store=cfg.open().unwrap();
        let Store::Ftp(relaxed)=&relaxed_store else{panic!("FTPS store required")};
        assert!(relaxed.tls&&relaxed.security.ignore_tls_certificate_errors);
        let relaxed_trust=relaxed_store.tls_trust_binding().unwrap();
        assert_ne!(relaxed_trust.0,strict_trust.0);
        assert!(relaxed_trust.1);
        let worker=relaxed_store.file_worker();
        let Store::Ftp(worker_ftp)=&worker else{panic!("FTPS worker required")};
        assert_eq!(worker_ftp.security,relaxed.security);
        assert_eq!(worker.tls_trust_binding(),Some(relaxed_trust));
        cfg.options.insert("ignore_tls_certificate_errors".into(),"false".into());
        assert_eq!(cfg.open().unwrap().tls_trust_binding().unwrap().0,strict_trust.0);
        cfg.options.insert("ignore_tls_certificate_errors".into(),"true".into());
        let dir=tempfile::tempdir().unwrap();let ca=dir.path().join("invalid.pem");
        std::fs::write(&ca,b"not a certificate").unwrap();
        cfg.options.insert("tls_ca_file".into(),ca.to_string_lossy().into_owned());
        assert!(cfg.open().is_err()); // opting out of TLS verification isn't permission to ignore a malformed configured CA.
        cfg.options.remove("tls_ca_file");
        cfg.backend="ftp".into();cfg.options.insert("endpoint".into(),"ftp://fixture.invalid:2121".into());
        let plain=cfg.open().unwrap();
        let Store::Ftp(plain_ftp)=&plain else{panic!("FTP store required")};
        assert!(!plain_ftp.tls&&plain.tls_trust_binding().is_none());
    }
    #[test]
    fn ftp_tcp_fallback_is_pre_session_and_uses_shared_deadline(){
        use super::Ftp;
        use std::{cell::Cell,io::{Error,ErrorKind},net::SocketAddr,time::Duration};
        let v6a="[::1]:2121".parse::<SocketAddr>().unwrap();
        let v6b="[::2]:2121".parse::<SocketAddr>().unwrap();
        let v4="127.0.0.1:2121".parse::<SocketAddr>().unwrap();
        let total=Duration::from_secs(15);
        let clock=Cell::new(Duration::ZERO);
        let mut attempts=Vec::new();
        let result=Ftp::connect_tcp_with_budget([v6a,v6b,v4,v6a],total,||clock.get(),|address,timeout|{
            attempts.push((*address,timeout));
            if *address==v6a{clock.set(clock.get()+timeout);Err(Error::new(ErrorKind::TimedOut,"synthetic unavailable family"))}else{Ok(*address)}
        }).unwrap();
        assert_eq!(result,v4);
        assert_eq!(attempts,[(v6a,Duration::from_secs(5)),(v4,Duration::from_secs(5))]);
        // A successful TCP choice has exhausted its sole retry boundary; no
        // greeting/TLS/login step is inside the injected connection helper.
        // An immediate refusal consumes no fake elapsed time, so the second
        // (last) address receives the entire remaining deadline, not a fixed half.
        let mut attempts=Vec::new();
        let error=Ftp::connect_tcp_with_budget::<()>([v6a,v4],total,||Duration::ZERO,|address,timeout|{
            attempts.push((*address,timeout));Err(Error::new(ErrorKind::ConnectionRefused,"synthetic refusal"))
        }).unwrap_err();
        assert_eq!(attempts,[(v6a,Duration::from_millis(7500)),(v4,total)]);
        assert_eq!(error.kind(),ErrorKind::ConnectionRefused);
        let clock=Cell::new(Duration::ZERO);
        let error=Ftp::connect_tcp_with_budget::<()>([v4],total,||clock.get(),|_,timeout|{
            assert_eq!(timeout,total);clock.set(total);Err(Error::new(ErrorKind::TimedOut,"synthetic timeout"))
        }).unwrap_err();
        assert_eq!(error.kind(),ErrorKind::TimedOut);
        let error=Ftp::connect_tcp_with_budget::<()>([],total,||Duration::ZERO,|_,_|panic!("empty address list" )).unwrap_err();
        assert_eq!(error.kind(),ErrorKind::NotFound);
        let clock=Cell::new(Duration::ZERO);
        let mut attempts=0;
        let error=Ftp::connect_tcp_with_budget::<()>([v4,v6a],total,||clock.get(),|_,timeout|{
            attempts+=1;assert_eq!(timeout,Duration::from_millis(7500));clock.set(total);Err(Error::new(ErrorKind::TimedOut,"synthetic deadline"))
        }).unwrap_err();
        assert_eq!(attempts,1);assert_eq!(error.kind(),ErrorKind::TimedOut);
    }
    #[test]
    fn ftp_upload_reader_binds_exact_stream_length_and_digest(){
        use super::FtpUploadReader;
        use std::io::{self,Read};
        for bytes in [&b""[..],&b"ordinary synthetic stage"[..]]{
            let mut r=FtpUploadReader::new(bytes,bytes.len() as u64);
            let mut copied=Vec::new();
            let sent=io::copy(&mut r,&mut copied).unwrap();
            let got=r.finish(sent).unwrap();
            assert_eq!(copied,bytes);
            assert_eq!(got.size,bytes.len() as u64);
            assert_eq!(got.digest,blake3::hash(bytes).to_hex().to_string());
        }
        let mut short=FtpUploadReader::new(&b"abc"[..],4);
        assert_eq!(io::copy(&mut short,&mut io::sink()).unwrap_err().kind(),io::ErrorKind::UnexpectedEof);
        let mut long=FtpUploadReader::new(&b"abc"[..],2);
        let mut sent=Vec::new();
        assert_eq!(io::copy(&mut long,&mut sent).unwrap_err().kind(),io::ErrorKind::InvalidData);
        assert_eq!(sent,b"ab");
        let mut unconfirmed=FtpUploadReader::new(&b"x"[..],1);
        unconfirmed.read_exact(&mut [0u8;1]).unwrap();
        assert!(unconfirmed.finish(1).is_err());
    }
    #[test]
    fn ftp_stage_mismatch_never_admits_rename(){
        use super::publish_verified_ftp_stage;
        use std::{cell::Cell,io};
        let expected=cloudsync_base::ordinary_file::copy_checked(&mut &b"old/new stage"[..],&mut io::sink(),13).unwrap();
        let renamed=Cell::new(0);
        let changed=cloudsync_base::ordinary_file::copy_checked(&mut &b"bad/new stage"[..],&mut io::sink(),13).unwrap();
        assert_eq!(changed.size,expected.size);
        assert!(publish_verified_ftp_stage(&expected,Ok(changed),||{renamed.set(renamed.get()+1);Ok(())}).is_err());
        let short=cloudsync_base::ordinary_file::copy_checked(&mut &b"short"[..],&mut io::sink(),expected.size).unwrap();
        assert!(publish_verified_ftp_stage(&expected,Ok(short),||{renamed.set(renamed.get()+1);Ok(())}).is_err());
        assert!(publish_verified_ftp_stage(&expected,Err(anyhow::anyhow!("synthetic readback loss")),||{renamed.set(renamed.get()+1);Ok(())}).is_err());
        assert_eq!(renamed.get(),0);
        publish_verified_ftp_stage(&expected,Ok(expected.clone()),||{renamed.set(renamed.get()+1);Ok(())}).unwrap();
        assert_eq!(renamed.get(),1);
    }
    #[test]
    fn sftp_tcp_dual_stack_fallback_interleaves_and_stops_after_connection(){
        use std::{cell::Cell,io::{Error,ErrorKind},net::SocketAddr,time::Duration};
        let v6a="[::1]:22222".parse::<SocketAddr>().unwrap();
        let v6b="[::2]:22222".parse::<SocketAddr>().unwrap();
        let v4a="127.0.0.1:22222".parse::<SocketAddr>().unwrap();
        let v4b="127.0.0.2:22222".parse::<SocketAddr>().unwrap();
        let ordered=super::Sftp::ordered_tcp_addresses([v6a,v6b,v4a,v6a,v4b]);
        assert_eq!(ordered,[v6a,v4a,v6b,v4b]);
        assert_eq!(super::Sftp::ordered_tcp_addresses([v4b,v4a,v6a,v6b]),[v4b,v6a,v4a,v6b]);
        assert_eq!(super::Sftp::ordered_tcp_addresses([v6b,v6a,v6b]),[v6b,v6a]);
        let clock=Cell::new(Duration::ZERO);
        let mut attempts=Vec::new();
        let result=super::Sftp::connect_tcp_with_budget(&ordered,Duration::from_secs(15),||clock.get(),|address,timeout|{
            attempts.push((*address,timeout));
            if *address==v6a{
                clock.set(clock.get()+timeout);
                Err(Error::new(ErrorKind::TimedOut,"synthetic unavailable family"))
            }else{Ok(*address)}
        }).unwrap();
        assert_eq!(result,v4a);
        assert_eq!(attempts,[(v6a,Duration::from_millis(3750)),(v4a,Duration::from_millis(3750))]);
        // The verification phase happens only after this helper returned.
        // A changed pin must be a terminal identity error, not another dial.
        assert!(super::Sftp::require_reconnect_host_key(b"synthetic changed key",Some(&cloudsync_base::model::digest(b"synthetic prior key"))).is_err());
        assert_eq!(attempts.len(),2);
    }
    #[test]
    fn sftp_tcp_fallback_preserves_single_timeout_and_shared_deadline(){
        use std::{cell::Cell,io::{Error,ErrorKind},net::SocketAddr,time::Duration};
        let a="127.0.0.1:22222".parse::<SocketAddr>().unwrap();
        let b="[::1]:22222".parse::<SocketAddr>().unwrap();
        let total=Duration::from_secs(15);
        let clock=Cell::new(Duration::ZERO);
        let mut attempts=Vec::new();
        let err=super::Sftp::connect_tcp_with_budget::<()>(&[a],total,||clock.get(),|address,timeout|{
            attempts.push((*address,timeout));
            Err(Error::new(ErrorKind::ConnectionRefused,"synthetic refusal"))
        }).unwrap_err();
        assert_eq!(err.kind(),ErrorKind::ConnectionRefused);
        assert_eq!(attempts,[(a,total)]);
        attempts.clear();
        let err=super::Sftp::connect_tcp_with_budget::<()>(&[a,b],total,||clock.get(),|address,timeout|{
            attempts.push((*address,timeout));
            // Deterministic fake elapsed time includes time spent outside
            // the socket attempt as well as its own timeout.
            clock.set(total);
            Err(Error::new(ErrorKind::TimedOut,"synthetic deadline"))
        }).unwrap_err();
        assert_eq!(err.kind(),ErrorKind::TimedOut);
        assert_eq!(attempts,[(a,Duration::from_millis(7500))]);
        let err=super::Sftp::connect_tcp_with_budget::<()>(&[],total,||Duration::ZERO,|_,_|panic!("empty list must not dial")).unwrap_err();
        assert_eq!(err.kind(),ErrorKind::NotFound);
        let clock=Cell::new(Duration::ZERO);
        let mut attempts=Vec::new();
        let err=super::Sftp::connect_tcp_with_budget::<()>(&[a,b],total,||clock.get(),|address,timeout|{
            attempts.push((*address,timeout));
            clock.set(clock.get()+timeout);
            Err(Error::new(ErrorKind::TimedOut,"synthetic timeout"))
        }).unwrap_err();
        assert_eq!(err.kind(),ErrorKind::TimedOut);
        assert_eq!(attempts,[(a,Duration::from_millis(7500)),(b,Duration::from_millis(7500))]);
        assert_eq!(clock.get(),total);
    }
    #[test]
    fn sftp_ipv6_literal_matches_standard_known_hosts_port_without_weakening_pins(){
        use base64::Engine as _;
        use ssh2::{CheckResult,KnownHostFileKind};
        fn public_blob(marker:u8)->Vec<u8>{
            let mut blob=Vec::new();
            blob.extend(11u32.to_be_bytes());
            blob.extend(b"ssh-ed25519");
            blob.extend(32u32.to_be_bytes());
            blob.extend([marker;32]);
            blob
        }
        let pinned=public_blob(0x31);
        let different=public_blob(0x52);
        let encoded=base64::engine::general_purpose::STANDARD.encode(&pinned);
        let session=ssh2::Session::new().unwrap();
        let mut known=session.known_hosts().unwrap();
        // Standard OpenSSH file syntax, port-specific synthetic public key.
        known.read_str(&format!("[::1]:22222 ssh-ed25519 {encoded}\n"),KnownHostFileKind::OpenSSH).unwrap();
        let endpoint=reqwest::Url::parse("sftp://[::1]:22222").unwrap();
        assert_eq!(endpoint.host_str(),Some("[::1]"));
        assert!(!matches!(known.check_port(endpoint.host_str().unwrap(),22222,&pinned),CheckResult::Match));
        let host=super::Sftp::endpoint_host(&endpoint).unwrap();
        assert_eq!(host,"::1");
        assert!(super::Sftp::verify_known_host(&known,host,22222,&pinned).is_ok());
        for (port,key) in [(22222,different.as_slice()),(22223,pinned.as_slice())]{
            let err=super::Sftp::verify_known_host(&known,host,port,key).unwrap_err();
            assert!(matches!(err.downcast_ref::<super::SftpHostIdentityError>(),Some(super::SftpHostIdentityError::Unverified)));
        }
        assert!(super::Sftp::require_reconnect_host_key(&different,Some(&cloudsync_base::model::digest(&pinned))).is_err());
        // Existing IPv4 port-specific and DNS default-port pin syntax stays
        // unchanged, with no DNS resolution or network socket in this test.
        known.read_str(&format!("[127.0.0.1]:22222 ssh-ed25519 {encoded}\n"),KnownHostFileKind::OpenSSH).unwrap();
        known.read_str(&format!("example.invalid ssh-ed25519 {encoded}\n"),KnownHostFileKind::OpenSSH).unwrap();
        for (url,expected,port) in [("sftp://127.0.0.1:22222","127.0.0.1",22222),("sftp://example.invalid","example.invalid",22)]{
            let endpoint=reqwest::Url::parse(url).unwrap();
            let host=super::Sftp::endpoint_host(&endpoint).unwrap();
            assert_eq!(host,expected);
            assert!(super::Sftp::verify_known_host(&known,host,port,&pinned).is_ok());
            assert!(super::Sftp::verify_known_host(&known,host,port,&different).is_err());
        }
    }
    #[test]
    fn sftp_explicit_changed_known_pin_accepts_fresh_connection_only(){
        use base64::Engine as _;
        use cloudsync_base::storage_config::ConnectionSecurity;
        fn public_blob(marker:u8)->Vec<u8>{
            let mut blob=Vec::new();
            blob.extend(11u32.to_be_bytes());blob.extend(b"ssh-ed25519");
            blob.extend(32u32.to_be_bytes());blob.extend([marker;32]);blob
        }
        let old=public_blob(0x31);let changed=public_blob(0x52);
        let encoded=base64::engine::general_purpose::STANDARD.encode(&old);
        let t=tempfile::tempdir().unwrap();let path=t.path().join("known_hosts");
        let contents=format!("[::1]:22222 ssh-ed25519 {encoded}\nexample.invalid ssh-ed25519 {encoded}\n");
        std::fs::write(&path,contents.as_bytes()).unwrap();
        let session=ssh2::Session::new().unwrap();
        let mut config:super::Config=serde_json::from_value(serde_json::json!({"backend":"sftp","processor_family":"cloudsync"})).unwrap();
        let strict=config.connection_security().unwrap();
        assert_eq!(strict,ConnectionSecurity::default());
        assert!(!strict.ignore_tls_certificate_errors);
        config.options.insert("ignore_tls_certificate_errors".into(),"true".into());
        let relaxed=config.connection_security().unwrap();
        for (host,port) in [("::1",22222),("example.invalid",22)]{
            assert!(super::Sftp::verify_configured_host(&session,&path,host,port,&old,strict).is_ok());
            assert!(super::Sftp::verify_configured_host(&session,&path,host,port,&changed,strict).is_err());
            assert!(super::Sftp::verify_configured_host(&session,&path,host,port,&changed,relaxed).is_ok());
            // Disabling the opt-in checks the original pin, not the previously
            // observed replacement. No new pin is written by verification.
            assert!(super::Sftp::verify_configured_host(&session,&path,host,port,&changed,strict).is_err());
            assert!(super::Sftp::verify_configured_host(&session,&path,host,port,&old,strict).is_ok());
        }
        for (host,port) in [("::1",22223),("example.invalid",22222),("unknown.invalid",22)]{
            assert!(super::Sftp::verify_configured_host(&session,&path,host,port,&changed,relaxed).is_err());
        }
        let previous=cloudsync_base::model::digest(&old);let actual=cloudsync_base::model::digest(&changed);
        assert_ne!(previous,actual);
        assert!(super::Sftp::require_reconnect_host_key(&changed,None).is_ok());
        assert!(matches!(super::Sftp::require_reconnect_host_key(&changed,Some(&previous)).unwrap_err().downcast_ref::<super::SftpHostIdentityError>(),Some(super::SftpHostIdentityError::Changed)));
        assert!(super::Sftp::require_reconnect_host_key(&changed,Some(&actual)).is_ok());
        assert!(super::Sftp::native_expected_host_binding(&actual,Some(&previous)).is_err());
        assert_eq!(std::fs::read(&path).unwrap(),contents.as_bytes());
    }
    #[test]
    fn sftp_changed_pin_option_rejects_missing_and_malformed_trust_evidence(){
        use base64::Engine as _;
        use cloudsync_base::storage_config::ConnectionSecurity;
        let mut actual=vec![];actual.extend(11u32.to_be_bytes());
        actual.extend(b"ssh-ed25519");actual.extend(32u32.to_be_bytes());actual.extend([0x52;32]);
        let relaxed=ConnectionSecurity{ignore_tls_certificate_errors:true,..ConnectionSecurity::default()};
        let t=tempfile::tempdir().unwrap();let path=t.path().join("known_hosts");
        let session=ssh2::Session::new().unwrap();
        assert!(super::Sftp::verify_configured_host(&session,&path,"fixture.invalid",22,&actual,relaxed).is_err());
        let mut broken=vec![];broken.extend(11u32.to_be_bytes());broken.extend(b"ssh-ed25519");broken.extend(1u32.to_be_bytes());broken.push(0x31);
        let syntactically_encoded_broken=base64::engine::general_purpose::STANDARD.encode(&broken);
        for content in [
            "fixture.invalid ssh-ed25519 !!!!\n".to_owned(),
            format!("fixture.invalid ssh-ed25519 {syntactically_encoded_broken}\n"),
            "fixture.invalid\n".to_owned(),
            "# empty trust file\n".to_owned(),
            "@revoked fixture.invalid ssh-ed25519 AAAA\n".to_owned(),
        ]{
            std::fs::write(&path,content.as_bytes()).unwrap();
            assert!(super::Sftp::verify_configured_host(&session,&path,"fixture.invalid",22,&actual,relaxed).is_err());
            assert_eq!(std::fs::read(&path).unwrap(),content.as_bytes());
        }
    }
    #[test]
    fn sftp_reconnect_requires_previously_authenticated_host_key(){
        let main=b"synthetic prior primary public key";
        let native=b"synthetic prior native public key";
        let main_binding=cloudsync_base::model::digest(main);
        let native_binding=cloudsync_base::model::digest(native);
        assert!(super::Sftp::require_reconnect_host_key(main,None).is_ok());
        assert!(super::Sftp::require_reconnect_host_key(main,Some(&main_binding)).is_ok());
        assert!(super::Sftp::require_reconnect_host_key(native,Some(&native_binding)).is_ok());
        assert!(matches!(super::Sftp::require_reconnect_host_key(native,Some(&main_binding)).unwrap_err().downcast_ref::<super::SftpHostIdentityError>(),Some(super::SftpHostIdentityError::Changed)));
        assert!(super::Sftp::require_reconnect_host_key(main,Some(&native_binding)).is_err());
    }
    #[test]
    fn native_sftp_initial_and_reconnect_share_exact_ordinary_host_pin(){
        let ordinary=cloudsync_base::model::digest(b"synthetic ordinary host");
        let other=cloudsync_base::model::digest(b"synthetic other host");
        let first=super::Sftp::native_expected_host_binding(&ordinary,None).unwrap();
        assert_eq!(first,ordinary);
        assert!(super::Sftp::require_reconnect_host_key(b"synthetic ordinary host",Some(first)).is_ok());
        assert!(super::Sftp::require_reconnect_host_key(b"synthetic other host",Some(first)).is_err());
        assert_eq!(super::Sftp::native_expected_host_binding(&ordinary,Some(&ordinary)).unwrap(),ordinary);
        assert!(matches!(super::Sftp::native_expected_host_binding(&ordinary,Some(&other)).unwrap_err().downcast_ref::<super::SftpHostIdentityError>(),Some(super::SftpHostIdentityError::Changed)));
    }
    #[test]
    fn s3_multipart_abort_notice_only_reports_unconfirmed_s3_cleanup(){
        use super::s3_multipart_abort_notice;
        assert_eq!(s3_multipart_abort_notice(true,true),None);
        assert_eq!(s3_multipart_abort_notice(false,true),None);
        assert_eq!(s3_multipart_abort_notice(false,false),None);
        assert_eq!(s3_multipart_abort_notice(true,false),Some("S3 multipart upload failed; cleanup of temporary upload state could not be confirmed."));
    }
    use super::*;
    #[test]
    fn ordinary_local_empty_and_absent_listing_are_not_remote_deletion_proof(){
        use cloudsync_base::ordinary_file::Identity;
        use cloudsync_base::ordinary_reconcile::{plan,DeletePolicy,Plan,Seen};
        let t=tempfile::tempdir().unwrap();
        let remote=t.path().join("remote");let local=t.path().join("local");
        fs::create_dir(&remote).unwrap();fs::create_dir(&local).unwrap();
        let store=Store::Local(remote.clone());
        store.mkdir("empty").unwrap();store.mkdir("neighbor").unwrap();
        store.put_bytes("neighbor/retained.bin",b"independent remote bytes").unwrap();
        let retained=b"earlier synchronized local bytes";
        fs::write(local.join("retained.bin"),retained).unwrap();
        // Existing empty directory and never-created directory share the
        // current provider list result. A stat is only a separate observation.
        let empty=store.list("empty").unwrap();let absent=store.list("not-created").unwrap();
        assert!(empty.is_empty());assert_eq!(empty,absent);
        let present=store.stat("empty").unwrap().expect("actual empty directory");
        assert!(!present.file);assert!(store.stat("not-created").unwrap().is_none());
        assert!(store.list("neighbor").unwrap().iter().any(|p|p=="neighbor/retained.bin"));
        let base=Identity{digest:cloudsync_base::model::digest(retained),size:retained.len() as u64};
        // No complete remote generation/version was exposed by either listing.
        // Even with deletion opted in, the existing ordinary planner must
        // preserve an unknown remote observation, not manufacture Missing.
        let deletes=DeletePolicy{local:true,remote:true};
        for listing in [&empty,&absent]{
            assert!(listing.is_empty());
            assert_eq!(plan(Some(&base),&Seen::File(base.clone()),&Seen::Unknown,&deletes),Plan::Deferred);
        }
        assert_eq!(fs::read(local.join("retained.bin")).unwrap(),retained);
        assert_eq!(store.read_all("neighbor/retained.bin").unwrap(),b"independent remote bytes");
        assert!(store.stat("empty").unwrap().is_some());assert!(store.stat("not-created").unwrap().is_none());
    }
    #[test]
    fn local_delete_dir_is_recursive_idempotent_and_prefix_safe(){
        let t=tempfile::tempdir().unwrap();
        let store=Store::Local(t.path().to_path_buf());
        store.mkdir("tree/sub/deeper").unwrap();
        store.put_bytes("tree/a.txt",b"a").unwrap();
        store.put_bytes("tree/sub/b.txt",b"b").unwrap();
        store.put_bytes("tree/sub/deeper/c.txt",b"c").unwrap();
        store.put_bytes("tree2/keep.txt",b"keep").unwrap();
        store.mkdir("empty").unwrap();
        store.delete_dir("tree").unwrap();
        assert!(!t.path().join("tree").exists());
        assert_eq!(store.read_all("tree2/keep.txt").unwrap(),b"keep");
        store.delete_dir("tree").unwrap();
        store.delete_dir("missing").unwrap();
        store.delete_dir("empty").unwrap();
        assert!(!t.path().join("empty").exists());
        store.put_bytes("single",b"one").unwrap();
        store.delete_dir("single").unwrap();
        assert!(!t.path().join("single").exists());
        assert!(store.delete_dir("").is_err());
        assert!(store.delete_dir("tree2/../tree").is_err());
    }
    #[test]
    fn options_and_part_count(){
        let mut options=HashMap::from([("multipart_part_mib".into(),"5".into()),("multipart_concurrency".into(),"8".into()),("bucket".into(),"test".into())]);
        let settings=Multipart::from_options(&mut options).unwrap();
        assert_eq!(settings.part,5*1024*1024);
        assert_eq!(settings.concurrency,8);
        assert_eq!(options.len(),1);
        let large=settings.for_size(100*1024*1024*1024).unwrap();
        assert!(large.part as u64*10000>=100*1024*1024*1024);
        for (part,concurrency) in [("4","1"),("513","1"),("16","0"),("512","16"),("bad","2")]{
            let mut options=HashMap::from([("multipart_part_mib".into(),part.into()),("multipart_concurrency".into(),concurrency.into())]);
            assert!(Multipart::from_options(&mut options).is_err());
        }
    }
    #[test]
    fn s3_wire_plan_separates_config_adaptation_and_payload_allowance(){
        const MIB:u64=1024*1024;
        let mut options=HashMap::from([("multipart_part_mib".into(),"5".into()),("multipart_concurrency".into(),"8".into())]);
        let configured=Multipart::from_options(&mut options).unwrap();
        let single=configured.wire_plan(5*MIB).unwrap();
        assert_eq!(single.multipart_part_count,0);
        assert_eq!(single.estimated_payload_buffer_bytes,5*MIB+1);
        let multi=configured.wire_plan(5*MIB+1).unwrap();
        assert_eq!(multi.multipart_part_count,2);
        assert_eq!(multi.configured_part_bytes,5*MIB);
        assert_eq!(multi.effective_part_bytes,5*MIB);
        assert_eq!(multi.effective_concurrency,8);
        assert_eq!(multi.estimated_payload_buffer_bytes,52*MIB);
        let mut max=HashMap::from([("multipart_part_mib".into(),"512".into()),("multipart_concurrency".into(),"2".into())]);
        let max=Multipart::from_options(&mut max).unwrap();
        let nominal=max.wire_plan(1024*MIB+1).unwrap();
        assert_eq!(nominal.estimated_payload_buffer_bytes,2050*MIB);
        let size=512*MIB*10000+1;
        let adaptive=max.wire_plan(size).unwrap();
        assert_eq!(adaptive.configured_part_bytes,512*MIB);
        assert_eq!(adaptive.effective_part_bytes,513*MIB);
        assert_eq!(adaptive.effective_concurrency,1);
        assert!(adaptive.multipart_part_count<=10000);
        assert_eq!(adaptive.estimated_payload_buffer_bytes,1541*MIB);
        assert!(max.wire_plan(1024*MIB*10000+1).is_err());
        assert_eq!(max.for_size(size).unwrap().part as u64,adaptive.effective_part_bytes);
        assert!(Store::Local(std::path::PathBuf::new()).s3_multipart_wire_plan(size).unwrap().is_none());
    }
    #[test]
    fn tuning_preserves_storage_identity(){
        let mut config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"s3".into(),options:BTreeMap::from([("bucket".into(),"test".into())]),credentials:BTreeMap::new()};
        let identity=config.fingerprint().unwrap();
        config.options.insert("multipart_part_mib".into(),"32".into());
        config.options.insert("multipart_concurrency".into(),"4".into());
        assert_eq!(identity,config.fingerprint().unwrap());
        config.options.insert("bucket".into(),"other".into());
        assert_ne!(identity,config.fingerprint().unwrap());
    }
}

#[path="webdav_empty.rs"]
mod webdav_empty;


// Complete ordinary object reads must not restart FTP RETR for each hash
// buffer. Finalize exactly one data transfer on the native authenticated
// control session; any failure returns error, never replays a partial output.
impl Ftp{
 fn copy_full_checked(&self,path:&str,size:u64,out:&mut impl Write)->Result<cloudsync_base::ordinary_file::Identity>{
    let mut guard=cloudsync_transfer_io::wait(self.connection.lock());
    let mut connection=match guard.take(){Some(c)=>c,None=>self.connect()?};
    let result=(||->Result<cloudsync_base::ordinary_file::Identity>{
       ensure!(connection.size(path)? as u64==size,"FTP object length changed before full read");
       let mut stream=connection.retr_as_stream(path)?;
       let identity=cloudsync_base::ordinary_file::copy_checked(&mut stream,out,size)?;
       ensure!(identity.size==size,"short FTP complete read");
       connection.finalize_retr_stream(stream)?;
       ensure!(connection.size(path)? as u64==size,"FTP object length changed during full read");
       Ok(identity)
    })();
    if result.is_ok(){*guard=Some(connection);}
    result
 }
 fn remove_file_checked(&self,path:&str)->Result<()>{
    let mut guard=cloudsync_transfer_io::wait(self.connection.lock());
    let mut connection=match guard.take(){Some(c)=>c,None=>self.connect()?};
    // FTP 550 is ambiguous (not found or permission denied). Do not classify
    // all such failures as successful deletion, or silently retry mutation.
    let result=connection.rm(path).map_err(|e|anyhow::anyhow!("FTP file removal failed: {e}"));
    if result.is_ok(){*guard=Some(connection);}
    result
 }
}
impl Store{
 /// Stream/hash one exact ordinary object without materializing it in memory.
 /// This is content verification, not a server-native conditional read.
 #[doc(hidden)] pub fn copy_full_checked(&self,p:&str,size:u64,out:&mut impl Write)->Result<cloudsync_base::ordinary_file::Identity>{
    checked_relative(p)?;
    // HTTP object reads have their own exact metadata/stream verification to
    // avoid one separate GET per MiB and preserve an available ETag witness.
    if let Self::Remote{op,runtime,..}=self{
        let digest=cloudsync_transfer_io::wait_on(&runtime, remote_full_read::copy(op,p,size,out))?;
        return Ok(cloudsync_base::ordinary_file::Identity{size,digest})
    }
    let before=self.stat(p)?.context("storage file missing")?;
    ensure!(before.file&&before.size==size,"storage file length changed");
    let identity=match self{
      Self::Local(root)=>{
         let mut f=cloudsync_transfer_io::file::input(&File::open(local_path(root,p)?)?)?;
         cloudsync_base::ordinary_file::copy_checked(&mut f,out,size)?
      },
      Self::Sftp(s)=>{
         let mut f=s.session.open(&s.path(p))?;
         let identity=cloudsync_base::ordinary_file::copy_checked(&mut f,out,size)?;
         f.close()?;
         identity
      },
      Self::GoogleDrive(d)=>d.store_copy(p,size,out)?,
      Self::OneDrive(d)=>d.store_copy(p,size,out)?,
      Self::Ftp(ftp)=>ftp.copy_full_checked(p,size,out)?,
      Self::Remote{..}=>unreachable!("HTTP read handled above"),
    };
    ensure!(identity.size==size&&self.stat(p)?.as_ref()==Some(&before),"storage changed during complete read");
    Ok(identity)
 }
}


// Direct-only strict legacy SFTP fallback. No replacement is ever performed
// through legacy rename: only standard v3 no-overwrite creation + readback.
impl Sftp {
    fn direct_path(&self,p:&str,allow_missing:bool)->Result<Option<PathBuf>>{
        checked_relative(p)?;
        if let Some(m)=&self.mapping{let _=m.lexical_relative(p)?;}
        let actual_root=self.session.realpath(Path::new(&self.root))?;
        #[cfg(windows)]
        ensure!(crate::sftp_native::same_sftp_canonical(&actual_root,&self.canonical_root),"configured SFTP root changed");
        #[cfg(not(windows))]
        ensure!(actual_root==self.canonical_root,"configured SFTP root changed");
        let canonical=self.canonical_root.to_str().context("non-UTF8 canonical SFTP root")?.trim_end_matches('/');
        let parts:Vec<_>=p.split('/').collect();let mut rel=String::new();
        for (i,part) in parts.iter().enumerate(){
            if !rel.is_empty(){rel.push('/');}rel.push_str(part);
            let current=self.path(&rel);
            let stat=match self.session.lstat(&current){
                Ok(stat)=>stat,
                Err(e) if allow_missing&&e.code()==ssh2::ErrorCode::SFTP(2)=>return Ok(None),
                Err(e)=>return Err(e.into())
            };
            ensure!(if i+1==parts.len(){stat.is_file()||stat.is_dir()}else{stat.is_dir()},"SFTP path has nonregular component");
            let expected=PathBuf::from(format!("{canonical}/{rel}"));
            let resolved=self.session.realpath(&current)?;
            #[cfg(windows)]
            ensure!(crate::sftp_native::same_sftp_canonical(&resolved,&expected),"SFTP path leaves or aliases configured root");
            #[cfg(not(windows))]
            ensure!(resolved==expected,"SFTP path leaves or aliases configured root");
        }
        Ok(Some(self.path(p)))
    }
    fn direct_observe_legacy(&self,p:&str,limit:u64)->Result<Option<cloudsync_base::ordinary_file::Identity>>{
        let Some(path)=self.direct_path(p,true)? else{return Ok(None)};
        let stat=self.session.lstat(&path)?;
        let size=stat.size.context("SFTP file length unavailable")?;
        ensure!(stat.is_file()&&size<=limit,"SFTP existing object not regular or exceeds bound");
        let mut file=self.session.open(&path)?;
        let identity=cloudsync_base::ordinary_file::copy_checked(&mut file,&mut std::io::sink(),limit)?;
        file.close()?;
        let after=self.session.lstat(&path)?;
        ensure!(identity.size==size&&after.is_file()&&after.size==stat.size&&after.mtime==stat.mtime&&self.direct_path(p,false)?.is_some(),"SFTP object changed during verified read");
        Ok(Some(identity))
    }
    fn direct_stage_legacy(&self,p:&str,work:&Path,source:&Path,expected:&cloudsync_base::ordinary_file::Identity)->Result<()>{
        let canonical_work=work.canonicalize()?;
        let source_parent=source.parent().context("missing stage source parent")?.canonicalize()?;
        let metadata=fs::symlink_metadata(source)?;
        ensure!(source_parent==canonical_work&&metadata.is_file()&&!metadata.file_type().is_symlink(),"private SFTP stage source outside work area");
        #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(metadata.file_attributes()&0x400==0,"reparse SFTP stage source");}
        if let Some(found)=self.direct_observe_legacy(p,expected.size)?{ensure!(&found==expected,"pre-existing candidate differs");return Ok(())}
        let (parent,_)=p.rsplit_once('/').context("owned staged path requires parent")?;
        ensure!(self.direct_path(parent,false)?.is_some(),"SFTP stage parent missing");
        let stage=self.path(p);
        let mut reader=cloudsync_transfer_io::file::input(&File::open(source)?)?;
        let mut remote=self.session.open_mode(&stage,ssh2::OpenFlags::CREATE|ssh2::OpenFlags::EXCLUSIVE|ssh2::OpenFlags::WRITE,0o600,ssh2::OpenType::File)?;
        let actual=cloudsync_base::ordinary_file::copy_checked(&mut reader,&mut remote,expected.size)?;
        remote.flush()?;remote.close()?;
        ensure!(&actual==expected&&self.direct_observe_legacy(p,expected.size)?.as_ref()==Some(expected),"incomplete owned candidate retained");
        Ok(())
    }
    fn qualify_direct_no_replace(&self)->Result<()>{
        let nonce=cloudsync_base::model::new_id();
        ensure!(self.direct_path(".cloudsync-direct",false)?.is_some(),"SFTP Direct metadata scope unavailable");
        let dir=format!(".cloudsync-direct/rename-probe-{nonce}");
        self.session.mkdir(&self.path(&dir),0o700)?;
        ensure!(self.direct_path(&dir,false)?.is_some(),"SFTP rename probe directory not qualified");
        let a=format!("{dir}/source");let b=format!("{dir}/occupied");let c=format!("{dir}/moved");
        let first=format!("CloudSync synthetic rename probe source {nonce}");
        let second=format!("CloudSync synthetic rename probe occupied {nonce}");
        let identity=|data:&str|cloudsync_base::ordinary_file::Identity{size:data.len() as u64,digest:cloudsync_base::model::digest(data.as_bytes())};
        let ia=identity(&first);let ib=identity(&second);
        for (name,data) in [(&a,first.as_bytes()),(&b,second.as_bytes())]{
            ensure!(self.direct_path(name,true)?.is_none(),"SFTP rename probe name occupied");
            let mut file=self.session.open_mode(&self.path(name),ssh2::OpenFlags::CREATE|ssh2::OpenFlags::EXCLUSIVE|ssh2::OpenFlags::WRITE,0o600,ssh2::OpenType::File)?;
            file.write_all(data)?;file.flush()?;file.close()?;
        }
        let matches=|name:&str,id:&cloudsync_base::ordinary_file::Identity|->Result<bool>{Ok(self.direct_observe_legacy(name,id.size)?.as_ref()==Some(id))};
        ensure!(matches(&a,&ia)?&&matches(&b,&ib)?,"SFTP rename probe bytes not verified");
        let rejected=self.session.rename(&self.path(&a),&self.path(&b),Some(ssh2::RenameFlags::empty())).is_err();
        ensure!(rejected&&matches(&a,&ia)?&&matches(&b,&ib)?,"SFTP server did not prove no-replace rename");
        ensure!(self.direct_path(&c,true)?.is_none(),"SFTP rename probe third name occupied");
        self.session.rename(&self.path(&a),&self.path(&c),Some(ssh2::RenameFlags::empty()))?;
        ensure!(self.direct_path(&a,true)?.is_none()&&matches(&c,&ia)?&&matches(&b,&ib)?,"SFTP no-replace rename did not move exact probe");
        // Only the exact, verified synthetic probe names in this unique
        // metadata directory are disposable. No recursive or ambiguous cleanup.
        for (name,id) in [(&b,&ib),(&c,&ia)]{
            ensure!(matches(name,id)?,"SFTP rename probe changed; retain evidence");
            self.session.unlink(&self.path(name))?;
            ensure!(self.direct_path(name,true)?.is_none(),"SFTP rename probe cleanup unconfirmed");
        }
        self.session.rmdir(&self.path(&dir))?;
        ensure!(self.direct_path(&dir,true)?.is_none(),"SFTP rename probe directory cleanup unconfirmed");
        Ok(())
    }
    fn direct_quarantine(&self,p:&str,archive:&str,expected:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch)->Result<()>{
        let supported=*self.no_replace_rename.get_or_init(||self.qualify_direct_no_replace().is_ok());
        ensure!(supported,"SFTP server no-replace quarantine unavailable; preserve remote file");
        let old= self.direct_observe_legacy(p,expected.size)?;
        ensure!(old.as_ref()==Some(expected),"SFTP predecessor changed; preserve remote file");
        ensure!(self.direct_path(archive,true)?.is_none(),"SFTP quarantine already occupied; retain both names");
        let source=self.direct_path(p,false)?.context("SFTP quarantine source missing")?;
        let dest=self.path(archive);
        ensure!(source.parent()==dest.parent(),"SFTP quarantine must be a sibling");
        // Only rename. Never unlink an observed data pathname, never replace
        // either destination, never retry a request with uncertain outcome.
        dispatch.begin();
        self.session.rename(&source,&dest,Some(ssh2::RenameFlags::empty()))
            .context("SFTP quarantine outcome unknown; retain pending operation and both names")?;
        const LIMIT:u64=4*1024*1024*1024;
        let moved=self.direct_observe_legacy(archive,LIMIT)?.context("SFTP moved archive missing; retain pending operation")?;
        if &moved==expected&&self.direct_path(p,true)?.is_none(){return Ok(())}
        // A concurrent successor may now occupy the source. Preserve it and
        // the quarantine. If absent, attempt exactly one no-clobber restoration
        // of the actual bytes we moved, not the earlier observed version.
        if &moved!=expected&&self.direct_path(p,true)?.is_none(){
            let from=self.direct_path(archive,false)?.context("SFTP quarantine no longer present")?;
            let to=self.path(p);
            self.session.rename(&from,&to,Some(ssh2::RenameFlags::empty()))
                .context("SFTP quarantine restoration unresolved; retain both names")?;
            ensure!(self.direct_path(archive,true)?.is_none()
                &&self.direct_observe_legacy(p,LIMIT)?.as_ref()==Some(&moved),
                "SFTP quarantine restoration not verified; retain pending operation");
        }
        bail!("SFTP concurrent change during quarantine; preserve both versions and pending operation")
    }
    fn direct_create_legacy(&self,stage:&str,target:&str,expected:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch)->Result<()>{
        ensure!(self.direct_observe_legacy(stage,expected.size)?.as_ref()==Some(expected),"unverified staged candidate");
        if let Some(found)=self.direct_observe_legacy(target,expected.size)?{ensure!(&found==expected,"new SFTP target already occupied");return Ok(())}
        ensure!(self.direct_path(target.rsplit_once('/').context("owned target parent")?.0,false)?.is_some(),"SFTP target parent missing");
        let staged=self.path(stage);let dest=self.path(target);
        dispatch.begin();
        let result=self.session.rename(&staged,&dest,Some(ssh2::RenameFlags::empty()));
        if self.direct_observe_legacy(target,expected.size)?.as_ref()==Some(expected){return Ok(())}
        result?;anyhow::bail!("standard no-overwrite SFTP creation not confirmed")
    }
}

fn sftp_delete_quarantine_path(p:&str,op_id:&str)->Result<String>{
    checked_relative(p)?;
    ensure!(p.starts_with("files/")&&!p.split('/').any(|v|v.to_ascii_lowercase().starts_with(".cloudsync-upload-"))
        &&op_id.len()==32&&op_id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()),"invalid SFTP quarantine scope");
    let (parent,_)=p.rsplit_once('/').context("SFTP quarantine parent missing")?;
    let archive=format!("{parent}/.cloudsync-upload-{op_id}-quarantine");
    checked_relative(&archive)?;ensure!(p!=archive,"SFTP quarantine aliases source");Ok(archive)
}


#[cfg(test)]
#[test]
fn direct_sftp_quarantine_path_is_operation_bound_reserved_sibling(){
    let op="0123456789abcdef0123456789abcdef";
    assert_eq!(sftp_delete_quarantine_path("files/folder/file.bin",op).unwrap(),
        "files/folder/.cloudsync-upload-0123456789abcdef0123456789abcdef-quarantine");
    assert!(sftp_delete_quarantine_path(".cloudsync-direct/owner.json",op).is_err());
    assert!(sftp_delete_quarantine_path("files/../other",op).is_err());
    assert!(sftp_delete_quarantine_path("files/folder/.cloudsync-upload-other",op).is_err());
    assert!(sftp_delete_quarantine_path("files/file.bin","../../other").is_err());
}
impl Store{
    // Reopen recovery must prove the exact operation-owned sibling archive;
    // merely observing source absence does not qualify a successful deletion.
    #[doc(hidden)] pub fn sftp_delete_quarantine_observation(&self,p:&str,op_id:&str)->Result<Option<cloudsync_base::ordinary_file::Identity>>{
        let Self::Sftp(s)=self else{bail!("not an SFTP repository")};
        s.direct_observe_legacy(&sftp_delete_quarantine_path(p,op_id)?,4*1024*1024*1024)
    }
    #[doc(hidden)] pub fn is_sftp(&self)->bool{matches!(self,Self::Sftp(_))}
    #[doc(hidden)] pub fn sftp_owned_observe(&self,p:&str,limit:u64)->Result<Option<cloudsync_base::ordinary_file::Identity>>{
        let Self::Sftp(s)=self else{bail!("not an SFTP repository")};
        // A missing ancestor is an explicit legacy lstat NoSuchFile, not a
        // failed native scope check defaulting to missing.
        let Some(known_path)=s.direct_path(p,true)? else{return Ok(None)};let meta=s.session.lstat(&known_path)?;ensure!(meta.is_file()&&meta.size.is_some_and(|v|v<=limit),"SFTP existing object differs from the expected regular file or size; preserve both versions");
        #[cfg(windows)]if let Some(native)=&s.native{
            let native=cloudsync_transfer_io::wait(native.lock());
            return Ok(native.observe_exact(p,limit)?.map(|v|cloudsync_base::ordinary_file::Identity{size:v.size,digest:v.blake3}));
        }
        s.direct_observe_legacy(p,limit)
    }
    #[doc(hidden)] pub fn sftp_owned_stage(&self,p:&str,work:&Path,source:&Path,expected:&cloudsync_base::ordinary_file::Identity)->Result<()>{
        let Self::Sftp(s)=self else{bail!("not an SFTP repository")};
        #[cfg(windows)]if let Some(native)=&s.native{
            use crate::sftp_native::{Exact,StageCopy};
            let native=cloudsync_transfer_io::wait(native.lock());
            return match native.stage_from_local_fresh(p,work,source,&Exact{size:expected.size,blake3:expected.digest.clone()})?{
                StageCopy::Verified{..}=>Ok(()),
                _=>Err(anyhow::anyhow!("native SFTP candidate unconfirmed; preserve stage"))
            }
        }
        s.direct_stage_legacy(p,work,source,expected)
    }
    #[cfg(any(test,feature="test-fixtures"))]
    #[doc(hidden)] pub fn sftp_owned_create(&self,stage:&str,target:&str,expected:&cloudsync_base::ordinary_file::Identity)->Result<()>{
        self.sftp_owned_create_tracked(stage,target,expected,&DirectDispatch::default())
    }
    #[doc(hidden)] pub fn sftp_owned_create_tracked(&self,stage:&str,target:&str,expected:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch)->Result<()>{
        let Self::Sftp(s)=self else{bail!("not an SFTP repository")};
        s.direct_create_legacy(stage,target,expected,dispatch)
    }
    #[doc(hidden)] pub fn sftp_owned_replace(&self,stage:&str,target:&str,history:&str,new:&cloudsync_base::ordinary_file::Identity,old:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch)->Result<()>{
        let Self::Sftp(s)=self else{bail!("not an SFTP repository")};
        #[cfg(windows)]if let Some(native)=&s.native{
            use crate::sftp_native::{Exact,Publish};
            let native=cloudsync_transfer_io::wait(native.lock());
            let exact=|v:&cloudsync_base::ordinary_file::Identity|Exact{size:v.size,blake3:v.digest.clone()};
            // The native operation combines history and replacement; Pending can mean either.
            dispatch.begin();
            return match native.publish_with_history(stage,target,history,&exact(new),&exact(old))?{
                Publish::Confirmed{durability_verified}=>{
                    if !durability_verified{eprintln!("SYNC SFTP DURABILITY UNKNOWN");}Ok(())
                },
                _=>Err(anyhow::anyhow!("native SFTP replacement pending or unsupported; preserve both complete versions"))
            }
        }
        let _=(s,stage,target,history,new,old,dispatch);
        bail!("SFTP provider replacement requires verified native extension; old target and stage preserved")
    }
    pub(crate) fn sftp_validate_mapped_relative(&self,p:&str)->Result<Option<String>>{
        let Self::Sftp(s)=self else{return Ok(None)};
        checked_relative(p)?;
        s.mapping.as_ref().map(|m|m.lexical_relative(p)).transpose()
    }
    #[doc(hidden)] pub fn sftp_server_side_copy_verified(&self,src_rel:&str,dst_rel:&str,expected:&cloudsync_base::ordinary_file::Identity,dispatch:&DirectDispatch)->Result<bool>{
        let Self::Sftp(s)=self else{return Ok(false)};
        checked_relative(src_rel)?;checked_relative(dst_rel)?;
        if let Some(m)=&s.mapping{let _=m.lexical_relative(src_rel)?;let _=m.lexical_relative(dst_rel)?;}
        #[cfg(windows)]
        if let Some(native)=&s.native{
            use crate::sftp_native::{Exact,RangePart,StageCopy};
            if let Some((parent,_))=dst_rel.rsplit_once('/'){self.mkdir(parent)?;}
            let stage=match dst_rel.rsplit_once('/'){
                Some((parent,_))=>format!("{parent}/.cloudsync-upload-{}",cloudsync_base::model::new_id()),
                None=>format!(".cloudsync-upload-{}",cloudsync_base::model::new_id()),
            };
            let exact=Exact{size:expected.size,blake3:expected.digest.clone()};
            let copied={
                let guard=cloudsync_transfer_io::wait(native.lock());
                if !guard.caps.copy_data||expected.size==0{return Ok(false)}
                let part=RangePart{source:src_rel.to_owned(),source_exact:exact.clone(),offset:0,range:exact.clone()};
                guard.copy_ranges_to_fresh(&[part],&stage,&exact)?
            };
            match copied{
                StageCopy::Verified{..}=>{
                    self.sftp_owned_create_tracked(&stage,dst_rel,expected,dispatch)?;
                    return Ok(true);
                }
                StageCopy::Unsupported=>return Ok(false),
                StageCopy::Conflict|StageCopy::Pending=>bail!("native SFTP server-side copy-data could not be verified; candidate preserved"),
            }
        }
        let _=(expected,dispatch);
        Ok(false)
    }
}

#[derive(Clone,Debug,PartialEq,Eq)]
#[doc(hidden)] pub struct DirectRemoteObservation{
    pub identity:cloudsync_base::ordinary_file::Identity,
    pub strong_etag:Option<String>,
    pub modified:Option<String>,
    pub local_file_id:Option<String>,
}

const S3_CONDITIONAL_RANGE_CHUNK: u64 = 4 * 1024 * 1024;
// A Direct decode plan needs the same remote generation constraints as
// ordinary verified download, but bounded pull-based reads instead of a
// whole object spool. A Local peer holds the original shared source guard.
// Remote read capabilities are qualified once, per object, not each block.
#[doc(hidden)] pub struct DirectDecodeRanges<'a>{
    store:&'a Store,path:String,expected:DirectRemoteObservation,
    local:Option<cloudsync_base::upload_source::StableUploadSource>,
    remote:Option<(Operator,Arc<tokio::runtime::Runtime>)>,
}
impl DirectDecodeRanges<'_>{
    #[doc(hidden)] pub fn stat(&self)->Result<Option<Stat>>{
        self.store.sftp_validate_mapped_relative(&self.path)?;
        let stamp=if let Some(held)=&self.local{
            held.verify_unchanged()?;
            let file=held.open_reader()?;
            #[cfg(windows)]
            ensure!(Some(direct_local_file_id(&file)?)==self.expected.local_file_id,
                "remote content changed during download: Local generation");
            let meta=file.metadata()?;
            let modified=meta.modified().ok().and_then(|t|t.duration_since(std::time::UNIX_EPOCH).ok()).map(|t|t.as_nanos().to_string());
            Some(Stat{file:meta.is_file(),size:meta.len(),modified})
        }else if let Some((op,runtime))=&self.remote{
            let meta=match cloudsync_transfer_io::wait_on(runtime,op.stat(&self.path)){
                Ok(meta)=>meta,Err(e) if e.kind()==ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into()),
            };
            if let Some(tag)=self.expected.strong_etag.as_deref(){
                ensure!(meta.etag().filter(|t|remote_full_read::strong_etag(t))==Some(tag),
                    "remote strong ETag changed during download: {}",self.path);
            }
            Some(Stat{file:meta.is_file(),size:meta.content_length(),modified:meta.last_modified().map(|v|v.to_string())})
        }else{self.store.stat(&self.path)?};
        if let Some(s)=&stamp{
            ensure!(s.file&&s.size==self.expected.identity.size,"remote file size changed after download: {}",self.path);
            if let Some(prior)=&self.expected.modified{
                ensure!(s.modified.as_ref()==Some(prior),"remote content changed during download: metadata differs");
            }
        }
        Ok(stamp)
    }
    #[doc(hidden)] pub fn fetch(&self,offset:u64,len:u64)->Result<Vec<u8>>{
        ensure!(len<=S3_CONDITIONAL_RANGE_CHUNK&&offset.checked_add(len).is_some_and(|end|end<=self.expected.identity.size),
            "invalid Direct decode range");
        if len==0{return Ok(Vec::new())}
        let bytes=if let Some(held)=&self.local{
            let file=held.open_reader()?;
            let reader=cloudsync_transfer_io::file::Reader::new(&file,0)?;
            let b=cloudsync_transfer_io::wait(reader.read_exact_at(offset,len as usize))?;
            held.verify_unchanged()?;b
        }else if let Some((op,runtime))=&self.remote{
            let end=offset+len;
            let b=if let Some(tag)=self.expected.strong_etag.as_deref().filter(|_|op.info().capability().read_with_if_match){
                cloudsync_transfer_io::wait_on(runtime,async{op.read_with(&self.path).if_match(tag).range(offset..end).await}).map_err(|e|if e.kind()==ErrorKind::ConditionNotMatch{anyhow::Error::new(e).context("remote strong ETag changed during download")}else{e.into()})?
            }else{
                cloudsync_transfer_io::wait_on(runtime,async{op.read_with(&self.path).range(offset..end).await})?
            };
            b.to_vec()
        }else{
            self.store.sftp_validate_mapped_relative(&self.path)?;
            self.store.read(&self.path,offset,len)?
        };
        ensure!(bytes.len() as u64==len,"remote content changed during download: short bounded range");
        Ok(bytes)
    }
}
impl Store{
    #[doc(hidden)] pub fn prepare_direct_decode_ranges<'a>(&'a self,path:&str,expected:&DirectRemoteObservation)->Result<DirectDecodeRanges<'a>>{
        checked_relative(path)?;
        self.sftp_validate_mapped_relative(path)?;
        let local=match self{
            Self::Local(root)=>Some(cloudsync_base::upload_source::StableUploadSource::open(&local_path(root,path)?)?),
            _=>None,
        };
        let remote=match self{
            Self::Remote{op,runtime,connection_security,..}=>{
                let isolated=if op.info().scheme()=="s3"{s3_direct_isolated_reader(op,*connection_security)?}else{op.clone()};
                Some((isolated,runtime.clone()))
            }
            _=>None,
        };
        let ranges=DirectDecodeRanges{store:self,path:path.to_owned(),expected:expected.clone(),local,remote};
        ranges.stat()?.context("remote file disappeared after download")?;
        Ok(ranges)
    }
}
fn s3_direct_isolated_reader(op:&Operator,security:ConnectionSecurity)->Result<Operator>{
    let http=storage_http_builder(security).no_proxy()
        .connect_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(60))
        .http1_only().build()?;
    let transport=webdav_transport::strict_s3_transport(http,security);
    Ok(op.clone().with_context(op.context().with_http_transport(transport)))
}


/// Conditional S3 reader that verifies pre/post `stat` metadata and, when the
/// object has a strong ETag, reads through bounded `If-Match` + `Range` (206
/// Partial Content) windows (or single conditional GET when <= 4 MiB or 0 B),
/// immediately failing closed on 412 Precondition Failed or mid-read ETag drift
/// so a concurrently replaced object never overwrites local files.
#[cfg(test)]
async fn s3_copy_conditional_observed(
    op:&Operator,path:&str,size:u64,expected_strong_etag:Option<&str>,out:&mut impl Write,
)->Result<remote_full_read::ReadObservation>{
    s3_copy_conditional_observed_with_security(op,ConnectionSecurity::default(),path,size,expected_strong_etag,out).await
}
async fn s3_copy_conditional_observed_with_security(
    op: &Operator,
    security:ConnectionSecurity,
    path: &str,
    size: u64,
    expected_strong_etag: Option<&str>,
    out: &mut impl Write,
) -> Result<remote_full_read::ReadObservation> {
    let isolated=s3_direct_isolated_reader(op,security)?;
    let op=&isolated;
    let before = op.stat(path).await?;
    ensure!(
        before.is_file() && before.content_length() == size,
        "S3 object length changed before conditional read: {path}"
    );
    let strong = before
        .etag()
        .filter(|tag| remote_full_read::strong_etag(tag))
        .map(str::to_owned);
    if let Some(exp) = expected_strong_etag {
        ensure!(
            strong.as_deref() == Some(exp),
            "S3 strong ETag changed before conditional read: {path}"
        );
    }
    if size == 0 || strong.is_none() || !op.info().capability().read_with_if_match {
        let obs = remote_full_read::copy_observed_bound(op, path, size, expected_strong_etag, out).await?;
        if let Some(exp) = expected_strong_etag {
            ensure!(
                obs.strong_etag.as_deref() == Some(exp),
                "S3 strong ETag changed during read: {path}"
            );
        }
        return Ok(obs);
    }
    let tag = strong.as_deref().unwrap();
    let parallel = size > S3_CONDITIONAL_RANGE_CHUNK && cloudsync_base::transfer::threads_for(size)>1;
    let mut offset = if parallel {size} else {0};
    let mut hash = if parallel {
        remote_full_read::copy_version_ranges(&isolated,path,size,tag,out).await?
    } else { blake3::Hasher::new() };
    while offset < size {
        let end = offset + (size - offset).min(S3_CONDITIONAL_RANGE_CHUNK);
        let buf = isolated
            .read_with(path)
            .if_match(tag)
            .range(offset..end)
            .await
            .map_err(|e| {
                if e.kind() == ErrorKind::ConditionNotMatch {
                    anyhow::Error::from(e).context(format!(
                        "S3 conditional read rejected (412 Precondition Failed; object replaced during read): {path}"
                    ))
                } else {
                    anyhow::Error::from(e)
                }
            })?;
        let got = buf.len() as u64;
        ensure!(
            got == end - offset,
            "S3 conditional range length mismatch on {path}: expected {}, got {got}",
            end - offset
        );
        for chunk in buf {
            out.write_all(&chunk)?;
            hash.update(&chunk);
        }
        offset = end;
    }
    let after = op.stat(path).await?;
    ensure!(
        after.is_file()
            && after.content_length() == size
            && after.etag() == Some(tag)
            && before.last_modified() == after.last_modified(),
        "S3 object changed before post-read verification: {path}"
    );
    Ok(remote_full_read::ReadObservation {
        digest: hash.finalize().to_hex().to_string(),
        strong_etag: strong,
        modified: after.last_modified().map(|v| v.to_string()),
    })
}

impl Store{
    pub fn s3_multipart_config(&self) -> Option<(usize, usize)> {
        match self {
            Self::Remote { op, multipart: Some(m), .. } if op.info().scheme() == "s3" => {
                Some((m.part, m.concurrency))
            }
            _ => None,
        }
    }
    /// Read-only additive diagnostic. Existing configured tuple and upload path
    /// remain unchanged; this does not query or assert provider capabilities.
    pub fn s3_multipart_wire_plan(&self,object_size:u64)->Result<Option<S3MultipartWirePlan>>{
        match self{
            Self::Remote{op,multipart:Some(m),..} if op.info().scheme()=="s3"=>Ok(Some(m.wire_plan(object_size)?)),
            _=>Ok(None),
        }
    }
    #[doc(hidden)] pub fn observe_direct_verified(&self,p:&str,limit:u64)->Result<Option<DirectRemoteObservation>>{
        checked_relative(p)?;
        let _=self.sftp_validate_mapped_relative(p)?;
        if let Self::Remote{op,runtime,connection_security,..}=self{
            let is_s3 = op.info().scheme() == "s3";
            return cloudsync_transfer_io::wait_on(&runtime, async{
                let meta=match op.stat(p).await{
                    Ok(m)=>m,
                    Err(e) if e.kind()==ErrorKind::NotFound=>return Ok(None),
                    Err(e)=>return Err(e.into()),
                };
                if meta.is_dir(){return Ok(None)}
                ensure!(meta.is_file(),"unsupported remote storage object: {p}");
                let size=meta.content_length();
                ensure!(size<=limit,"remote object exceeds Direct bidirectional limit: {p}");
                let obs=if is_s3 {
                    s3_copy_conditional_observed_with_security(op,*connection_security,p,size,None,&mut std::io::sink()).await?
                } else {
                    remote_full_read::copy_observed(op,p,size,&mut std::io::sink()).await?
                };
                Ok(Some(DirectRemoteObservation{
                    identity:cloudsync_base::ordinary_file::Identity{size,digest:obs.digest},
                    strong_etag:obs.strong_etag,
                    modified:obs.modified,
                    local_file_id:None,
                }))
            });
        }
        if let Self::Sftp(_)=self{
            let before=match self.stat(p)?{
                Some(s) if s.file=>s,
                Some(_)=>return Ok(None),
                None=>return Ok(None),
            };
            ensure!(before.size<=limit,"SFTP object exceeds Direct bidirectional limit: {p}");
            let Some(identity)=self.sftp_owned_observe(p,limit)? else{return Ok(None)};
            let after=self.stat(p)?.context("SFTP file disappeared during verified observation")?;
            ensure!(after.file&&after.size==identity.size,"SFTP metadata changed during verified observation");
            return Ok(Some(DirectRemoteObservation{identity,strong_etag:None,modified:after.modified,local_file_id:None}));
        }
        if let Self::Local(root)=self{
            let path=local_path(root,p)?;
            let meta=match fs::symlink_metadata(&path){
                Ok(m)=>m,
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
                Err(e)=>return Err(e.into()),
            };
            ensure!(!meta.file_type().is_symlink(),"symbolic link in Local storage");
            if meta.is_dir(){return Ok(None)}
            ensure!(meta.is_file()&&meta.len()<=limit,"invalid or oversized Local storage file");
            let f=File::open(&path)?;
            #[cfg(windows)]
            let fid=Some(direct_local_file_id(&f)?);
            #[cfg(not(windows))]
            let fid=None;
            let identity=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&f)?,&mut std::io::sink(),meta.len())?;
            ensure!(identity.size==meta.len(),"Local storage file length changed while reading");
            let modified=f.metadata()?.modified().ok().and_then(|t|t.duration_since(std::time::UNIX_EPOCH).ok()).map(|t|t.as_nanos().to_string());
            return Ok(Some(DirectRemoteObservation{identity,strong_etag:None,modified,local_file_id:fid}));
        }
        bail!("Direct bidirectional verified observation unsupported for this legacy backend")
    }
    #[doc(hidden)] pub fn read_direct_verified(&self,p:&str,expected:&DirectRemoteObservation,out:&mut impl Write)->Result<DirectRemoteObservation>{
        checked_relative(p)?;
        let _=self.sftp_validate_mapped_relative(p)?;
        if let Self::Remote{op,runtime,connection_security,..}=self{
            let obs=if op.info().scheme()=="s3"{
                cloudsync_transfer_io::wait_on(&runtime, s3_copy_conditional_observed_with_security(op,*connection_security,p,expected.identity.size,expected.strong_etag.as_deref(),out))?
            }else{
                cloudsync_transfer_io::wait_on(&runtime, remote_full_read::copy_observed(op,p,expected.identity.size,out))?
            };
            ensure!(obs.digest==expected.identity.digest,"remote content changed during download: {p}");
            if let Some(tag)=&expected.strong_etag{
                ensure!(obs.strong_etag.as_ref()==Some(tag),"remote strong ETag changed during download: {p}");
            }
            return Ok(DirectRemoteObservation{
                identity:cloudsync_base::ordinary_file::Identity{size:expected.identity.size,digest:obs.digest},
                strong_etag:obs.strong_etag,
                modified:obs.modified,
                local_file_id:None,
            });
        }
        let identity=self.copy_full_checked(p,expected.identity.size,out)?;
        ensure!(identity==expected.identity,"remote content changed during download: {p}");
        let st=self.stat(p)?.context("remote file disappeared after download")?;
        ensure!(st.file&&st.size==expected.identity.size,"remote file size changed after download: {p}");
        Ok(DirectRemoteObservation{identity,strong_etag:None,modified:st.modified,local_file_id:expected.local_file_id.clone()})
    }
    // A refused Local archive is a conflict (false), not a completed delete
    // or an uncertain I/O outcome (Err).
    #[doc(hidden)] pub fn delete_direct_bidirectional_file(&self,p:&str,expected:&cloudsync_base::ordinary_file::Identity,op_id:&str,original_tag:Option<&str>,dispatch:&DirectDispatch)->Result<bool>{
        checked_relative(p)?;
        ensure!(p.starts_with("files/"),"Direct bidirectional delete outside files namespace");
        let _=self.sftp_validate_mapped_relative(p)?;
        match self{
            Self::Local(root)=>{
                let path=local_path(root,p)?;
                #[cfg(windows)]
                {
                    let _=(path,expected,op_id);
                    bail!("Local peer deletion requires operation-bound observed generation");
                }
                #[cfg(not(windows))]
                {
                    ensure!(op_id.len()==32&&op_id.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)),
                        "invalid Local peer deletion scope");
                    let dir=".cloudsync-direct/bidirectional-archive";
                    self.mkdir(dir)?;
                    cloudsync_base::model::sync_dir(&root.join(".cloudsync-direct"))?;
                    let key=format!("{dir}/deleted-{op_id}");
                    let verified=|name:&str|->Result<bool>{
                        if !self.stat(name)?.is_some_and(|s|s.file&&s.size==expected.size){return Ok(false)}
                        Ok(self.observe_direct_verified(name,expected.size)?.is_some_and(|o|o.identity==*expected))
                    };
                    if !verified(p)?{return Ok(false)}
                    let archive=local_path(root,&key)?;
                    // No-replace also syncs both parents. Other errors (including sync
                    // failures after rename) must leave the journal pending.
                    dispatch.begin();
                    if let Err(e)=cloudsync_base::rename::rename_no_replace(&path,&archive){
                        if e.downcast_ref::<std::io::Error>().is_some_and(|e|e.kind()==std::io::ErrorKind::AlreadyExists){return Ok(false)}
                        return Err(e)
                    }
                    // A pathname can change during verification. Restore a raced
                    // version only if that cannot overwrite a recreated live file.
                    let archive_matches=verified(&key)?;
                    if self.stat(p)?.is_some(){return Ok(false)}
                    if !archive_matches{
                        cloudsync_base::rename::rename_no_replace(&archive,&path).context("changed Local peer file could not be restored")?;
                    }
                    return Ok(archive_matches);
                }
            }
            Self::Sftp(s)=>{
                let archive=sftp_delete_quarantine_path(p,op_id)?;
                s.direct_quarantine(p,&archive,expected,dispatch)
            }
            Self::Remote{op,runtime,connection_security,..}=>{
                let scheme=op.info().scheme();
                ensure!(scheme=="s3","Direct WebDAV delete requires provider-qualified strong version semantics; preserve remote object");
                ensure!(self.supports_direct_s3_conditional_delete(),"Direct S3 deletion provider not qualified");
                let original=original_tag.context("original S3 scan tag missing; preserve object")?;
                cloudsync_transfer_io::wait_on(&runtime, async{
                    // Keep latest external W29 bounded conditional range read, bound to original scan tag.
                    let obs=s3_copy_conditional_observed_with_security(op,*connection_security,p,expected.size,Some(original),&mut std::io::sink()).await
                        .with_context(||format!("verify S3 object before delete: {p}"))?;
                    ensure!(obs.digest==expected.digest,"remote content changed before delete; preserving remote object: {p}");
                    let tag=obs.strong_etag.as_deref().context("Direct S3 strong version unavailable; preserve remote object")?;
                    ensure!(tag==original,"S3 original deletion validator changed");
                    conditional_direct_s3_delete_tracked(op,p,original,dispatch,*connection_security).await?;
                    Ok::<_,anyhow::Error>(())
                })?;
                ensure!(self.stat(p)?.is_none(),"remote object still present after delete: {p}");
                Ok(())
            }
            Self::GoogleDrive(_)=>bail!("use the native google-drive command for Google Drive synchronization"),
            Self::OneDrive(_)=>bail!("use the native onedrive command for OneDrive synchronization"),
            Self::Ftp(_)=>bail!("Direct bidirectional delete is unsupported on FTP/FTPS"),
        }?;
        Ok(true)
    }
}

/// What Direct may do on each backend. A wrong `true` lets it delete or move
/// without proof; a wrong `false` leaves work pending forever. SFTP has no row:
/// it needs a live session and Direct refuses the backend before connecting.
#[cfg(test)]
#[test]
fn direct_capability_table(){
    use cloudsync_base::transfer::Method::{self,*};
    let config=|backend:&str,options:&[(&str,&str)]|Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:backend.into(),
        options:options.iter().map(|(k,v)|((*k).into(),(*v).into())).collect(),credentials:BTreeMap::new()};
    let s3=|concurrency|config("s3",&[("endpoint","http://127.0.0.1:1"),("bucket","b"),("region","us-east-1"),
        ("access_key_id","a"),("secret_access_key","s"),("disable_config_load","true"),("disable_ec2_metadata","true"),
        ("multipart_part_mib","16"),("multipart_concurrency",concurrency)]).open().unwrap();
    // Only an exact answer to OPTIONS proves that a server removes empty
    // directories without racing a writer.
    let webdav=|header:Option<&'static str>|{
        let runtime=cloudsync_transfer_io::runtime().unwrap();
        let listener=cloudsync_transfer_io::wait_on(runtime,tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let endpoint=format!("http://{}/dav/",listener.local_addr().unwrap());
        let server=runtime.spawn(async move{
            let router=axum::Router::new().fallback(move||async move{
                let mut headers=axum::http::HeaderMap::new();
                if let Some(v)=header{headers.insert("x-cloudsync-empty-collection",v.parse().unwrap());}
                headers
            });
            axum::serve(listener,router).await.unwrap();
        });
        (config("webdav",&[("endpoint",&endpoint)]).open().unwrap(),server)
    };
    let dir=tempfile::tempdir().unwrap();
    let (plain_dav,plain_server)=webdav(None);
    let (empty_dav,empty_server)=webdav(Some("1"));
    type Row=(&'static str,Store,bool,bool,(bool,Method,Method));
    let table:Vec<Row>=vec![
        ("local",Store::Local(dir.path().into()),true,true,(true,ObjectCopy,ObjectCopy)),
        ("s3",s3("4"),false,true,(true,Multipart,ConditionalRanges)),
        ("s3 serial",s3("1"),false,true,(true,WholeObject,ConditionalRanges)),
        ("webdav",plain_dav,false,false,(true,WholeObject,ConditionalRanges)),
        ("webdav with empty-only delete",empty_dav,false,true,(true,WholeObject,ConditionalRanges)),
        ("ftp",config("ftp",&[("endpoint","ftp://127.0.0.1:1"),("user","u"),("password","p")]).open().unwrap(),false,true,(true,WholeObject,WholeObject)),
        ("onedrive",Store::OneDrive(Arc::new(cloudsync_drives::onedrive::Drive::offline())),false,false,(false,WholeObject,WholeObject)),
        ("google-drive",Store::GoogleDrive(Arc::new(cloudsync_drives::google_drive::Drive::offline())),false,false,(false,WholeObject,WholeObject)),
    ];
    let mut wrong=Vec::new();
    let expected=cloudsync_base::ordinary_file::Identity{size:1,digest:cloudsync_base::model::digest(b"x")};
    for (name,store,delete,remove_dir,transfer) in table{
        if store.direct_identity_delete_supported()!=delete{wrong.push(format!("{name}: identity delete"));}
        // Only Windows can hold the exact file until it is gone. Elsewhere a
        // local target must refuse, so that Direct holds the deletion instead
        // of treating it as settled.
        let refusal=store.direct_prepare_delete("files/x",&expected,Some("id")).err().map(|e|e.to_string()).unwrap_or_default();
        if refusal.contains("unavailable for this backend")!=(!delete||cfg!(not(windows))){wrong.push(format!("{name}: prepared delete: {refusal}"));}
        if store.direct_nonrecursive_remove_supported()!=remove_dir{wrong.push(format!("{name}: empty directory removal"));}
        let c=store.direct_capabilities();
        if (c.files,c.upload,c.download)!=transfer{wrong.push(format!("{name}: {c:?}"));}
    }
    plain_server.abort();empty_server.abort();
    assert!(wrong.is_empty(),"{wrong:#?}");
    assert!(config("sftp",&[]).open_direct().is_err_and(|e|e.to_string()==DIRECT_SFTP_CONFINEMENT_HOLD));
}
#[cfg(test)]
#[test]
fn generic_webdav_direct_delete_refuses_before_any_request(){
    let runtime=Arc::new(tokio::runtime::Runtime::new().unwrap());
    let listener=cloudsync_transfer_io::wait_on(&runtime, tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr=listener.local_addr().unwrap();
    let seen=Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let captured=seen.clone();
    let (stop,done)=tokio::sync::oneshot::channel();
    let server=runtime.spawn(async move{
        let router=axum::Router::new().fallback(move||{let captured=captured.clone();async move{
            captured.fetch_add(1,std::sync::atomic::Ordering::SeqCst);
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        }});
        axum::serve(listener,router).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
    });
    let guard=runtime.enter();
    let op=Operator::from_iter::<opendal::services::Webdav>([
        ("endpoint",format!("http://{addr}/owned")),
        ("root","/fixture".to_owned()),
    ].into_iter().map(|(k,v)|(k.to_owned(),v))).unwrap();
    drop(guard);
    let store=Store::Remote{op,runtime:runtime.clone(),multipart:None,webdav_empty:None,webdav_trust:None,connection_security:ConnectionSecurity::default(),s3_condition_qualification:Default::default()};
    let expected=cloudsync_base::ordinary_file::Identity{size:5,digest:cloudsync_base::model::digest(b"owned")};
    let error=store.delete_direct_bidirectional_file("files/item",&expected,"0123456789abcdef0123456789abcdef",None,&Default::default()).unwrap_err();
    assert!(error.to_string().contains("provider-qualified strong version semantics"));
    assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst),0);
    stop.send(()).unwrap();cloudsync_transfer_io::wait_on(&runtime, server).unwrap();
}

// Native FTP metadata uses the same authenticated per-profile control session
// as STOR/RETR/DELE. MLSD establishes typed, complete entries; a 550 response
// is never proof of absence without a successfully verified parent listing.
#[derive(Clone,Debug,PartialEq,Eq)]
struct FtpMetaEntry{name:String,file:bool,size:u64,modified:Option<String>}
fn parse_ftp_mlsd_modify(raw:&str)->Option<String>{
    let b=raw.as_bytes();
    if b.len()<14||!b[..14].iter().all(u8::is_ascii_digit){return None;}
    let frac=raw.get(14..).filter(|rest|rest.starts_with('.')&&rest.len()>1&&rest[1..].bytes().all(|c|c.is_ascii_digit())).unwrap_or("");
    Some(format!("{}-{}-{}T{}:{}:{}{}Z",&raw[0..4],&raw[4..6],&raw[6..8],&raw[8..10],&raw[10..12],&raw[12..14],frac))
}
fn ftp_machine_entry(line:&str)->Result<Option<FtpMetaEntry>>{
    let (facts,name)=line.split_once(' ').context("invalid FTP MLSD record")?;
    ensure!(facts.ends_with(';')&&!name.is_empty()&&!name.contains('/')&&!name.contains('\\'),"invalid FTP MLSD name");
    let mut fields=BTreeMap::new();
    for fact in facts.trim_end_matches(';').split(';'){
       let (key,value)=fact.split_once('=').context("malformed FTP MLSD fact")?;
       ensure!(!key.is_empty()&&fields.insert(key.to_ascii_lowercase(),value).is_none(),"ambiguous FTP MLSD fact");
    }
    let kind=fields.get("type").context("FTP MLSD type missing")?.to_ascii_lowercase();
    if matches!(kind.as_str(),"cdir"|"pdir"){ensure!(matches!(name,"."|".."),"unexpected FTP directory marker");return Ok(None)}
    ensure!(cloudsync_base::model::valid_path(name)&&matches!(kind.as_str(),"file"|"dir"),"unsupported FTP MLSD object");
    let file=kind=="file";
    let size=if file{fields.get("size").context("FTP file length missing")?.parse::<u64>()?}else{0};
    let modified=fields.get("modify").and_then(|v|parse_ftp_mlsd_modify(v));
    Ok(Some(FtpMetaEntry{name:name.into(),file,size,modified}))
}
#[path="ftp_tokio.rs"]
mod ftp_tokio;
use ftp_tokio::NativeControl;
fn ftp_exact_child<'a>(entries:&'a [FtpMetaEntry],name:&str)->Result<Option<&'a FtpMetaEntry>>{
    let exact=entries.iter().find(|v|v.name==name);
    ensure!(!entries.iter().any(|v|v.name!=name&&v.name.eq_ignore_ascii_case(name)),"ambiguous FTP filename case");
    Ok(exact)
}
fn ftp_machine_listing(c:&mut NativeControl,path:&str,depth:usize)->Result<Option<Vec<FtpMetaEntry>>>{
    ensure!(depth<=128,"FTP metadata path depth limit");
    // Do not issue MLSD to a missing directory. Some standard FTP peers
    // reject that request but leave the library's passive data state open.
    // Fresh parent lists establish type/absence before touching the child.
    if !path.is_empty(){
       let(parent,name)=path.rsplit_once('/').unwrap_or(("",path));
       let Some(items)=ftp_machine_listing(c,parent,depth+1)? else{return Ok(None)};
       let Some(entry)=ftp_exact_child(&items,name)? else{return Ok(None)};
       ensure!(!entry.file,"FTP listing target is not a directory");
    }
    let lines=c.mlsd(if path.is_empty(){None}else{Some(path)})?;
    let mut out=Vec::new();let mut names=std::collections::BTreeSet::new();
    for line in lines{
       if let Some(entry)=ftp_machine_entry(&line)?{
          ensure!(names.insert(entry.name.to_ascii_lowercase()),"duplicate or aliased FTP directory entry");
          out.push(entry);
       }
    }
    Ok(Some(out))
}
fn ftp_entry(c:&mut NativeControl,path:&str)->Result<Option<FtpMetaEntry>>{
    let (parent,name)=path.rsplit_once('/').unwrap_or(("",path));
    let Some(entries)=ftp_machine_listing(c,parent,0)? else{return Ok(None)};
    Ok(ftp_exact_child(&entries,name)?.cloned())
}
impl Ftp{
 fn with_metadata<T>(&self,f:impl FnOnce(&mut NativeControl)->Result<T>)->Result<T>{
    let mut guard=cloudsync_transfer_io::wait(self.connection.lock());
    let mut control=match guard.take(){Some(c)=>c,None=>self.connect()?};
    let result=f(&mut control);
    if result.is_ok(){*guard=Some(control);}
    result
 }
 fn with_read_metadata<T>(&self,mut read:impl FnMut(&mut NativeControl)->Result<T>)->Result<T>{
    let first=self.with_metadata(|c|read(c));
    match first{
       Err(ref e) if e.chain().any(|v|{
          matches!(v.downcast_ref::<suppaftp::FtpError>(),Some(suppaftp::FtpError::DataConnectionAlreadyOpen))
          ||matches!(v.downcast_ref::<suppaftp::FtpError>(),Some(suppaftp::FtpError::UnexpectedResponse(r)) if r.status==suppaftp::Status::AlreadyOpen)
       })=>self.with_metadata(|c|read(c)),
       other=>other
    }
 }
 fn stat_native(&self,path:&str)->Result<Option<Stat>>{
    checked_relative(path)?;
    self.with_read_metadata(|c|{
      let Some(entry)=ftp_entry(c,path)? else{return Ok(None)};
      if !entry.file{return Ok(Some(Stat{file:false,size:0,modified:None}))}
      // Preserve the previous LIST-based timestamp representation for old
      // Direct baseline stamps. MLSD establishes type/exact length first.
      let(parent,name)=path.rsplit_once('/').unwrap_or(("",path));
      let lines=c.list(if parent.is_empty(){None}else{Some(parent)})?;
      let mut matched=None;
      for line in lines{
        if line.strip_prefix("total ").is_some_and(|v|v.bytes().all(|b|b.is_ascii_digit())){continue}
        let f: suppaftp::list::File=line.parse().map_err(|_|anyhow::anyhow!("ambiguous FTP LIST metadata"))?;
        if f.name()==name{
          ensure!(matched.is_none()&&f.is_file()&&f.size() as u64==entry.size,"FTP LIST/MLSD identity mismatch");
          matched=Some(opendal::raw::Timestamp::try_from(f.modified())?.to_string());
        }
      }
      let modified=matched.context("FTP LIST entry missing despite MLSD")?;
      Ok(Some(Stat{file:true,size:entry.size,modified:Some(modified)}))
    })
 }
 fn list_native(&self,path:&str)->Result<Vec<(String,bool)>>{
    if !path.is_empty(){checked_relative(path)?;}
    self.with_read_metadata(|c|{
       Ok(ftp_machine_listing(c,path,0)?.unwrap_or_default().into_iter().map(|e|{
          let name=if path.is_empty(){e.name}else{format!("{path}/{}",e.name)};
          (name,!e.file)
       }).collect())
    })
 }
 fn list_detailed_native(&self,path:&str)->Result<Vec<(String,Stat)>>{
    if !path.is_empty(){checked_relative(path)?;}
    self.with_read_metadata(|c|{
       Ok(ftp_machine_listing(c,path,0)?.unwrap_or_default().into_iter().map(|e|{
          let name=if path.is_empty(){e.name}else{format!("{path}/{}",e.name)};
          (name,Stat{file:e.file,size:e.size,modified:e.modified})
       }).collect())
    })
 }
 fn mkdir_native(&self,path:&str)->Result<()>{
    if path.is_empty(){return Ok(())}
    checked_relative(path)?;
    self.with_metadata(|c|{
       let mut current=String::new();
       for part in path.split('/'){
          if !current.is_empty(){current.push('/');}current.push_str(part);
          if let Some(entry)=ftp_entry(c,&current)?{ensure!(!entry.file,"FTP parent is not a directory");continue}
          let created=c.mkdir(&current);
          match ftp_entry(c,&current)?{
             Some(v)=>ensure!(!v.file,"FTP created directory type changed"),
             None=>{created?;anyhow::bail!("FTP directory creation unconfirmed")}
          }
       }
       Ok(())
    })
 }
 fn remove_empty_native(&self,path:&str)->Result<()>{
    checked_relative(path)?;
    self.with_metadata(|c|{
      let Some(entry)=ftp_entry(c,path)? else{return Ok(())};
      ensure!(!entry.file,"FTP empty directory target is not a directory");
      let entries=ftp_machine_listing(c,path,0)?.context("FTP directory changed before removal")?;
      ensure!(entries.is_empty(),"FTP directory not empty; no recursive removal");
      c.rmdir(path)?;
      ensure!(ftp_entry(c,path)?.is_none(),"FTP directory removal unconfirmed");
      Ok(())
    })
 }
}
#[cfg(test)]mod ftp_machine_tests{
 use super::*;
 #[test]fn strict_mlsd_facts_and_names(){
   let entry=ftp_machine_entry("modify=20261223010203;size=5;type=file; name ; with=punctuation").unwrap().unwrap();
   assert_eq!(entry.name,"name ; with=punctuation");assert_eq!(entry.size,5);assert!(entry.file);
   assert_eq!(ftp_machine_entry("type=cdir; .").unwrap(),None);
   assert!(ftp_machine_entry("type=pdir; unknown").is_err());
   assert!(ftp_machine_entry("size=5; file").is_err());
   assert!(ftp_machine_entry("type=file;type=dir; x").is_err());
   assert!(ftp_machine_entry("type=link; link").is_err());
   assert!(ftp_machine_entry("type=file; ../../outside").is_err());
   assert!(ftp_machine_entry("type=file; x").is_err());
   assert!(ftp_machine_entry("type=dir; nested/name").is_err());
 }
}


// Multipart sizing arithmetic only. These are not service object-size claims;
// no buffers proportional to the object, credentials, file, or S3 request.
#[cfg(test)]
mod multipart_boundary_contract {
    use super::*;

    #[test]
    fn small_publish_source_reads_exact_length_plus_one_at_most(){
        let rt=tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async{
            for input in [b"".as_slice(),b"abc".as_slice(),b"a".as_slice()] {
                let mut held=input;
                assert_eq!(read_small_publish_source(&mut held,input.len() as u64).await.unwrap(),input);
                assert!(held.is_empty());
            }
            let mut short=b"ab".as_slice();
            let error=read_small_publish_source(&mut short,3).await.unwrap_err();
            assert_eq!(error.to_string(),"read exact small publication source");
            assert_eq!(error.downcast_ref::<std::io::Error>().unwrap().kind(),std::io::ErrorKind::UnexpectedEof);
            assert!(short.is_empty());
            for expected in [0,3] {
                let mut grown=b"abcdef".as_slice();
                let error=read_small_publish_source(&mut grown,expected).await.unwrap_err();
                assert_eq!(error.to_string(),"small publication source exceeds expected size");
                assert_eq!(grown,&b"abcdef"[(expected as usize+1)..]);
            }
        });
    }

    #[test]
    fn s3_large_source_reads_exact_size_before_completion(){
        struct PartialReader<'a>{left:&'a [u8],fail:bool}
        impl tokio::io::AsyncRead for PartialReader<'_>{
            fn poll_read(mut self:std::pin::Pin<&mut Self>,_:&mut std::task::Context<'_>,out:&mut tokio::io::ReadBuf<'_>)->std::task::Poll<std::io::Result<()>>{
                if self.left.is_empty(){
                    return std::task::Poll::Ready(if self.fail{Err(std::io::Error::other("injected read error"))}else{Ok(())});
                }
                if out.remaining()>0{let left=self.left;out.put_slice(&left[..1]);self.left=&left[1..];}
                std::task::Poll::Ready(Ok(()))
            }
        }
        let rt=tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async{
            let mut buffer=[0u8;4];
            for (input,expected,fail,output,tail,error) in [
                (b"".as_slice(),0,false,b"".as_slice(),b"".as_slice(),None),
                (b"abc".as_slice(),3,false,b"abc".as_slice(),b"".as_slice(),None),
                (b"ab".as_slice(),3,false,b"ab".as_slice(),b"".as_slice(),Some("S3 publication source ended before expected size")),
                (b"abcdef".as_slice(),3,false,b"abc".as_slice(),b"ef".as_slice(),Some("S3 publication source exceeds expected size")),
                (b"abc".as_slice(),0,false,b"".as_slice(),b"bc".as_slice(),Some("S3 publication source exceeds expected size")),
                (b"ab".as_slice(),3,true,b"ab".as_slice(),b"".as_slice(),Some("injected read error")),
            ]{
                let mut source=PartialReader{left:input,fail};let mut remaining=expected;let mut written=Vec::new();
                let result=async{
                    while let Some(n)=read_s3_publish_chunk(&mut source,&mut buffer,&mut remaining).await?{written.extend_from_slice(&buffer[..n]);}
                    Ok::<(),anyhow::Error>(())
                }.await;
                assert_eq!(written,output);assert_eq!(source.left,tail);
                assert_eq!(remaining,expected-written.len() as u64);
                match error{
                    None=>{assert!(result.is_ok());assert_eq!(remaining,0);}
                    Some(message)=>assert_eq!(result.unwrap_err().to_string(),message),
                }
            }
        });
    }

    #[test]
    fn configured_part_and_concurrency_exact_resource_boundaries() {
        const MIB: usize = 1024 * 1024;
        let defaults = Multipart::from_options(&mut HashMap::new()).unwrap();
        assert_eq!((defaults.part, defaults.concurrency), (16 * MIB, 4));
        for (part, concurrency) in [(5,1), (512,2), (64,16)] {
            let mut options = HashMap::from([
                ("multipart_part_mib".into(), part.to_string()),
                ("multipart_concurrency".into(), concurrency.to_string()),
            ]);
            let parsed = Multipart::from_options(&mut options).unwrap();
            assert_eq!((parsed.part, parsed.concurrency), (part * MIB, concurrency));
            assert!(options.is_empty());
        }
        for (part, concurrency) in [(512,3), (65,16), (5,17)] {
            let mut options = HashMap::from([
                ("multipart_part_mib".into(), part.to_string()),
                ("multipart_concurrency".into(), concurrency.to_string()),
            ]);
            assert!(Multipart::from_options(&mut options).is_err());
        }
    }

    #[test]
    fn part_count_rounding_and_buffer_reduction_are_bounded() {
        const MIB: usize = 1024 * 1024;
        let cfg = Multipart { part: 64 * MIB, concurrency: 16 };
        let exact = 64u64 * MIB as u64 * 10_000;
        let at = cfg.for_size(exact).unwrap();
        assert_eq!((at.part, at.concurrency), (64 * MIB, 16));
        let above = cfg.for_size(exact + 1).unwrap();
        assert_eq!((above.part, above.concurrency), (65 * MIB, 15));
        assert!(above.part as u64 * 10_000 >= exact + 1);
        assert!(above.part * above.concurrency <= 1024 * MIB);
        let policy_limit = 1024u64 * MIB as u64 * 10_000;
        let limit = cfg.for_size(policy_limit).unwrap();
        assert_eq!((limit.part, limit.concurrency), (1024 * MIB, 1));
        assert!(cfg.for_size(policy_limit + 1).is_err());
        assert!(cfg.for_size(u64::MAX).is_err());
    }
}


#[cfg(test)]
mod direct_inventory_observation_tests {
    use crate::remote_store::OpenStore;
    use super::Store;
    use std::fs;

    #[test]
    fn direct_webdav_listing_distinguishes_missing_collection()->anyhow::Result<()>{
        let rt=tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
        let listener=rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
        let endpoint=format!("http://{}",listener.local_addr()?);
        let router=axum::Router::new().fallback(|req:axum::extract::Request|async move{
            if req.uri().path()=="/empty/"{
                (axum::http::StatusCode::MULTI_STATUS,r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/empty/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype><D:getlastmodified>Sat, 26 Dec 2026 12:00:00 GMT</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#)
            }else{(axum::http::StatusCode::NOT_FOUND,"")}
        });
        rt.spawn(async move{axum::serve(listener,router).await.unwrap()});
        let store=super::Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"webdav".into(),options:std::collections::BTreeMap::from([("endpoint".into(),endpoint)]),
            credentials:Default::default()}.open()?;
        assert!(store.direct_list_children("files")?.is_empty());
        assert_eq!(store.direct_list_existing_children("files")?,None);
        assert_eq!(store.direct_list_existing_children("empty")?,Some(Vec::new()));
        Ok(())
    }

    // The old API intentionally maps NotFound to an empty list. This fixture
    // establishes only the observations in an independent, unchanged local
    // directory, not authoritative remote absence or a complete generation.
    #[test]
    fn local_empty_and_absent_listing_are_indistinguishable_without_stat() {
        let t=tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("empty")).unwrap();
        fs::create_dir_all(t.path().join("present/nested")).unwrap();
        fs::write(t.path().join("present/file.txt"),b"ordinary fixture").unwrap();
        let store=Store::Local(t.path().canonicalize().unwrap());

        assert_eq!(store.list("empty").unwrap(),store.list("missing").unwrap());
        assert!(store.list("empty").unwrap().is_empty());
        assert_eq!(store.list_typed("empty").unwrap(),store.list_typed("missing").unwrap());
        assert!(store.list_typed("empty").unwrap().is_empty());
        let before=store.stat("empty").unwrap().unwrap();
        assert!(!before.file);
        assert!(store.stat("missing").unwrap().is_none());
        assert!(store.stat("present/file.txt").unwrap().unwrap().file);
        let mut children=store.list_typed("present").unwrap();
        children.sort();
        assert_eq!(children,vec![("present/file.txt".to_owned(),false),("present/nested".to_owned(),true)]);
        assert_eq!(store.stat("empty").unwrap(),Some(before));
        assert!(store.stat("missing").unwrap().is_none());
        assert_eq!(fs::read(t.path().join("present/file.txt")).unwrap(),b"ordinary fixture");
    }
}

// Native S3 conditional primitive for a *dedicated* authenticated managed preview
// namespace. No ordinary Direct Store root may be used to supply this grant.
// No production grant provider is wired; default unsupported. A successful PUT
// is not an authoritative manifest acceptance until the owner verifies readback.
#[derive(Clone,Debug,Eq,PartialEq)]
#[doc(hidden)] pub struct S3PreviewHead {
    #[doc(hidden)] pub generation:u64,
    #[doc(hidden)] pub etag:String,
    #[doc(hidden)] pub sealed_digest:String,
    #[doc(hidden)] pub sealed_len:u64,
}
#[derive(Clone,Debug,Eq,PartialEq)]
#[doc(hidden)] pub struct S3PreviewNamespace {
    #[doc(hidden)] pub owner_incarnation:String,
    #[doc(hidden)] pub remote_epoch:String,
    #[doc(hidden)] pub binding_id:String,
    #[doc(hidden)] pub operator_name:String,
    #[doc(hidden)] pub operator_root:String,
    #[doc(hidden)] pub head:Option<S3PreviewHead>,
}
fn s3_preview_opaque(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit())}
use cloudsync_formats::s3_data_pack_head::{s3_preview_strong_etag,S3_PREVIEW_MANIFEST_MAX,S3_PREVIEW_PACK_MAX};
impl S3PreviewNamespace {
    fn valid(&self)->bool{
        s3_preview_opaque(&self.owner_incarnation)&&s3_preview_opaque(&self.remote_epoch)&&s3_preview_opaque(&self.binding_id)&&
        !self.operator_name.is_empty()&&!self.operator_root.is_empty()&&self.operator_root!="/"&&
        self.head.as_ref().is_none_or(|h|h.generation>0&&s3_preview_strong_etag(&h.etag)&&
            s3_preview_opaque(&h.sealed_digest)&&h.sealed_len>0&&h.sealed_len<=S3_PREVIEW_MANIFEST_MAX)
    }
}
// Implementer must prove this *exact operator* was opened by the authenticated
// managed owner for a dedicated namespace, never infer it from names or S3 auth.
// It must independently authorize the current generation. No UI-deserialized grant.
#[doc(hidden)] pub trait S3PreviewOwner {
    fn current_namespace(&self,_op:&Operator)->Result<Option<S3PreviewNamespace>>{Ok(None)}
    // The owner must validate the full manifest graph, referenced immutable
    // packs, source/policy authority and exact next transition before any PUT.
    fn authorizes_manifest_transition(&self,_op:&Operator,_scope:&S3PreviewNamespace,_next:&cloudsync_formats::immutable_pack::Manifest)->Result<bool>{Ok(false)}
    // After a successful conditional PUT, a separately authenticated fresh
    // owner must independently authorize the exact new head and full graph,
    // including referenced immutable objects and retained reader pins. The
    // old transition grant alone can never establish this receipt.
    fn authorizes_manifest_receipt(&self,_op:&Operator,_previous:&S3PreviewNamespace,_current:&S3PreviewNamespace,_manifest:&cloudsync_formats::immutable_pack::Manifest)->Result<bool>{Ok(false)}
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
#[doc(hidden)] pub enum S3PreviewCasOutcome {
    Conflict,
    WrittenAwaitingAuthoritativeReadback,
}
/// Only the successful conditional-write path below can construct this token.
/// Consuming it requires a fresh, separately observed strict readback.
pub(crate) struct S3PreviewPendingHead {
    previous: S3PreviewNamespace,
    next: cloudsync_formats::immutable_pack::Manifest,
    sealed_len: u64,
    sealed_digest: String,
}
pub(crate) enum S3PreviewPendingOutcome {
    Conflict,
    Written(S3PreviewPendingHead),
}
/// Receipt of the exact current head, not a general writable PackStore grant.
#[derive(Debug,Eq,PartialEq)]
pub(crate) struct S3PreviewHeadReceipt {
    previous: S3PreviewNamespace,
    current: S3PreviewNamespace,
}
impl S3PreviewHeadReceipt {
    pub(crate) fn current_head(&self)->&S3PreviewHead {
        self.current.head.as_ref().expect("verified receipt always has a head")
    }
    pub(crate) fn previous_generation(&self)->u64 {
        self.previous.head.as_ref().map_or(0,|h|h.generation)
    }
}
#[doc(hidden)] pub struct S3PreviewCas<'a,A:S3PreviewOwner>{op:&'a Operator,runtime:&'a tokio::runtime::Runtime,owner:&'a A,scope:S3PreviewNamespace}
impl<'a,A:S3PreviewOwner>S3PreviewCas<'a,A>{
    #[doc(hidden)] pub fn open(op:&'a Operator,runtime:&'a tokio::runtime::Runtime,owner:&'a A)->Result<Self>{
        let info=op.info();let cap=info.capability();
        ensure!(info.scheme()=="s3"&&cap.stat&&cap.read&&cap.read_with_if_match&&cap.write&&cap.write_with_if_match&&cap.write_with_if_not_exists,"native S3 preview condition capability unavailable");
        let scope=owner.current_namespace(op)?.context("no authenticated dedicated S3 preview namespace")?;
        ensure!(scope.valid()&&info.name()==scope.operator_name&&info.root()==scope.operator_root,"invalid S3 preview namespace");
        let this=Self{op,runtime,owner,scope};this.check()?;Ok(this)
    }
    fn check(&self)->Result<()>{
        ensure!(self.owner.current_namespace(self.op)?.as_ref()==Some(&self.scope),"S3 preview owner scope changed");Ok(())
    }
    fn head_path(&self)->String{format!("preview/{}/head",self.scope.binding_id)}
    fn pack_path(&self,id:&str)->String{format!("preview/{}/packs/{id}",self.scope.binding_id)}
    // Conditional streaming readback on the exact observed ETag. No read_all
    // or whole-response Vec. Requested chunks are bounded and aggregate bytes
    // must equal the known object size; each buffer is hashed without copying.
    fn verify_object(&self,path:&str,len:u64,digest:&str,expected_etag:Option<&str>)->Result<()>{
        self.check()?;
        ensure!(len>0&&len<=S3_PREVIEW_PACK_MAX&&s3_preview_opaque(digest),"invalid S3 preview object witness");
        let before=cloudsync_transfer_io::wait_on(&self.runtime, self.op.stat(path))?;
        let etag=before.etag().context("missing S3 preview object ETag")?.to_owned();
        ensure!(before.is_file()&&before.content_length()==len&&s3_preview_strong_etag(&etag)&&expected_etag.is_none_or(|e|e==etag),"S3 preview object observation changed");
        let (n,actual)=cloudsync_transfer_io::wait_on(&self.runtime, async{
            use futures_util::StreamExt;
            let reader=self.op.reader_with(path).if_match(&etag).chunk(64*1024).await?;
            let stream=reader.into_stream(0..len).await?;
            futures_util::pin_mut!(stream);
            let mut n=0u64;let mut h=blake3::Hasher::new();
            while let Some(item)=stream.next().await{
                let b=item?;
                n=n.checked_add(b.len() as u64).context("S3 preview readback overflow")?;
                ensure!(n<=len,"S3 preview readback exceeds declared length");
                for chunk in b {h.update(&chunk);}
            }
            Ok::<_,anyhow::Error>((n,h.finalize().to_hex().to_string()))
        })?;
        ensure!(n==len&&actual==digest,"S3 preview object content differs");
        let after=cloudsync_transfer_io::wait_on(&self.runtime, self.op.stat(path))?;
        ensure!(after.is_file()&&after.content_length()==len&&after.etag()==Some(etag.as_str()),"S3 preview object replaced");
        self.check()
    }
    // Only the fixed head key and a sealed, authenticated next generation.
    // No fallback PUT, retry, replacement of immutable packs, or cleanup.
    #[doc(hidden)] pub fn cas_head(&self,expected:u64,sealed:&[u8],codec:&impl cloudsync_formats::immutable_pack::RecordCodec)->Result<S3PreviewCasOutcome>{
        Ok(self.cas_head_inner(expected,sealed,codec,false)?.0)
    }
    /// Opt-in typed handoff. Preserve the existing raw CAS outcome API, but
    /// validate the graph before a write when a receipt will be requested.
    pub(crate) fn cas_head_pending(&self,expected:u64,sealed:&[u8],codec:&impl cloudsync_formats::immutable_pack::RecordCodec)->Result<S3PreviewPendingOutcome>{
        let (outcome,next)=self.cas_head_inner(expected,sealed,codec,true)?;
        match outcome{
            S3PreviewCasOutcome::Conflict=>Ok(S3PreviewPendingOutcome::Conflict),
            S3PreviewCasOutcome::WrittenAwaitingAuthoritativeReadback=>Ok(S3PreviewPendingOutcome::Written(S3PreviewPendingHead{
                previous:self.scope.clone(),next,sealed_len:sealed.len() as u64,
                sealed_digest:blake3::hash(sealed).to_hex().to_string(),
            })),
        }
    }
    fn cas_head_inner(&self,expected:u64,sealed:&[u8],codec:&impl cloudsync_formats::immutable_pack::RecordCodec,validate_graph:bool)
        ->Result<(S3PreviewCasOutcome,cloudsync_formats::immutable_pack::Manifest)>{
        self.check()?;
        ensure!(expected==self.scope.head.as_ref().map_or(0,|v|v.generation)&&!sealed.is_empty()&&sealed.len() as u64<=S3_PREVIEW_MANIFEST_MAX&&codec.authenticated_manifest(),"wrong expected S3 preview generation");
        let next=expected.checked_add(1).context("preview generation overflow")?;
        let manifest=codec.open_manifest(sealed,next)?;
        ensure!(manifest.generation==next&&manifest.binding_id==self.scope.binding_id,"sealed preview manifest binding mismatch");
        if validate_graph{cloudsync_formats::immutable_pack::validate_manifest(&manifest)?;}
        ensure!(self.owner.authorizes_manifest_transition(self.op,&self.scope,&manifest)?,"S3 preview manifest transition not authorized");
        let path=self.head_path();
        // The grant must bind the authenticated content identity. Independently
        // observe the exact object ETag/length again, then use that ETag on PUT.
        // HEAD alone never grants authority and cannot replace the native condition.
        match &self.scope.head{
            Some(h)=>{
                self.verify_object(&path,h.sealed_len,&h.sealed_digest,Some(&h.etag))?;
            }
            None=>{}
        }
        self.check()?;
        let body=sealed.to_vec();
        let result=cloudsync_transfer_io::wait_on(&self.runtime, async{
            match &self.scope.head{
                Some(h)=>self.op.write_with(&path,body).if_match(&h.etag).await,
                None=>self.op.write_with(&path,body).if_not_exists(true).await,
            }
        });
        match result{
            Ok(_)=>Ok((S3PreviewCasOutcome::WrittenAwaitingAuthoritativeReadback,manifest)),
            Err(e) if e.kind()==ErrorKind::ConditionNotMatch=>Ok((S3PreviewCasOutcome::Conflict,manifest)),
            Err(e)=>Err(e.into()), // Outcome unknown: no retry or cleanup; no pending receipt.
        }
    }
    #[doc(hidden)] pub fn create_pack(&self,id:&str,bytes:&[u8])->Result<()>{
        self.check()?;ensure!(s3_preview_opaque(id)&&!bytes.is_empty()&&bytes.len() as u64<=S3_PREVIEW_PACK_MAX&&blake3::hash(bytes).to_hex().as_str()==id,"invalid immutable S3 preview pack");
        let path=self.pack_path(id);
        let result=cloudsync_transfer_io::wait_on(&self.runtime, async{self.op.write_with(&path,bytes.to_vec()).if_not_exists(true).await});
        match result{Ok(_)=>{},Err(e) if e.kind()==ErrorKind::ConditionNotMatch=>{},Err(e)=>return Err(e.into())}
        self.check()?;
        // Fresh or already-existing object is accepted only after same-ETag,
        // bounded exact independent readback, never on PUT status alone.
        self.verify_object(&path,bytes.len() as u64,id,None)
    }
}
#[cfg(test)]
#[test]
fn s3_preview_cas_scope_and_strong_etag_are_narrow(){
    let id=blake3::hash(b"fixture").to_hex().to_string();
    let mut scope=S3PreviewNamespace{owner_incarnation:id.clone(),remote_epoch:id.clone(),binding_id:id.clone(),operator_name:"synthetic".into(),operator_root:"/dedicated-fixture/".into(),
        head:Some(S3PreviewHead{generation:1,etag:"\"fixture-tag\"".into(),sealed_digest:id.clone(),sealed_len:128})};
    assert!(scope.valid());assert!(!s3_preview_strong_etag("W/\"fixture-tag\""));assert!(!s3_preview_strong_etag("*"));assert!(!s3_preview_strong_etag("\"a\",\"b\""));
    scope.operator_root="/".into();assert!(!scope.valid());scope.operator_root="/dedicated-fixture/".into();
    scope.head.as_mut().unwrap().generation=0;assert!(!scope.valid());
    scope.head=None;assert!(scope.valid());scope.binding_id="../ordinary".into();assert!(!scope.valid());
}
// Separately approved standard S3 protocol capability acceptance, not Direct
// production delete wiring. Uses the existing owned loopback fixture's fresh
// synthetic bucket/root; no external provider, user object, or real credentials.
#[cfg(test)]
#[test]
#[ignore="requires separately approved owned standard loopback S3 fixture"]
fn standard_s3_conditional_delete_preserves_replaced_object_and_exact_match_removes(){
 use futures_util::StreamExt;
 let required=|n:&str|std::env::var(n).expect("owned S3 fixture input required");
 let endpoint=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ENDPOINT");
 let addr=endpoint.strip_prefix("http://").expect("literal loopback only").parse::<std::net::SocketAddrV4>().expect("literal IPv4 endpoint");
 assert_eq!(*addr.ip(),std::net::Ipv4Addr::LOCALHOST);assert_ne!(addr.port(),0);assert_eq!(endpoint,format!("http://{addr}"));
 let nonce=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_NONCE");
 assert_eq!(nonce.len(),32);assert!(nonce.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()));
 let bucket=format!("dot-preview-{nonce}");let root=format!("/preview-fixture-{nonce}/");
 for n in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy","AWS_PROFILE","AWS_DEFAULT_PROFILE","AWS_SHARED_CREDENTIALS_FILE","AWS_CONFIG_FILE","AWS_SESSION_TOKEN","AWS_SECURITY_TOKEN","AWS_WEB_IDENTITY_TOKEN_FILE","AWS_ROLE_ARN","AWS_CONTAINER_CREDENTIALS_RELATIVE_URI","AWS_CONTAINER_CREDENTIALS_FULL_URI","AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY"]{
  assert!(std::env::var_os(n).is_none(),"unexpected ambient fixture setting");
 }
 let access=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ACCESS");let secret=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_SECRET");
 assert!(!access.is_empty()&&!secret.is_empty());
 let rt=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
 let open=||{
  let http=reqwest013::Client::builder().no_proxy().redirect(reqwest013::redirect::Policy::none()).retry(reqwest013::retry::never())
   .connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(15)).http1_only().build().unwrap();
  let op=Operator::from_iter::<opendal::services::S3>([
   ("endpoint",endpoint.clone()),("bucket",bucket.clone()),("root",root.clone()),
   ("region","us-east-1".into()),("access_key_id",access.clone()),("secret_access_key",secret.clone()),
   ("disable_config_load","true".into()),("disable_ec2_metadata","true".into()),("enable_virtual_host_style","false".into()),
  ].into_iter().map(|(k,v)|(k.to_owned(),v))).unwrap();
  let transport=opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(http));
  op.with_context(opendal::OperationContext::new().with_http_transport(transport))
 };
 let guard=rt.enter();let a=open();let b=open();drop(guard);
 for op in [&a,&b]{
  let i=op.info();let cap=i.capability();
  assert_eq!(i.scheme(),"s3");assert!(cap.stat&&cap.read_with_if_match&&cap.write_with_if_match&&cap.write_with_if_not_exists&&cap.delete_with_if_match,"native conditional delete capability unavailable");
 }
 let object="conditional-delete/object";let neighbor="conditional-delete/neighbor";
 let initial=b"owned initial bytes";let replaced=b"owned replacement bytes";let nearby=b"owned unrelated neighbor";
 fn observed(rt:&tokio::runtime::Runtime,op:&Operator,path:&str,expected:&[u8])->String{
  let m=rt.block_on(op.stat(path)).unwrap();assert!(m.is_file());assert_eq!(m.content_length(),expected.len() as u64);
  let etag=m.etag().expect("strong observed ETag required").to_owned();assert!(s3_preview_strong_etag(&etag));
  let actual=rt.block_on(async{
   let reader=op.reader_with(path).if_match(&etag).chunk(64*1024).await.unwrap();
   let stream=reader.into_stream(0..expected.len() as u64).await.unwrap();futures_util::pin_mut!(stream);
   let mut bytes=Vec::new();
   while let Some(chunk)=stream.next().await{
    let b=chunk.unwrap();assert!(bytes.len().checked_add(b.len()).is_some_and(|n|n<=expected.len()));
    for part in b{bytes.extend_from_slice(&part);}
   }
   bytes
  });
  assert_eq!(actual,expected);
  let after=rt.block_on(op.stat(path)).unwrap();assert_eq!(after.etag(),Some(etag.as_str()));assert_eq!(after.content_length(),expected.len() as u64);
  etag
 }
 assert!(rt.block_on(a.stat(object)).is_err_and(|e|e.kind()==ErrorKind::NotFound));
 assert!(rt.block_on(a.stat(neighbor)).is_err_and(|e|e.kind()==ErrorKind::NotFound));
 rt.block_on(async{a.write_with(object,initial.to_vec()).if_not_exists(true).await}).unwrap();
 rt.block_on(async{a.write_with(neighbor,nearby.to_vec()).if_not_exists(true).await}).unwrap();
 let stale=observed(&rt,&a,object,initial);let neighbor_etag=observed(&rt,&a,neighbor,nearby);
 // Independent client performs a legitimate normal replacement guarded by
 // the previously observed ETag. Stale deleter must never remove that object.
 rt.block_on(async{b.write_with(object,replaced.to_vec()).if_match(&stale).await}).unwrap();
 let current=observed(&rt,&b,object,replaced);assert_ne!(stale,current);
 let fail=rt.block_on(async{a.delete_with(object).if_match(&stale).await});
 assert!(fail.is_err_and(|e|e.kind()==ErrorKind::ConditionNotMatch),"standard S3 stale conditional delete did not reject");
 assert_eq!(observed(&rt,&a,object,replaced),current);
 assert_eq!(observed(&rt,&b,neighbor,nearby),neighbor_etag);
 // Correct exact observed condition now deletes only this explicit own object.
 rt.block_on(async{a.delete_with(object).if_match(&current).await}).unwrap();
 assert!(rt.block_on(b.stat(object)).is_err_and(|e|e.kind()==ErrorKind::NotFound));
 assert_eq!(observed(&rt,&b,neighbor,nearby),neighbor_etag);
 // A rejected condition must stay distinguishable on an absent object too.
 // Do not rely on any unconditional idempotent delete as a successful witness.
 assert!(rt.block_on(async{a.delete_with(object).if_match(&current).await}).is_err_and(|e|e.kind()==ErrorKind::ConditionNotMatch));
 assert!(rt.block_on(b.stat(object)).is_err_and(|e|e.kind()==ErrorKind::NotFound));
 assert_eq!(observed(&rt,&b,neighbor,nearby),neighbor_etag);
 // Keep the independent neighbor in the disposable server for owner evidence;
 // no recursive cleanup. External observer must prove actual DELETE conditions
 // and 412/204 (absent rejection may be 404/412), not just local error mapping.
}
#[test]
#[ignore = "requires disposable standard loopback S3 fixture"]
fn standard_s3_conditional_publication_preserves_predecessor_for_put_and_multipart(){
 use futures_util::StreamExt;
 let required=|n:&str|std::env::var(n).expect("owned S3 fixture input required");
 let endpoint=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ENDPOINT");
 let addr=endpoint.strip_prefix("http://").expect("literal loopback only").parse::<std::net::SocketAddrV4>().expect("literal IPv4 endpoint");
 assert_eq!(*addr.ip(),std::net::Ipv4Addr::LOCALHOST);assert_ne!(addr.port(),0);assert_eq!(endpoint,format!("http://{addr}"));
 let nonce=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_NONCE");
 assert_eq!(nonce.len(),32);assert!(nonce.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()));
 let bucket=format!("dot-preview-{nonce}");let root=format!("/preview-fixture-{nonce}/");
 for n in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy","AWS_PROFILE","AWS_DEFAULT_PROFILE","AWS_SHARED_CREDENTIALS_FILE","AWS_CONFIG_FILE","AWS_SESSION_TOKEN","AWS_SECURITY_TOKEN","AWS_WEB_IDENTITY_TOKEN_FILE","AWS_ROLE_ARN","AWS_CONTAINER_CREDENTIALS_RELATIVE_URI","AWS_CONTAINER_CREDENTIALS_FULL_URI","AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY"]{
  assert!(std::env::var_os(n).is_none(),"unexpected ambient fixture setting");
 }
 let access=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ACCESS");let secret=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_SECRET");
 assert!(!access.is_empty()&&!secret.is_empty());
 let rt=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
 let open=||{
  let http=reqwest013::Client::builder().no_proxy().redirect(reqwest013::redirect::Policy::none()).retry(reqwest013::retry::never())
   .connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(15)).http1_only().build().unwrap();
  let op=Operator::from_iter::<opendal::services::S3>([
   ("endpoint",endpoint.clone()),("bucket",bucket.clone()),("root",root.clone()),
   ("region","us-east-1".into()),("access_key_id",access.clone()),("secret_access_key",secret.clone()),
   ("disable_config_load","true".into()),("disable_ec2_metadata","true".into()),("enable_virtual_host_style","false".into()),
  ].into_iter().map(|(k,v)|(k.to_owned(),v))).unwrap();
  let transport=opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(http));
  op.with_context(opendal::OperationContext::new().with_http_transport(transport))
 };
 let guard=rt.enter();let a=open();let b=open();drop(guard);
 for op in [&a,&b]{
  let i=op.info();let cap=i.capability();
  assert_eq!(i.scheme(),"s3");assert!(cap.stat&&cap.read_with_if_match&&cap.write_with_if_match&&cap.write_with_if_not_exists&&cap.delete_with_if_match,"native conditional delete capability unavailable");
 }
 assert!(rt.block_on(qualify_s3_session_conditions(&a,false)).expect("actual small write qualification failed"),"actual stale and exact conditional DELETE not proved");
 assert!(rt.block_on(qualify_s3_session_conditions(&a,true)).expect("actual multipart write qualification failed"),"actual multipart-probe conditional DELETE not proved");
 let object="files/conditional-publication/object";let neighbor="files/conditional-publication/neighbor";
 let empty_key="files/conditional-publication/empty";
 let empty_temp=tempfile::NamedTempFile::new().unwrap();
 let empty=cloudsync_base::ordinary_file::Identity{size:0,digest:cloudsync_base::model::digest(b"")};
 let empty_tag=rt.block_on(conditional_direct_s3_publish(&a,empty_key,empty_temp.path(),&empty,None,Multipart{part:5*1024*1024,concurrency:1},false)).unwrap().expect("empty publication receipt");
 let empty_result=rt.block_on(s3_copy_conditional_observed(&a,empty_key,0,Some(&empty_tag),&mut std::io::sink())).unwrap();
 assert_eq!(empty_result.digest,empty.digest);
 assert_eq!(empty_result.strong_etag.as_deref(),Some(empty_tag.as_str()));

 let initial=b"owned initial bytes";let intervening=b"owned intervening bytes";let candidate=b"owned candidate bytes";let nearby=b"owned unrelated neighbor";
 fn observed(rt:&tokio::runtime::Runtime,op:&Operator,path:&str,expected:&[u8])->String{
  let m=rt.block_on(op.stat(path)).unwrap();assert!(m.is_file());assert_eq!(m.content_length(),expected.len() as u64);
  let etag=m.etag().expect("strong observed ETag required").to_owned();assert!(s3_preview_strong_etag(&etag));
  let actual=rt.block_on(async{
   let reader=op.reader_with(path).if_match(&etag).chunk(64*1024).await.unwrap();
   let stream=reader.into_stream(0..expected.len() as u64).await.unwrap();futures_util::pin_mut!(stream);
   let mut bytes=Vec::new();
   while let Some(chunk)=stream.next().await{
    let b=chunk.unwrap();assert!(bytes.len().checked_add(b.len()).is_some_and(|n|n<=expected.len()));
    for part in b{bytes.extend_from_slice(&part);}
   }
   bytes
  });
  assert_eq!(actual,expected);
  let after=rt.block_on(op.stat(path)).unwrap();assert_eq!(after.etag(),Some(etag.as_str()));assert_eq!(after.content_length(),expected.len() as u64);
  etag
 }
 let temp=tempfile::tempdir().unwrap();let source=temp.path().join("source");
 let plan=Multipart{part:5*1024*1024,concurrency:2};
 let put=|data:&[u8],prior:Option<&str>|{
  fs::write(&source,data).unwrap();
  let desired=cloudsync_base::ordinary_file::Identity{size:data.len() as u64,digest:cloudsync_base::model::digest(data)};
  rt.block_on(conditional_direct_s3_publish(&a,object,&source,&desired,prior,plan,false)).unwrap()
 };
 let initial_receipt=put(initial,None).expect("initial receipt");
 rt.block_on(async{b.write_with(neighbor,nearby.to_vec()).if_not_exists(true).await}).unwrap();
 let first=observed(&rt,&a,object,initial);assert_eq!(first,initial_receipt);
 let neighbor_etag=observed(&rt,&b,neighbor,nearby);
 rt.block_on(async{b.write_with(object,intervening.to_vec()).if_match(&first).await}).unwrap();
 let changed=observed(&rt,&b,object,intervening);assert_ne!(first,changed);
 assert!(put(candidate,Some(&first)).is_none());
 assert!(put(candidate,None).is_none());
 assert_eq!(observed(&rt,&a,object,intervening),changed);
 let receipt=put(candidate,Some(&changed)).expect("small replacement receipt");
 let next=observed(&rt,&a,object,candidate);assert_eq!(next,receipt);
 rt.block_on(async{b.write_with(object,intervening.to_vec()).if_match(&next).await}).unwrap();
 let changed_again=observed(&rt,&b,object,intervening);
 let large=vec![0x5au8;11*1024*1024];
 assert!(put(&large,Some(&next)).is_none(),"multipart completion must preserve successor");
 assert_eq!(observed(&rt,&a,object,intervening),changed_again);
 assert!(put(&large,None).is_none(),"multipart creation must not replace occupied destination");
 assert_eq!(observed(&rt,&a,object,intervening),changed_again);
 let receipt=put(&large,Some(&changed_again)).expect("multipart receipt");
 let actual_tag=observed(&rt,&a,object,&large);assert_eq!(actual_tag,receipt);
 // Distinct multipart layouts produce a distinguishable S3 version even
 // when application bytes are equal. A stale receipt must not adopt it.
 let exact_large=cloudsync_base::ordinary_file::Identity{size:large.len() as u64,digest:cloudsync_base::model::digest(&large)};
 let alternate_plan=Multipart{part:6*1024*1024,concurrency:1};
 fs::write(&source,&large).unwrap();
 let newer=rt.block_on(conditional_direct_s3_publish(&b,object,&source,&exact_large,Some(&receipt),alternate_plan,false)).unwrap().expect("alternate multipart response receipt");
 assert_ne!(newer,receipt,"fixture needs distinguishable equal-content revisions");
 assert_eq!(observed(&rt,&b,object,&large),newer);
 assert!(rt.block_on(s3_copy_conditional_observed(&a,object,exact_large.size,Some(&receipt),&mut std::io::sink())).is_err(),"stale receipt adopted equal bytes");
 let confirmed=rt.block_on(s3_copy_conditional_observed(&a,object,exact_large.size,Some(&newer),&mut std::io::sink())).unwrap();
 assert_eq!(confirmed.digest,exact_large.digest);
 assert_eq!(confirmed.strong_etag.as_deref(),Some(newer.as_str()));
 assert!(rt.block_on(conditional_direct_s3_delete(&a,object,&receipt)).is_err(),"stale original tag must not delete distinct equal-byte revision");
 assert_eq!(observed(&rt,&b,object,&large),newer);

 let archive=format!(".cloudsync-direct/bidirectional-archive/previous-{nonce}");
 fs::write(&source,nearby).unwrap();
 let archived=cloudsync_base::ordinary_file::Identity{size:nearby.len() as u64,digest:cloudsync_base::model::digest(nearby)};
 let archive_receipt=rt.block_on(conditional_direct_s3_publish(&a,&archive,&source,&archived,None,plan,false)).unwrap().expect("archive receipt");
 let archive_tag=observed(&rt,&a,&archive,nearby);assert_eq!(archive_tag,archive_receipt);
 fs::write(&source,candidate).unwrap();
 let other=cloudsync_base::ordinary_file::Identity{size:candidate.len() as u64,digest:cloudsync_base::model::digest(candidate)};
 assert!(rt.block_on(conditional_direct_s3_publish(&a,&archive,&source,&other,None,plan,false)).unwrap().is_none());
 assert!(rt.block_on(conditional_direct_s3_publish(&a,&archive,&source,&other,Some(&archive_tag),plan,false)).is_err());
 assert_eq!(observed(&rt,&a,&archive,nearby),archive_tag);
 assert_eq!(observed(&rt,&b,neighbor,nearby),neighbor_etag);
}
// Separate provider qualification evidence: the *current* predecessor is a
// multipart object, not the small object used by earlier stale-Complete probes.
// No normal Store qualification flag or production operation is changed.
// A separately reviewed runner must prove a new owned loopback server, actual
// conditional Complete headers/status and exact artifact before this ignored test.
#[cfg(test)]
#[test]
#[ignore = "requires fresh owned standard S3 multipart-predecessor conditional fixture"]
fn standard_s3_multipart_current_predecessor_rejects_stale_complete_and_exactly_replaces() -> Result<()> {
    let required = |n: &str| std::env::var(n).context("owned S3 fixture input required");
    ensure!(required("CLOUDSYNC_OWNED_S3_MULTIPART_PREDECESSOR_GO")? == "OWNED_MULTIPART_PREDECESSOR_ONLY", "separate fixture GO required");
    let endpoint = required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ENDPOINT")?;
    let addr: std::net::SocketAddrV4 = endpoint.strip_prefix("http://").context("literal IPv4 loopback required")?.parse()?;
    ensure!(*addr.ip() == std::net::Ipv4Addr::LOCALHOST && addr.port() != 0 && endpoint == format!("http://{addr}"), "literal owned loopback only");
    let nonce = required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_NONCE")?;
    ensure!(nonce.len() == 32 && nonce.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()), "exact fresh fixture nonce required");
    let bucket = format!("dot-s3-multipart-{nonce}");
    let prefix = format!("/multipart-predecessor-{nonce}/");
    for name in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy","AWS_PROFILE","AWS_DEFAULT_PROFILE","AWS_SHARED_CREDENTIALS_FILE","AWS_CONFIG_FILE","AWS_SESSION_TOKEN","AWS_SECURITY_TOKEN","AWS_WEB_IDENTITY_TOKEN_FILE","AWS_ROLE_ARN","AWS_CONTAINER_CREDENTIALS_RELATIVE_URI","AWS_CONTAINER_CREDENTIALS_FULL_URI","AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY"] {
        ensure!(std::env::var_os(name).is_none(), "unexpected ambient fixture setting");
    }
    let access = required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ACCESS")?;
    let secret = required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_SECRET")?;
    ensure!(!access.is_empty() && !secret.is_empty(), "isolated fixture credentials required");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let open = || -> Result<Operator> {
        let http = reqwest013::Client::builder().no_proxy().redirect(reqwest013::redirect::Policy::none())
            .retry(reqwest013::retry::never()).connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(15)).http1_only().build()?;
        let op = Operator::from_iter::<opendal::services::S3>([
            ("endpoint", endpoint.clone()), ("bucket", bucket.clone()), ("root", prefix.clone()),
            ("region", "us-east-1".into()), ("access_key_id", access.clone()), ("secret_access_key", secret.clone()),
            ("disable_config_load", "true".into()), ("disable_ec2_metadata", "true".into()), ("enable_virtual_host_style", "false".into()),
        ].into_iter().map(|(k,v)| (k.to_owned(),v)))?;
        let transport = opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(http));
        Ok(op.with_context(opendal::OperationContext::new().with_http_transport(transport)))
    };
    let enter = rt.enter(); let a = open()?; let b = open()?; drop(enter);
    for op in [&a, &b] {
        let info = op.info(); let cap = info.capability();
        ensure!(info.scheme() == "s3" && cap.stat && cap.read_with_if_match && cap.write_with_if_match && cap.write_with_if_not_exists, "required standard conditional capabilities unavailable");
    }
    let object = "files/multipart-predecessor/object";
    let neighbor = "files/multipart-predecessor/neighbor";
    for op in [&a,&b] { for key in [object,neighbor] {
        ensure!(rt.block_on(op.stat(key)).is_err_and(|e| e.kind()==ErrorKind::NotFound), "exact fresh fixture object absence not proved");
    }}
    let temp = tempfile::tempdir()?; let source = temp.path().join("probe");
    let plan = Multipart { part: 5*1024*1024, concurrency: 2 };
    let other_plan = Multipart { part: 6*1024*1024, concurrency: 1 };
    let len = 11*1024*1024 + 17;
    let first = vec![0x19u8;len]; let current = vec![0x37u8;len]; let next = vec![0x5au8;len];
    let sentinel = b"owned unrelated neighbor";
    let identity = |data:&[u8]| cloudsync_base::ordinary_file::Identity { size:data.len() as u64, digest:cloudsync_base::model::digest(data) };
    let publish = |op:&Operator, key:&str, data:&[u8], tag:Option<&str>, parts:Multipart| -> Result<Option<String>> {
        fs::write(&source,data)?;
        rt.block_on(conditional_direct_s3_publish(op,key,&source,&identity(data),tag,parts,false))
    };
    let observe = |op:&Operator,key:&str,data:&[u8],tag:&str| -> Result<()> {
        ensure!(remote_full_read::strong_etag(tag), "actual strong ETag required");
        let want=identity(data);
        let got=rt.block_on(s3_copy_conditional_observed(op,key,want.size,Some(tag),&mut std::io::sink()))?;
        ensure!(got.digest==want.digest && got.strong_etag.as_deref()==Some(tag), "actual conditional full readback differs");
        Ok(())
    };
    let neighbor_tag=publish(&b,neighbor,sentinel,None,plan)?.context("neighbor creation receipt missing")?;
    let old_tag=publish(&a,object,&first,None,plan)?.context("first multipart creation receipt missing")?;
    observe(&b,object,&first,&old_tag)?; observe(&a,neighbor,sentinel,&neighbor_tag)?;
    // Independently establish a new, different-content *multipart* predecessor.
    let current_tag=publish(&b,object,&current,Some(&old_tag),other_plan)?.context("multipart predecessor receipt missing")?;
    ensure!(current_tag!=old_tag,"multipart predecessor validator not distinct");
    observe(&a,object,&current,&current_tag)?;
    // Current destination remains multipart. The stale old ETag must not adopt
    // a later body or publish the new candidate; absence condition must hold too.
    ensure!(publish(&a,object,&next,Some(&old_tag),plan)?.is_none(),"stale multipart Complete not refused");
    observe(&b,object,&current,&current_tag)?; observe(&b,neighbor,sentinel,&neighbor_tag)?;
    ensure!(publish(&a,object,&next,None,plan)?.is_none(),"occupied multipart Complete not refused");
    observe(&b,object,&current,&current_tag)?; observe(&b,neighbor,sentinel,&neighbor_tag)?;
    // Exact current multipart validator may replace with another complete body.
    let next_tag=publish(&a,object,&next,Some(&current_tag),plan)?.context("exact multipart Complete receipt missing")?;
    ensure!(next_tag!=current_tag && next_tag!=old_tag,"new multipart validator not distinct");
    observe(&b,object,&next,&next_tag)?; observe(&a,neighbor,sentinel,&neighbor_tag)?;
    // Leave two exact owned objects for external wire/physical readback; no
    // delete, user path, production qualification cache, or fallback is invoked.
    println!("S3_CURRENT_MULTIPART_PREDECESSOR_STALE_OCCUPIED_REFUSED_EXACT_READBACK bytes={len}");
    Ok(())
}

#[cfg(test)]
#[test]
#[ignore = "requires fresh owned standard S3 service with known unsupported multipart stale conditions"]
fn standard_s3_unqualified_multipart_preserves_ordinary_objects_and_small_receipts(){
 let required=|n:&str|std::env::var(n).expect("owned S3 fixture input required");
 let endpoint=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ENDPOINT");
 let addr=endpoint.strip_prefix("http://").expect("literal loopback only").parse::<std::net::SocketAddrV4>().expect("literal IPv4 endpoint");
 assert_eq!(*addr.ip(),std::net::Ipv4Addr::LOCALHOST);assert_ne!(addr.port(),0);assert_eq!(endpoint,format!("http://{addr}"));
 let nonce=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_NONCE");
 assert_eq!(nonce.len(),32);assert!(nonce.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()));
 let bucket=format!("dot-preview-{nonce}");let root=format!("/preview-fixture-{nonce}/");
 for n in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy","AWS_PROFILE","AWS_DEFAULT_PROFILE","AWS_SHARED_CREDENTIALS_FILE","AWS_CONFIG_FILE","AWS_SESSION_TOKEN","AWS_SECURITY_TOKEN","AWS_WEB_IDENTITY_TOKEN_FILE","AWS_ROLE_ARN","AWS_CONTAINER_CREDENTIALS_RELATIVE_URI","AWS_CONTAINER_CREDENTIALS_FULL_URI","AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY"]{
  assert!(std::env::var_os(n).is_none(),"unexpected ambient fixture setting");
 }
 let access=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ACCESS");let secret=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_SECRET");
 assert!(!access.is_empty()&&!secret.is_empty());
 let rt=Arc::new(tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap());
 let open=||{
  let http=reqwest013::Client::builder().no_proxy().redirect(reqwest013::redirect::Policy::none()).retry(reqwest013::retry::never())
   .connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(15)).http1_only().build().unwrap();
  let op=Operator::from_iter::<opendal::services::S3>([
   ("endpoint",endpoint.clone()),("bucket",bucket.clone()),("root",root.clone()),
   ("region","us-east-1".into()),("access_key_id",access.clone()),("secret_access_key",secret.clone()),
   ("disable_config_load","true".into()),("disable_ec2_metadata","true".into()),("enable_virtual_host_style","false".into()),
  ].into_iter().map(|(k,v)|(k.to_owned(),v))).unwrap();
  let transport=opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(http));
  op.with_context(opendal::OperationContext::new().with_http_transport(transport))
 };
 let guard=rt.enter();let a=open();let b=open();drop(guard);
 let plan=Multipart{part:5*1024*1024,concurrency:2};
 let qualification=Arc::new(tokio::sync::Mutex::new(S3ConditionQualification::default()));
 let store=Store::Remote{op:a.clone(),runtime:rt.clone(),multipart:Some(plan),webdav_empty:None,
    webdav_trust:None,connection_security:ConnectionSecurity::default(),s3_condition_qualification:qualification.clone()};
 let object="files/conditional-publication/object";
 let fresh="files/conditional-publication/fresh";
 let neighbor="files/conditional-publication/neighbor";
 let temp=tempfile::tempdir().unwrap();let source=temp.path().join("source");
 let original=b"owned original";let nearby=b"owned neighbor";let next=b"owned revised";
 let id=|bytes:&[u8]|cloudsync_base::ordinary_file::Identity{size:bytes.len() as u64,digest:cloudsync_base::model::digest(bytes)};
 let write=|path:&str,bytes:&[u8],prior:Option<&str>|{
  fs::write(&source,bytes).unwrap();
  store.direct_s3_conditional_publish(path,&source,&id(bytes),prior,&Default::default())
 };
 let tag=write(object,original,None).unwrap().expect("qualified small creation");
 let read=store.verify_direct_s3_receipt(object,&id(original),&tag).unwrap();
 assert_eq!(read.strong_etag.as_deref(),Some(tag.as_str()));
 let neighbor_tag=write(neighbor,nearby,None).unwrap().expect("qualified small neighbor");
 store.verify_direct_s3_receipt(neighbor,&id(nearby),&neighbor_tag).unwrap();
 let large=vec![0x5au8;11*1024*1024];
 assert!(!store.supports_direct_s3_conditional_publish(Some(&tag),large.len() as u64),
    "fixture must genuinely refuse the stale multipart gate");
 assert!(!store.supports_direct_s3_conditional_publish(None,large.len() as u64),"large predecessor archive must be held before mutation");
 assert!(write(object,&large,Some(&tag)).is_err(),"unqualified update dispatched");
 assert!(write(fresh,&large,None).is_err(),"unqualified create dispatched");
 store.verify_direct_s3_receipt(object,&id(original),&tag).unwrap();
 assert!(rt.block_on(b.stat(fresh)).is_err_and(|e|e.kind()==ErrorKind::NotFound));
 store.verify_direct_s3_receipt(neighbor,&id(nearby),&neighbor_tag).unwrap();
 // Small write/delete qualification remains independent of multipart refusal.
 let q=cloudsync_transfer_io::wait(qualification.lock());
 assert_eq!(q.small,Some(true));assert_eq!(q.multipart,Some(false));assert_eq!(q.delete,Some(true));drop(q);
 let updated=write(object,next,Some(&tag)).unwrap().expect("small update after multipart refusal");
 assert_ne!(updated,tag);
 store.verify_direct_s3_receipt(object,&id(next),&updated).unwrap();
 assert!(store.verify_direct_s3_receipt(object,&id(next),&tag).is_err());
 assert!(write(object,original,Some(&tag)).unwrap().is_none());
 assert!(write(object,original,None).unwrap().is_none());
 store.verify_direct_s3_receipt(object,&id(next),&updated).unwrap();
 store.verify_direct_s3_receipt(neighbor,&id(nearby),&neighbor_tag).unwrap();
 let empty_key="files/conditional-publication/empty";
 let empty=write(empty_key,b"",None).unwrap().expect("qualified empty receipt");
 store.verify_direct_s3_receipt(empty_key,&id(b""),&empty).unwrap();
}
#[path="s3_preview_read_bridge.rs"] pub(crate) mod s3_preview_read_bridge;

#[path="s3_direct_read.rs"]
#[allow(dead_code)]
mod s3_direct_read;


#[cfg(test)]
mod od_gd_destination_tests {
    use super::*;

    #[test]
    fn google_drive_destination_fingerprint_requires_explicit_folder_and_refuses_direct() {
        let mut cfg = Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "google-drive".into(),
            options: BTreeMap::new(),
            credentials: BTreeMap::from([("access_token".into(), "GD_OLD".into())]),
        };
        assert!(cfg.destination_fingerprint().is_err());
        assert!(cfg.open().is_err());

        cfg.options.insert("root_id".into(), "root".into());
        assert!(cfg.destination_fingerprint().is_err());
        assert!(cfg.open().is_err());

        cfg.options.insert("root_id".into(), "folder-123".into());
        let fp1 = cfg.destination_fingerprint().unwrap();
        cfg.credentials.insert("access_token".into(), "GD_NEW".into());
        assert_eq!(fp1, cfg.destination_fingerprint().unwrap());

        cfg.options.insert("drive_id".into(), "shared-drive-1".into());
        let fp2 = cfg.destination_fingerprint().unwrap();
        assert_ne!(fp1, fp2);

        cfg.options.insert("root_id".into(), "folder-456".into());
        assert_ne!(fp2, cfg.destination_fingerprint().unwrap());

        let err = cfg.open_direct().err().unwrap().to_string();
        assert!(err.contains("native google-drive"), "unexpected error: {err}");
    }

    #[test]
    fn onedrive_destination_fingerprint_requires_drive_id_and_refuses_direct() {
        let mut cfg = Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "onedrive".into(),
            options: BTreeMap::new(),
            credentials: BTreeMap::from([("access_token".into(), "OD_OLD".into())]),
        };
        assert!(cfg.destination_fingerprint().is_err());
        assert!(cfg.open().is_err());

        cfg.options.insert("drive_id".into(), "   ".into());
        assert!(cfg.destination_fingerprint().is_err());

        cfg.options.insert("drive_id".into(), "drive-abc".into());
        let fp1 = cfg.destination_fingerprint().unwrap();
        cfg.credentials.insert("access_token".into(), "OD_NEW".into());
        assert_eq!(fp1, cfg.destination_fingerprint().unwrap());

        cfg.options.insert("drive_id".into(), "drive-def".into());
        assert_ne!(fp1, cfg.destination_fingerprint().unwrap());

        cfg.options.insert("drive_id".into(), "drive-abc".into());
        cfg.options.insert("root".into(), "docs".into());
        assert_ne!(fp1, cfg.destination_fingerprint().unwrap());

        let err = cfg.open_direct().err().unwrap().to_string();
        assert!(err.contains("native onedrive"), "unexpected error: {err}");
    }
}

#[cfg(test)]
#[test]
fn s3_parent_listing_error_is_not_absence()->Result<()>{
 // Credentials name environment variables, never values.
 std::env::set_var("CLOUDSYNC_TEST_S3_CREDENTIAL","fixture");
 use axum::response::IntoResponse;
 use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
 let runtime=cloudsync_transfer_io::runtime()?;
 let listener=cloudsync_transfer_io::wait_on(runtime,tokio::net::TcpListener::bind("127.0.0.1:0"))?;
 let endpoint=format!("http://{}",listener.local_addr()?);let parent_failures=Arc::new(AtomicUsize::new(0));let observed=parent_failures.clone();
 let server=runtime.spawn(async move{
  let app=axum::Router::new().fallback(move|req:axum::http::Request<axum::body::Body>|{let observed=observed.clone();async move{
   if req.method()==axum::http::Method::GET{
    let prefix=reqwest::Url::parse(&format!("http://localhost{}",req.uri())).ok().and_then(|url|url.query_pairs().find(|(k,_)|k=="prefix").map(|(_,v)|v.into_owned()));
    if prefix.as_deref()==Some("parent/"){
     observed.fetch_add(1,Ordering::SeqCst);
     return (axum::http::StatusCode::SERVICE_UNAVAILABLE,"<Error><Code>ServiceUnavailable</Code></Error>").into_response();
    }
    return (axum::http::StatusCode::OK,[("Content-Type","application/xml")],"<ListBucketResult xmlns='http://s3.amazonaws.com/doc/2006-03-01/'><Name>owned-fixture</Name><Prefix>parent/absent/</Prefix><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>").into_response();
   }
   (axum::http::StatusCode::NOT_FOUND,"<Error><Code>NoSuchKey</Code></Error>").into_response()
  }});
  let _=axum::serve(listener,app).await;
 });
 let cfg=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"s3".into(),options:std::collections::BTreeMap::from([("endpoint".into(),endpoint),("bucket".into(),"owned-fixture".into()),("region".into(),"us-east-1".into()),("disable_config_load".into(),"true".into()),("disable_ec2_metadata".into(),"true".into())]),credentials:std::collections::BTreeMap::from([("access_key_id".into(),"CLOUDSYNC_TEST_S3_CREDENTIAL".into()),("secret_access_key".into(),"CLOUDSYNC_TEST_S3_CREDENTIAL".into())])};
 let store=cfg.open()?;
 let result=store.stat_dir_or_file("parent/absent");
 assert!(result.is_err(),"unknown parent directory listing became false absence: {result:?}");
 assert!(parent_failures.load(Ordering::SeqCst)>0,"actual parent listing failure was not exercised");
 server.abort();Ok(())
}
#[cfg(all(test,windows))]
#[test]
fn bound_direct_publish_rejects_replaced_parent_before_staging()->Result<()>{
    let d=tempfile::tempdir()?;
    let root=d.path().join("remote");let data=d.path().join("source.bin");
    fs::create_dir(&root)?;fs::create_dir(root.join("files"))?;
    fs::write(&data,b"actual source")?;
    let parent=cloudsync_base::model::ordinary_directory_full_identity(&root.join("files"))?;
    fs::rename(root.join("files"),root.join("old-files"))?;
    fs::create_dir(root.join("files"))?;
    fs::write(root.join("files/foreign"),b"foreign")?;
    let store=Store::Local(root.clone());
    let held=cloudsync_base::upload_source::StableUploadSource::open(&data)?;
    let expected=cloudsync_base::ordinary_file::Identity{size:13,digest:blake3::hash(b"actual source").to_hex().to_string()};
    assert!(store.direct_publish_local_new_bound_parent("files/target",&parent,&held,&expected,&DirectDispatch::default()).is_err());
    assert_eq!(fs::read_dir(root.join("files"))?.count(),1);
    let actual=cloudsync_base::model::ordinary_directory_full_identity(&root.join("files"))?;
    let lease=store.direct_publish_local_new_bound_parent("files/target",&actual,&held,&expected,&DirectDispatch::default())?;
    assert_eq!(lease.baseline_stamp(&expected)?.size,13);
    drop(lease);
    assert_eq!(fs::read(root.join("files/target"))?,b"actual source");
    assert_eq!(fs::read(root.join("files/foreign"))?,b"foreign");
    Ok(())
}
