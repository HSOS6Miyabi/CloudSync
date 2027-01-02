//! Cookie-authenticated WPS cloud-drive client used by the WPS sync engine.
//!
//! This speaks the same private endpoints as the desktop client and the
//! OpenList WPS driver: account renewal uses `grant_token` on
//! `account.wps.cn`; directory/transfer APIs use `drive.wps.cn`. Tokens are
//! carried only in Cookie headers. When an explicit state directory is supplied,
//! the legacy cache is unencrypted JSON so rotation can survive agent restart.
//! The caller must supply a private directory; protected storage is not implicit.

use super::cookie::{self, advertised_ttl_secs};
use crate::auth::nwafu::{self, NwafuLoginRequest};
use crate::auth::wps_email::{self, WpsEmailLoginRequest};
use crate::config::{connection_security_for_config,WpsConfig};
use crate::model::{valid_path, Entry};
use crate::transform::{BoundedDecodeBudget, Transform, TransformV2, TransformConfigV2, TransformEngine, TransformEffectiveV2, TransformPolicyV2};
use anyhow::{anyhow, bail, ensure, Context, Result};
use reqwest::Client;
use cloudsync_transfer_io::file as payload;
use cloudsync_transfer_io::http::RequestIo;
use cloudsync_transfer_io::connection_security::ConnectionSecurity;
use cloudsync_transfer_io::http_security::{reqwest12_builder, send_read12_with_redirect_observation};
use reqwest::header::{ACCEPT, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, COOKIE, ORIGIN, RANGE, REFERER, SET_COOKIE, USER_AGENT};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use protocol_digest::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
#[path="state_journal.rs"]
mod state_journal;
#[path="client_transformed_range.rs"] mod transformed_range;
pub use transformed_range::{LogicalB3ObjectObservation,LogicalObjectObservation};
#[path="client_stored_revision.rs"] mod stored_revision;
pub use stored_revision::VerifiedStoredStreamObservation;

/// Separate owner-provided limits for stored, final logical, and intermediate
/// bytes. A volume snapshot is not a global disk reservation.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct HistoryDownloadBudget {
    pub max_stored_bytes:u64,
    pub max_logical_bytes:u64,
    pub max_intermediate_bytes:u64,
    pub max_peak_bytes:u64,
    pub max_zstd_window_log:u32,
}
impl HistoryDownloadBudget {
    pub fn untransformed(max_bytes:u64)->Self {
        Self{max_stored_bytes:max_bytes,max_logical_bytes:max_bytes,max_intermediate_bytes:0,
            max_peak_bytes:max_bytes,max_zstd_window_log:23}
    }
    /// The shared peak cap still bounds simultaneous bytes; individual stages
    /// may be constrained further by the caller.
    pub fn from_peak(max_bytes:u64)->Self {
        Self{max_stored_bytes:max_bytes,max_logical_bytes:max_bytes,max_intermediate_bytes:max_bytes,
            max_peak_bytes:max_bytes,max_zstd_window_log:23}
    }
    fn stored_len(&self,declared:i64,digest:&str)->Result<u64>{
        let n=u64::try_from(declared).context("negative WPS history size")?;
        ensure!(n<=self.max_stored_bytes&&n<=self.max_peak_bytes,"historical stored copy exceeds the available storage budget");
        ensure!(digest.len()==40&&digest.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')),"missing or invalid WPS history SHA-1");
        Ok(n)
    }
    fn clear_len(&self,declared:i64,digest:&str)->Result<u64>{
        let n=self.stored_len(declared,digest)?;
        ensure!(n<=self.max_logical_bytes,"historical logical copy exceeds the available storage budget");
        Ok(n)
    }
    fn transform_budget(self)->BoundedDecodeBudget{
        BoundedDecodeBudget{max_cipher_bytes:self.max_stored_bytes,max_decoded_bytes:self.max_logical_bytes,
            max_intermediate_bytes:self.max_intermediate_bytes,max_peak_bytes:self.max_peak_bytes,
            max_zstd_window_log:self.max_zstd_window_log}
    }
}
/// Caller-owned private, same-volume staging authority. An implementer must
/// create ordinary CREATE_NEW owned handles in one private child directory,
/// validate target parent/identity and stage identity/ACL at checkpoints, and
/// never overwrite an existing destination or path-delete an uncertain file.
/// No default grant, arbitrary path, or internally chosen spill directory.
pub trait HistoryPrivateStage {
    fn checkpoint(&self,output:&Path,remaining_peak:u64)->Result<()>;
    /// Return a tighter capacity for the actual final logical stage. The
    /// decoder no longer stores the wire/intermediate payload on disk; fixed
    /// budget owners continue their existing parent/space checks.
    fn decode_capacity(&self,output:&Path,limit:u64)->Result<u64>{
        self.checkpoint(output,limit)?;
        Ok(limit)
    }
    fn create(&self)->Result<tempfile::NamedTempFile>;
    fn verify(&self,file:&tempfile::NamedTempFile)->Result<()>;
    fn discard(&self,file:&tempfile::NamedTempFile)->Result<()>;
    fn publish(&self,file:tempfile::NamedTempFile,output:&Path)->Result<()>;
}
// Shared transfer-io capability: no SDK-managed pathname authority.
pub use cloudsync_transfer_io::owned_final_stage::OwnedFinalStage as OwnedFinalDownloadStage;
use cloudsync_transfer_io::owned_final_stage::OwnedFinalStageGuard;
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct OwnedDownloadReceipt{
    pub size:u64,pub hash:String,pub sha1:String,
    pub stored_size:u64,pub stored_sha1:String,pub stored_blake3:String,pub codec:&'static str,
}
/// Current owned-readback receipt. Logical integrity is BLAKE3, while
/// stored SHA1 remains the actual WPS protocol identity.
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct OwnedB3DownloadReceipt{
    pub size:u64,pub hash:String,
    pub stored_size:u64,pub stored_sha1:String,pub stored_blake3:String,pub codec:&'static str,
}
struct DecodedDownloadReceipt{
    b3:OwnedB3DownloadReceipt,
    legacy_logical_sha1:Option<String>,
}
impl DecodedDownloadReceipt{
    fn into_b3(self)->Result<OwnedB3DownloadReceipt>{
        ensure!(self.legacy_logical_sha1.is_none(),"unexpected legacy logical SHA1 in B3 receipt");
        Ok(self.b3)
    }
    fn into_legacy(self)->Result<OwnedDownloadReceipt>{
        let b=self.b3;
        Ok(OwnedDownloadReceipt{size:b.size,hash:b.hash,sha1:self.legacy_logical_sha1.context("legacy logical SHA1 unavailable")?,
            stored_size:b.stored_size,stored_sha1:b.stored_sha1,stored_blake3:b.stored_blake3,codec:b.codec})
    }
}
/// Verified logical bytes in the very same owned native stage. Publication
/// is a separate host transaction. Drop retains uncertain stages; only an
/// explicit positively-unpublished abort requests exact native cleanup.
pub struct OwnedFinalDownload<S:OwnedFinalDownloadStage>{
    pub receipt:OwnedDownloadReceipt,guard:OwnedFinalStageGuard<S>,
}
impl<S:OwnedFinalDownloadStage> OwnedFinalDownload<S>{
    pub fn stage(&self)->Result<&S>{Ok(self.guard.stage())}
    pub fn into_stage(self)->Result<S>{
        self.guard.stage().verify_identity()?;
        Ok(self.guard.take())
    }
    pub fn abort(self)->Result<()>{
        self.guard.stage().verify_identity()?;
        Ok(self.guard.abort()?)
    }
}
/// B3-only equivalent of the legacy owned download. Same native owner,
/// independently read back final inode, explicit abort and no publication.
pub struct OwnedB3FinalDownload<S:OwnedFinalDownloadStage>{
    pub receipt:OwnedB3DownloadReceipt,guard:OwnedFinalStageGuard<S>,
}
impl<S:OwnedFinalDownloadStage> OwnedB3FinalDownload<S>{
    pub fn stage(&self)->Result<&S>{Ok(self.guard.stage())}
    pub fn into_stage(self)->Result<S>{
        self.guard.stage().verify_identity()?;Ok(self.guard.take())
    }
    pub fn abort(self)->Result<()>{
        self.guard.stage().verify_identity()?;Ok(self.guard.abort()?)
    }
}
struct OwnedDecodedDownload<S:OwnedFinalDownloadStage>{
    receipt:DecodedDownloadReceipt,guard:OwnedFinalStageGuard<S>,
}
impl<S:OwnedFinalDownloadStage> OwnedDecodedDownload<S>{
    fn stage(&self)->Result<&S>{Ok(self.guard.stage())}
    fn abort(self)->Result<()>{
        self.guard.stage().verify_identity()?;Ok(self.guard.abort()?)
    }
    fn into_legacy(self)->Result<OwnedFinalDownload<S>>{
        Ok(OwnedFinalDownload{receipt:self.receipt.into_legacy()?,guard:self.guard})
    }
    fn into_b3(self)->Result<OwnedB3FinalDownload<S>>{
        Ok(OwnedB3FinalDownload{receipt:self.receipt.into_b3()?,guard:self.guard})
    }
}
// Additive adapter: the public HistoryPrivateStage contract and its
// exact owner/native ACL/no-clobber publication remain unchanged. Both
// history and ordinary final-download routes use the very same stage sink,
// complete stored receipt and independent physical readback.
struct HistoryOwnedFinalStage<'a,S:HistoryPrivateStage>{
    owner:&'a S,file:tempfile::NamedTempFile,cap:u64,
}
impl<S:HistoryPrivateStage> OwnedFinalDownloadStage for HistoryOwnedFinalStage<'_,S>{
    fn max_logical_bytes(&self)->u64{self.cap}
    fn writer(&mut self)->std::io::Result<Box<dyn Write+'_>>{Ok(Box::new(payload::Writer::new(self.file.as_file(),0)?))}
    fn readback(&self)->std::io::Result<Box<dyn Read+'_>>{Ok(Box::new(payload::Reader::new(self.file.as_file(),0)?))}
    fn sync(&self)->std::io::Result<()>{self.file.as_file().sync_all()?;Ok(())}
    fn verify_identity(&self)->std::io::Result<()>{self.owner.verify(&self.file).map_err(|e|std::io::Error::other(e.into_boxed_dyn_error()))}
    fn discard(self)->std::io::Result<()>{self.owner.discard(&self.file).map_err(|e|std::io::Error::other(e.into_boxed_dyn_error()))}
}
fn download_attempt_error(error:CompleteDownloadAttemptError)->anyhow::Error{
    match error{CompleteDownloadAttemptError::Retry(e)|CompleteDownloadAttemptError::Terminal(e)=>e}
}
fn copy_history_stored(mut source:impl Read,mut output:impl Write,length:u64,digest:&str,budget:HistoryDownloadBudget)->Result<()> {
    ensure!(length<=i64::MAX as u64&&budget.stored_len(length as i64,digest)?==length,"invalid stored history length");
    let mut count=0u64;let mut sha=protocol_digest::Sha1::new();let mut buf=[0u8;65536];
    while count<length{
        let cap=(length-count).min(buf.len() as u64) as usize;
        let n=source.read(&mut buf[..cap])?;
        ensure!(n>0,"truncated WPS historical revision body");
        sha.update(&buf[..n]);output.write_all(&buf[..n])?;count+=n as u64;
    }
    let mut extra=[0u8;1];
    ensure!(source.read(&mut extra)?==0,"WPS historical revision body exceeds declared size");
    ensure!(hex(&sha.finalize())==digest,"WPS historical revision SHA-1 mismatch");
    output.flush()?;
    Ok(())
}

/// Publish a local historical copy from a caller-supplied stream and declared
/// stored metadata. This function does not authenticate a remote source or
/// obtain remote access; it only validates exact bytes/digest and owns the
/// common private-stage decode/publication path used by the WPS download API.
pub fn publish_history_copy_from_declared_stream<S:HistoryPrivateStage>(
    source:impl Read,declared_size:i64,digest:&str,transform:Option<&Transform>,
    output:&Path,budget:HistoryDownloadBudget,stage:&S,
)->Result<()>{
    publish_history_copy_from_declared_stream_engine(source,declared_size,digest,transform.map(Transform::engine),output,budget,stage)
}
pub fn publish_history_copy_from_declared_stream_v2<S:HistoryPrivateStage>(
    source:impl Read,declared_size:i64,digest:&str,transform:Option<&TransformV2>,
    output:&Path,budget:HistoryDownloadBudget,stage:&S,
)->Result<()>{
    publish_history_copy_from_declared_stream_engine(source,declared_size,digest,transform.map(TransformV2::engine),output,budget,stage)
}
fn publish_history_copy_from_declared_stream_engine<S:HistoryPrivateStage>(
    source:impl Read,declared_size:i64,digest:&str,transform:Option<&TransformEngine>,
    output:&Path,budget:HistoryDownloadBudget,stage:&S,
)->Result<()>{
    let length=if transform.is_some(){budget.stored_len(declared_size,digest)?}else{budget.clear_len(declared_size,digest)?};
    if transform.is_some(){ensure!((10..=27).contains(&budget.max_zstd_window_log),"invalid bounded zstd window");}
    stage.checkpoint(output,0)?;
    match fs::symlink_metadata(output) {
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
        Err(e)=>return Err(e.into()),
        Ok(_)=>bail!("history output path already exists"),
    }
    let capacity=if transform.is_some(){
        // The original aggregate accounting includes the stored bytes,
        // even though the stored payload is never allocated to disk.
        let remain=budget.max_peak_bytes.checked_sub(length).context("historical-copy aggregate budget exhausted")?;
        let decode_limit=budget.max_logical_bytes.min(remain);
        stage.decode_capacity(output,decode_limit)?.min(decode_limit)
    }else{length};
    stage.checkpoint(output,capacity)?;
    let mut file=stage.create()?;
    file.disable_cleanup(true);
    let owned=HistoryOwnedFinalStage{owner:stage,file,cap:capacity};
    let mut decode_budget=budget.transform_budget();
    if transform.is_some(){decode_budget.max_peak_bytes=length+capacity;}
    let verified=consume_complete_download_b3_to_owner(source,Some(length),None,Some(digest),None,owned,|reader,writer|{
        if let Some(transform)=transform{
            // Strict selected codec; no adaptive policy changes in recovery.
            let n=transform.decode_reader_bounded(reader,length,writer,None,decode_budget)?;
            Ok((n,"history-transform"))
        }else{
            let n=std::io::copy(reader,writer)?;
            Ok((n,"plain"))
        }
    }).map_err(download_attempt_error)?;
    if let Err(e)=stage.checkpoint(output,0){
        verified.abort().context("historical final stage cleanup uncertain")?;
        return Err(e)
    }
    let final_stage=verified.into_stage()?;
    stage.publish(final_stage.file,output)?;
    Ok(())
}

fn publish_history_copy(output: &Path, data: &[u8]) -> Result<()> {
    let parent=output.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or_else(||Path::new("."));
    fs::create_dir_all(parent)?;
    let staged=tempfile::NamedTempFile::new_in(parent).context("create historical copy staging file")?;
    payload::Writer::new(staged.as_file(),0)?.write_all(data)?;
    staged.as_file().sync_all()?;
    staged.persist_noclobber(output).map_err(|e|e.error).context("save a new historical copy without replacing an existing file")?;
    Ok(())
}
#[cfg(test)]
#[test]
fn historical_copy_never_replaces_a_concurrent_file() {
    let temp=tempfile::tempdir().unwrap();
    let target=temp.path().join("history.txt");
    publish_history_copy(&target,b"old-version").unwrap();
    assert!(publish_history_copy(&target,b"new-version").is_err());
    assert_eq!(fs::read(&target).unwrap(),b"old-version");
}
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// Best-effort local transfer display callback. Totals refer to stored object
/// bytes, not plaintext when transforms are enabled. Read progress is transport
/// input, not a successful remote commit; callers settle the final state only
/// after the usual verified operation completes.
pub type TransferProgress=Arc<dyn Fn(u64,u64)+Send+Sync>;
// Local synchronous reader reference for unit tests. The production transport now
// uses the async source stream and PartProgress.
#[cfg(test)]
struct ProgressReader<R>{
    file:R,total:u64,completed:u64,callback:Option<TransferProgress>,last:Instant,
}
#[cfg(test)]
impl<R:Read> ProgressReader<R>{
    // Presentation only: an already verified prior-part offset, never proof.
    fn with_offset(file:R,total:u64,offset:u64,callback:Option<&TransferProgress>)->Self{
        Self{file,total,completed:offset,callback:callback.cloned(),last:Instant::now()}
    }
}
#[cfg(test)]
fn progress_due(n:usize,completed:u64,total:u64,elapsed:impl FnOnce()->Duration)->bool{
    n>0&&(completed>=total||elapsed()>=Duration::from_millis(250))
}
#[cfg(test)]
impl<R:Read> Read for ProgressReader<R>{
    fn read(&mut self,buffer:&mut[u8])->std::io::Result<usize>{
        let n=self.file.read(buffer)?;
        let first = self.completed == 0 && n != 0;
        self.completed=self.completed.saturating_add(n as u64);
        if first || progress_due(n,self.completed,self.total,||self.last.elapsed()){
            if let Some(cb)=&self.callback{cb(self.completed.min(self.total),self.total);}
            self.last=Instant::now();
        }
        Ok(n)
    }
}

const DEFAULT_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const DEFAULT_DRIVE: &str = "https://drive.wps.cn";
const DEFAULT_ACCOUNT: &str = "https://account.wps.cn";
const DEFAULT_PLUS: &str = "https://365.kdocs.cn";
// This policy is explicitly supplied by the dedicated test owner. No default
// hosts, suffix rules, signed-ticket self-authorization, config or env input.
const SEED_ONLY_MAX_TRANSFER_BYTES:u64=32*1024*1024;
// Metadata is restricted to an authenticated account and one selected folder
// with at most one ordinary item. Bound the response before JSON allocation.
const SEED_ONLY_MAX_METADATA_BYTES:u64=4*1024*1024;
fn seed_only_safe_transport_error(error:reqwest::Error)->anyhow::Error{
    // Discard the whole provider transport chain, including nested causes.
    if error.is_timeout(){anyhow!("saved-seed request timeout")}
    else if error.is_connect(){anyhow!("saved-seed connection unavailable")}
    else{anyhow!("saved-seed request failed")}
}
fn seed_only_safe_api_error(status:u16,result:&str)->ApiError{
    let safe=match result{
        "TokenInvalid"|"InvalidWpssid"|"PopTokenInvalid"|"userNotLogin"|"SessionIDNotExist"|"InvalidGrant"|"TokenExpired"|
        "fileTaskDuplicated"|"apiRateLimitExceede"|"serviceUnavailable"|"tryLate"=>result.to_owned(),
        _=>format!("HTTP {status}"),
    };
    ApiError{status,result:safe,message:String::new()}
}
// A provider-signed history URL contains authorization in its query. The
// reqwest transport attaches the full URL to failures. Keep the
// original typed error, cause/status and useful scheme/host/path; only
// remove the query and fragment from the error-owned URL, not the request.
fn history_signed_transport_error(mut error:reqwest::Error)->reqwest::Error{
    if let Some(url)=error.url_mut(){url.set_query(None);url.set_fragment(None);}
    error
}
fn read_seed_only_metadata_body(reader:impl Read,advertised:Option<u64>)->Result<Vec<u8>>{
    ensure!(advertised.is_none_or(|n|n<=SEED_ONLY_MAX_METADATA_BYTES),"saved-seed metadata response exceeds bound");
    let mut body=Vec::with_capacity(advertised.unwrap_or(8192).min(SEED_ONLY_MAX_METADATA_BYTES) as usize);
    let mut bounded=reader.take(SEED_ONLY_MAX_METADATA_BYTES+1);
    bounded.read_to_end(&mut body).map_err(|_|anyhow!("saved-seed metadata response read failed"))?;
    ensure!(body.len() as u64<=SEED_ONLY_MAX_METADATA_BYTES,"saved-seed metadata response exceeds bound");
    ensure!(advertised.is_none_or(|n|n==body.len() as u64),"saved-seed metadata response length mismatch");
    Ok(body)
}
fn seed_only_storage_host(raw:&str)->Result<String>{
    let url=reqwest::Url::parse(raw).map_err(|_|anyhow!("saved-seed storage URL authority invalid"))?;
    ensure!(url.scheme()=="https"&&url.port_or_known_default()==Some(443)&&url.username().is_empty()&&
        url.password().is_none()&&url.fragment().is_none(),"saved-seed storage URL authority invalid");
    let host=url.host_str().context("saved-seed storage host unavailable")?;
    ensure!(host.len()<=253&&host.split('.').count()>=2&&host.parse::<std::net::IpAddr>().is_err()&&
        host.split('.').all(|p|!p.is_empty()&&p.len()<=63&&p.as_bytes()[0].is_ascii_alphanumeric()&&
            p.as_bytes()[p.len()-1].is_ascii_alphanumeric()&&p.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')),
        "saved-seed storage authority is not an ordinary DNS name");
    Ok(host.to_ascii_lowercase())
}
fn seed_only_approved_authorities(input:&[String])->Result<Vec<String>>{
    ensure!(input.len()<=4,"saved-seed storage authority list exceeds bound");
    let mut exact=Vec::new();
    for host in input{
        ensure!(host.len()<=253&&host==&host.to_ascii_lowercase()&&
            seed_only_storage_host(&format!("https://{host}"))?==*host,
            "saved-seed approval must be one exact lowercase DNS authority");
        exact.push(host.clone());
    }
    exact.sort();ensure!(exact.windows(2).all(|p|p[0]!=p[1]),"duplicate saved-seed storage authority");
    Ok(exact)
}
fn seed_only_public_address(ip:std::net::IpAddr)->bool{
    match ip{
        std::net::IpAddr::V4(v)=>{
            let [a,b,c,_]=v.octets();
            !v.is_private()&&!v.is_loopback()&&!v.is_link_local()&&!v.is_multicast()&&!v.is_unspecified()&&a!=0&&a<224&&
                !(a==100&&(64..=127).contains(&b))&&!(a==192&&b==0&&(c==0||c==2))&&
                !(a==198&&(b==18||b==19||b==51&&c==100))&&!(a==203&&b==0&&c==113)
        }
        std::net::IpAddr::V6(v)=>{
            let seg=v.segments();
            // Require ordinary global-unicast prefix; mapped, link-local,
            // unique-local, loopback and documentation ranges excluded.
            seg[0]&0xe000==0x2000&&!(seg[0]==0x2001&&seg[1]==0x0db8)
        }
    }
}
fn seed_only_qualify_storage(raw:&str,purpose:&'static str,approved:&[String])->Result<()>{
    let host=seed_only_storage_host(raw)?;
    if !approved.contains(&host){
        // Host only, never URL, path, signed query, header or credential.
        println!("WPS SEED ONLY STORAGE AUTHORITY {}",serde_json::json!({"host":host,"port":443,"purpose":purpose,"approved":false,"storage_request":false}));
        bail!("saved-seed storage authority is not independently approved")
    }
    Ok(())
}
// Future explicit provider-signed synthetic transfer policy. Only the private
// authenticated API response callsites below can hand a URL to this helper.
// No configured URL, suffix approval, session header, proxy or redirect.
fn seed_only_provider_signed_policy(input:&[String],enabled:bool)->Result<()>{
    ensure!(!enabled||input.is_empty(),"saved-seed provider-signed policy and explicit fixed authorities are mutually exclusive");
    Ok(())
}
/// Closed redacted diagnostics for the explicit provider-signed synthetic test.
/// Never retain provider strings, URL, headers, account identifiers or status text.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum SeedOnlyStorageFault{
    UrlUnqualified,TicketUnsupported,AddressUnqualified,ConnectionUnavailable,
    Timeout,RequestFailed,HttpRejected,BytesUnverified,TicketInitUnverified,
    DownloadUrlUnverified,StorageResponseUnverified,CommitRequestUnverified,CommitResponseIdentityUnverified,LocalSourceUnverified,SessionUnverified,
}
impl SeedOnlyStorageFault{
    pub const fn key(self)->&'static str{match self{
        Self::UrlUnqualified=>"storage-url-unqualified",Self::TicketUnsupported=>"storage-ticket-unsupported",
        Self::AddressUnqualified=>"storage-address-unqualified",Self::ConnectionUnavailable=>"storage-connection-unavailable",
        Self::Timeout=>"storage-timeout",Self::RequestFailed=>"storage-request-failed",
        Self::HttpRejected=>"storage-http-rejected",Self::BytesUnverified=>"storage-bytes-unverified",
        Self::TicketInitUnverified=>"ticket-init-unverified",Self::DownloadUrlUnverified=>"download-url-unverified",
        Self::StorageResponseUnverified=>"storage-response-unverified",Self::CommitRequestUnverified=>"commit-request-unverified",Self::CommitResponseIdentityUnverified=>"commit-response-identity-unverified",
        Self::LocalSourceUnverified=>"local-source-unverified",Self::SessionUnverified=>"session-unverified",
    }}
}
impl std::fmt::Display for SeedOnlyStorageFault{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str(self.key())}}
impl std::error::Error for SeedOnlyStorageFault{}
fn seed_only_dynamic_check(ok:bool,fault:SeedOnlyStorageFault)->Result<()>{if ok{Ok(())}else{Err(fault.into())}}
fn seed_only_dynamic_transport_error(error:reqwest::Error)->anyhow::Error{
    (if error.is_timeout(){SeedOnlyStorageFault::Timeout}else if error.is_connect(){SeedOnlyStorageFault::ConnectionUnavailable}else{SeedOnlyStorageFault::RequestFailed}).into()
}
fn seed_only_dynamic_api_error(error:anyhow::Error,fallback:SeedOnlyStorageFault)->anyhow::Error{
    (if is_auth_error(&error){SeedOnlyStorageFault::SessionUnverified}else{fallback}).into()
}
/// Differentiate an unverified request outcome from an actual successful API
/// response that lacks the existing positive commit identity. Neither grants
/// permission to retry, adopt a listing, or acknowledge the original upload.
fn commit_fileinfo(value:&Value)->Result<Option<&Value>>{
    // The supplied V5 documentation identifies both possible wrappers,
    // but does not establish which HTTP wrapper is returned in every case.
    let top=value.get("fileinfo");
    let nested=value.get("result").and_then(Value::as_object).and_then(|r|r.get("fileinfo"));
    ensure!(top.is_none()||nested.is_none(),"ambiguous WPS commit fileinfo wrapper");
    Ok(top.or(nested).filter(|v|!v.is_null()))
}
fn commit_identity_hint(info:&Value,file:&WpsFile)->Result<Option<CommitIdentityHint>>{
    if file.id<=0||file.fver<=0{return Ok(None)}
    let size=if info.get("fsize").is_some(){Some(u64::try_from(file.fsize).context("invalid WPS commit size")?)}else{None};
    Ok(Some(CommitIdentityHint{file_id:file.id,version:file.fver,
        group_id:info.get("groupid").map(|_|file.groupid),parent_id:info.get("parentid").map(|_|file.parentid),
        name:info.get("fname").map(|_|file.fname.clone()),size,sha1:info.get("fsha").map(|_|file.fsha.clone())}))
}
/// V5 may return a top-level id for ordinary direct, rapid or block commits.
/// The dedicated seed-only storage parser retains its separate contract.
/// A null outer fileinfo was treated as absent in HEAD. A non-null competing
/// wrapper (or the newly supported nested wrapper) is ambiguous, not a fallback.
fn ordinary_commit_info(value:&Value)->Result<Option<&Value>>{
    Ok(if value.get("id").is_some(){
        let top=value.get("fileinfo");
        let nested=value.get("result").and_then(Value::as_object).and_then(|r|r.get("fileinfo"));
        ensure!(top.is_none_or(Value::is_null)&&nested.is_none(),"ambiguous WPS commit identity wrapper");
        Some(value)
    }else{commit_fileinfo(value)?})
}
fn ordinary_rapid_block_commit_result(value:&Value)->Result<Option<(WpsFile,CommitIdentityHint)>>{
    let Some(info)=ordinary_commit_info(value)? else{return Ok(None)};
    let file=decode_provider_file(info.clone()).context("decode WPS rapid/block commit fileinfo")?;
    let hint=commit_identity_hint(info,&file)?.context("WPS rapid/block commit response identity unavailable")?;
    Ok(Some((file,hint)))
}
fn seed_only_dynamic_commit_result(committed:Result<Value>)->Result<(WpsFile,CommitIdentityHint)>{
    let committed=committed.map_err(|e|seed_only_dynamic_api_error(e,SeedOnlyStorageFault::CommitRequestUnverified))?;
    let info=commit_fileinfo(&committed).map_err(|_|SeedOnlyStorageFault::CommitResponseIdentityUnverified)?.ok_or(SeedOnlyStorageFault::CommitResponseIdentityUnverified)?;
    let file=decode_provider_file(info.clone()).map_err(|_|SeedOnlyStorageFault::CommitResponseIdentityUnverified)?;
    let hint=commit_identity_hint(info,&file).map_err(|_|SeedOnlyStorageFault::CommitResponseIdentityUnverified)?.ok_or(SeedOnlyStorageFault::CommitResponseIdentityUnverified)?;
    Ok((file,hint))
}
fn seed_only_provider_public_addresses(input:&[std::net::SocketAddr])->Result<Vec<std::net::SocketAddr>>{
    seed_only_dynamic_check(!input.is_empty()&&input.len()<=32,SeedOnlyStorageFault::AddressUnqualified)?;
    seed_only_dynamic_check(input.iter().all(|a|{
        if a.port()!=443||!seed_only_public_address(a.ip()){return false}
        match a.ip(){
            std::net::IpAddr::V4(v)=>{let [a,b,c,_]=v.octets();!(a==192&&b==88&&c==99)}
            std::net::IpAddr::V6(v)=>{let seg=v.segments();!(seg[0]==0x2001&&seg[1]<0x0200)&&seg[0]!=0x2002&&(seg[0]!=0x3fff)}
        }
    }),SeedOnlyStorageFault::AddressUnqualified)?;
    let mut exact=input.to_vec();exact.sort();exact.dedup();Ok(exact)
}
fn seed_only_provider_storage_client(raw:&str, connection_security:ConnectionSecurity)->Result<Client>{

    seed_only_dynamic_check(!raw.is_empty()&&raw.len()<=16384,SeedOnlyStorageFault::UrlUnqualified)?;
    let host=seed_only_storage_host(raw).map_err(|_|SeedOnlyStorageFault::UrlUnqualified)?;
    let observed=cloudsync_transfer_io::wait(tokio::net::lookup_host((host.as_str(),443)))
        .map_err(|_|SeedOnlyStorageFault::AddressUnqualified)?.take(33).collect::<Vec<_>>();
    let exact=seed_only_provider_public_addresses(&observed)?;
    // Dedicated client has no session Cookie/Authorization/default headers,
    // cookie store, proxy, redirect or automatic HTTP replay. Its TLS setting
    // is the owning connection's explicit policy; the DNS/ticket proof is
    // independent. Seed-only proof clients require verified TLS at admission.
    reqwest12_builder(connection_security).no_proxy()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300)).user_agent(DEFAULT_UA)
        .resolve_to_addrs(&host,&exact).build()
        .map_err(seed_only_dynamic_transport_error)
}
const DEFAULT_RETRY: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_secs(15 * 60);
const DEFAULT_RENEWAL: Duration = Duration::from_secs(9 * 3600);
const MIN_RENEWAL: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct WpsGrantRedirect(u16);
impl std::fmt::Display for WpsGrantRedirect {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        write!(f,"WPS session renewal redirect is not permitted (HTTP {})",self.0)
    }
}
impl std::error::Error for WpsGrantRedirect {}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub result: String,
    pub message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.message.is_empty() {
            write!(f, "WPS API error {} (HTTP {})", self.result, self.status)
        } else {
            write!(f, "WPS API error {}: {} (HTTP {})", self.result, self.message, self.status)
        }
    }
}

impl std::error::Error for ApiError {}

pub fn is_auth_error(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ApiError>().is_some_and(|e| {
        matches!(
            e.result.as_str(),
            "TokenInvalid" | "InvalidWpssid" | "PopTokenInvalid" | "userNotLogin" | "SessionIDNotExist" | "InvalidGrant" | "TokenExpired"
        ) || e.status == 401
    })
}

fn json_i64(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_str()?.parse().ok())
}
fn strict_json_i64(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}
fn parse_strict_unique_json(bytes: &[u8]) -> Result<Value> {
    struct StrictUniqueValue(Value);
    impl<'de> Deserialize<'de> for StrictUniqueValue {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
            struct StrictVisitor;
            impl<'de> serde::de::Visitor<'de> for StrictVisitor {
                type Value = StrictUniqueValue;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("valid JSON value without duplicate object keys")
                }
                fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
                    Ok(StrictUniqueValue(Value::Bool(v)))
                }
                fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
                    Ok(StrictUniqueValue(Value::Number(v.into())))
                }
                fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
                    Ok(StrictUniqueValue(Value::Number(v.into())))
                }
                fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
                    let n = serde_json::Number::from_f64(v)
                        .ok_or_else(|| E::custom("non-finite JSON number"))?;
                    Ok(StrictUniqueValue(Value::Number(n)))
                }
                fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
                    Ok(StrictUniqueValue(Value::String(v.to_owned())))
                }
                fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
                    Ok(StrictUniqueValue(Value::String(v)))
                }
                fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                    Ok(StrictUniqueValue(Value::Null))
                }
                fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                    Ok(StrictUniqueValue(Value::Null))
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
                    let mut out = Vec::new();
                    while let Some(StrictUniqueValue(elem)) = seq.next_element::<StrictUniqueValue>()? {
                        out.push(elem);
                    }
                    Ok(StrictUniqueValue(Value::Array(out)))
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(self, mut access: A) -> std::result::Result<Self::Value, A::Error> {
                    let mut map = serde_json::Map::new();
                    while let Some((key, StrictUniqueValue(val))) = access.next_entry::<String, StrictUniqueValue>()? {
                        if map.contains_key(&key) {
                            return Err(serde::de::Error::custom(format!("duplicate JSON key: {key}")));
                        }
                        map.insert(key, val);
                    }
                    Ok(StrictUniqueValue(Value::Object(map)))
                }
            }
            deserializer.deserialize_any(StrictVisitor)
        }
    }
    let StrictUniqueValue(val) = serde_json::from_slice(bytes)
        .context("decode strict unique-key WPS JSON response")?;
    Ok(val)
}
fn json_u64(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
}

fn json_string(value: &Value) -> String {
    value.as_str().map(str::to_owned).unwrap_or_default()
}

/// Account identity returned by `/api/v3/islogin`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct LoginInfo {
    #[serde(default)]
    pub result: String,
    #[serde(default)]
    pub companyid: i64,
    #[serde(default)]
    pub userid: i64,
    #[serde(default)]
    pub account_num: i64,
    #[serde(default)]
    pub is_company_account: bool,
    #[serde(default)]
    pub is_plus: bool,
    #[serde(default)]
    pub loginmode: String,
}

// Required fields, with serde's duplicate-field rejection. Do not use a
// default-filled public LoginInfo as evidence for a renewed session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
struct SyncAccountIdentity {
    userid: i64,
    companyid: i64,
    is_company_account: bool,
}
fn qualified_sync_account(bytes: &[u8]) -> Result<SyncAccountIdentity> {
    // Keep fields in a single serde struct (including result); duplicate
    // recognized identity fields must not become last-wins map values.
    #[derive(Deserialize)]
    struct Wire {
        result: String,
        userid: i64,
        companyid: i64,
        is_company_account: bool,
    }
    let w: Wire = serde_json::from_slice(bytes).map_err(|_| anyhow!("WPS sync account observation invalid"))?;
    ensure!(w.result == "ok" && w.userid > 0 &&
        if w.is_company_account { w.companyid > 0 } else { w.companyid >= 0 },
        "WPS sync account identity unavailable");
    Ok(SyncAccountIdentity { userid: w.userid, companyid: w.companyid, is_company_account: w.is_company_account })
}
impl SyncAccountIdentity {
    fn matches(&self, info: &LoginInfo) -> bool {
        self.userid == info.userid && self.companyid == info.companyid &&
            self.is_company_account == info.is_company_account
    }
}

/// One top-level WPS space that can be synchronized.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WpsSpace {
    /// `team`, `private`, or `personal`.
    pub kind: String,
    pub group_id: i64,
    #[serde(default)]
    pub company_id: i64,
    pub name: String,
    /// Zero denotes the group root. Selected subfolders use their file id.
    #[serde(default)]
    pub root_folder_id: i64,
}

/// Raw, terminal directory observation. This is deliberately NOT an
/// absence proof: pagination supplies no authenticated whole-tree generation
/// or atomic parent-version lock. Keep use internal until that is established.
#[derive(Debug)]
pub(crate) struct StrictDirectoryObservation {
    pub(crate) group_id:i64,
    pub(crate) parent_id:i64,
    pub(crate) files:Vec<WpsFile>,
}
/// Explicit read-only observation of one fresh positive folder using the
/// actual authenticated SDK transport. Not a provider absence/CAS permit.
/// Private construction; callers cannot synthesize it from stored JSON.
pub struct FreshCodecFolderObservationV2 {
    login: LoginInfo, group_id: i64, folder_id: i64,
    before: Value, terminal_page: Value, after: Value,
}
impl FreshCodecFolderObservationV2 {
    pub fn login(&self) -> &LoginInfo { &self.login }
    pub fn numeric_scope(&self) -> (i64,i64) { (self.group_id,self.folder_id) }
    pub fn exact_observations(&self) -> (&Value,&Value,&Value) {
        (&self.before,&self.terminal_page,&self.after)
    }
}

#[path="strict_raw_range.rs"]
mod strict_raw_range;
pub use strict_raw_range::{ApprovedRawStorageV2,ExpectedRawObjectV2,StrictRawRangeGrantV2,StrictRawRangeReceiptV2};

/// Distinct saved-session-only owner for this read-only proof. It has no
/// WpsClient session machinery, credential fallback, renewal, mutable cookie
/// jar, configurable authority, generic request method, or persistent path.
/// The managed cookie is retained only as a sensitive in-memory header.
pub struct FreshCodecReadOnlyOwnerV2 {
    http: Client,
    cookie: reqwest::header::HeaderValue,
    #[cfg(feature="owned-wps-loopback-fixture")]
    loopback_base: Option<String>,
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[allow(dead_code)]
    owned_fixture_listener: Option<std::net::TcpListener>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FreshCodecRead {
    Login,
    FolderMetadata(i64),
    EmptyList{group:i64,folder:i64},
    ListPage{group:i64,folder:i64,offset:i64},
    DownloadTicket{group:i64,file:i64},
}
impl FreshCodecRead {
    #[allow(dead_code)]
    fn fixed_request(self)->(String,Vec<(String,String)>){
        self.fixed_request_with_base(None)
    }
    fn fixed_request_with_base(self, base: Option<&str>)->(String,Vec<(String,String)>){
        let account = base.unwrap_or(DEFAULT_ACCOUNT);
        let drive = base.unwrap_or(DEFAULT_DRIVE);
        match self{
            Self::Login=>(format!("{account}/api/v3/islogin"),vec![]),
            Self::FolderMetadata(folder)=>(format!("{drive}/api/v5/files/{folder}/metadata"),
                vec![("include".into(),"group".into())]),
            Self::EmptyList{group,folder}=>(format!("{drive}/api/v5/groups/{group}/files"),
                vec![("parentid".into(),folder.to_string()),("offset".into(),"0".into()),("count".into(),"200".into())]),
            Self::ListPage{group,folder,offset}=>(format!("{drive}/api/v5/groups/{group}/files"),
                vec![("parentid".into(),folder.to_string()),("offset".into(),offset.to_string()),("count".into(),"200".into())]),
            Self::DownloadTicket{group,file}=>(format!("{drive}/api/v5/groups/{group}/files/{file}/download"),
                vec![("support_checksums".into(),"sha1".into())]),
        }
    }
}
fn fresh_codec_login(raw:&Value)->Result<LoginInfo>{
    let user=raw.get("userid").and_then(json_i64).context("fresh codec account identity unavailable")?;
    let company=raw.get("companyid").and_then(json_i64).context("fresh codec company identity unavailable")?;
    let corporate=raw.get("is_company_account").and_then(Value::as_bool).context("fresh codec account class unavailable")?;
    ensure!(raw.get("result").and_then(Value::as_str)==Some("ok")&&user>0
        &&if corporate{company>0}else{company>=0},"fresh codec saved session identity unqualified");
    Ok(LoginInfo{result:"ok".into(),userid:user,companyid:company,is_company_account:corporate,..LoginInfo::default()})
}
fn corroborate_live_fresh_codec_folder(raw:&Value,group:i64,folder:i64,
    read:&mut impl FnMut(FreshCodecRead)->Result<Value>)->Result<Value>{
    if let Ok(strict)=strict_fresh_codec_folder_body(raw,group,folder){
        return Ok(strict);
    }
    ensure!(group>0&&folder>0&&raw.get("result").is_none_or(|v|v.as_str()==Some("ok")),
        "unqualified fresh codec folder wrapper or scope");
    let wrapper=match (raw.get("fileinfo"),raw.get("data")) {
        (Some(one),None)=>one,
        (None,Some(data))=>{
            ensure!(data.get("fileinfo").is_none()&&data.get("data").is_none()
                &&data.get("result").is_none_or(|v|v.as_str()==Some("ok")),
                "mixed nested fresh codec metadata envelope");
            data
        },
        (None,None)=>raw,
        _=>bail!("conflicting fresh codec folder wrappers"),
    };
    if !std::ptr::eq(raw,wrapper) {
        ensure!(!["id","fileid","groupid","parentid","fver","fname","ftype","deleted","Id","fileId",
            "FileId","file_id","groupId","GroupId","group_id","parentId","ParentId","parent_id",
            "version","Version","filetype","type","Type","name","Name","file_name","Deleted"]
            .iter().any(|key|raw.get(*key).is_some()), "mixed fresh codec envelope identity");
    }
    let object=wrapper.as_object().context("unqualified fresh codec folder body")?;
    ensure!(wrapper.get("result").is_none_or(|v|v.as_str()==Some("ok")),"mixed fresh codec body result");
    ensure!(!["fileinfo","data","Id","fileId","FileId","file_id",
        "groupId","GroupId","group_id","parentId","ParentId","parent_id",
        "version","Version","filetype","type","Type","name","Name","file_name","Deleted"]
        .iter().any(|key|object.contains_key(*key))
        &&!(object.contains_key("id")&&object.contains_key("fileid")), "mixed fresh codec folder aliases");
    let id=wrapper.get("id").or_else(||wrapper.get("fileid")).and_then(wps_identity_decimal)
        .context("missing exact fresh codec folder id")?;
    let group_id=wrapper.get("groupid").and_then(wps_identity_decimal).context("missing exact fresh codec folder group")?;
    let parent_id=wrapper.get("parentid").and_then(wps_identity_decimal).context("missing exact fresh codec folder parent")?;
    let version=wrapper.get("fver").and_then(wps_identity_decimal).context("missing exact fresh codec folder fver")?;
    let name=wrapper.get("fname").and_then(Value::as_str).context("missing fresh codec folder name")?;
    let ftype=wrapper.get("ftype").and_then(Value::as_str).context("missing fresh codec folder ftype")?;
    ensure!(id==folder&&group_id==group&&parent_id>=0&&parent_id!=id&&version>=0&&!name.is_empty()
        &&matches!(ftype,"folder"|"sharefolder")
        &&wrapper.get("deleted").is_none_or(|v|v.as_bool()==Some(false)),
        "fresh codec folder exact identity unqualified");
    let mut collector=StrictDirectoryCollector::new(group,parent_id)?;
    let mut offset=0i64;
    loop{
        let page=read(FreshCodecRead::ListPage{group,folder:parent_id,offset})?;
        match collector.ingest(offset,&page)?{
            Some(next)=>offset=next,
            None=>break,
        }
    }
    let parent_listing=collector.finish()?;
    let mut matches=parent_listing.files.iter().filter(|r|r.id==folder||r.fname.eq_ignore_ascii_case(name));
    let row=matches.next().context("fresh codec folder missing from live parent listing")?;
    ensure!(matches.next().is_none()&&!row.deleted&&row.id==folder&&row.groupid==group
        &&row.parentid==parent_id&&row.fver==version&&row.fname==name&&matches!(row.ftype.as_str(),"folder"|"sharefolder"),
        "fresh codec folder live parent listing differs");
    Ok(json!({"id":id,"groupid":group_id,"parentid":parent_id,"fver":version,"fname":name,"ftype":"folder","deleted":false}))
}
fn observe_fresh_codec_readonly(group_id:i64,folder_id:i64,
    mut read:impl FnMut(FreshCodecRead)->Result<Value>)->Result<FreshCodecFolderObservationV2>{
    ensure!(group_id>0&&folder_id>0,"fresh codec positive selected folder required");
    let login=fresh_codec_login(&read(FreshCodecRead::Login)?)?;
    let raw_before=read(FreshCodecRead::FolderMetadata(folder_id))?;
    let before=corroborate_live_fresh_codec_folder(&raw_before,group_id,folder_id,&mut read)?;
    let raw=read(FreshCodecRead::EmptyList{group:group_id,folder:folder_id})?;
    qualify_fresh_codec_empty_page(group_id,folder_id,&raw)?;
    let raw_after=read(FreshCodecRead::FolderMetadata(folder_id))?;
    let after=corroborate_live_fresh_codec_folder(&raw_after,group_id,folder_id,&mut read)?;
    ensure!(before==after,"fresh codec folder changed during read-only observation");
    let ended=fresh_codec_login(&read(FreshCodecRead::Login)?)?;
    ensure!(login.userid==ended.userid&&login.companyid==ended.companyid
        &&login.is_company_account==ended.is_company_account,"fresh codec account changed");
    Ok(FreshCodecFolderObservationV2{login,group_id,folder_id,before,terminal_page:raw,after})
}
impl FreshCodecReadOnlyOwnerV2 {
    /// Explicit managed saved-session reference only. No ambient fallback,
    /// password login or automatic renewal. Existing WpsClient and saved-
    /// seed constructor contracts are untouched.
    pub fn from_config_saved_session_only<C:WpsConfig+?Sized>(config:&C,
        seed_reader:impl FnOnce(&str)->Result<String>)->Result<Self>{
        ensure!(config.backend()=="wps"&&config.option("wps_fresh_path_policy_readonly_v1")==Some("true"),
            "explicit fresh codec readonly mode required");
        let connection_security=connection_security_for_config(config)?;
        // This explicitly isolated proof owner cannot attest a provider
        // identity from an unverified TLS peer. Never silently ignore opt-in.
        ensure!(!connection_security.ignore_tls_certificate_errors,
            "WPS fresh codec readonly proof requires verified TLS; the connection's TLS exception is incompatible");
        let auth=resolve_seed_only_auth(config,seed_reader).map_err(|_|anyhow!("fresh codec managed saved session unavailable"))?;
        let saved=auth.configured_cookie.context("fresh codec managed saved session unavailable")?;
        ensure!(!saved.is_empty()&&saved.len()<=32768,"fresh codec saved session extent invalid");
        let mut cookie=reqwest::header::HeaderValue::from_str(&saved).map_err(|_|anyhow!("fresh codec saved session header invalid"))?;
        cookie.set_sensitive(true);
        let http=reqwest12_builder(connection_security).no_proxy()
            .no_gzip().no_brotli().no_deflate().no_zstd()
            .connect_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(45)).user_agent(DEFAULT_UA)
            .build().map_err(|_|anyhow!("fresh codec readonly transport unavailable"))?;
        Ok(Self{
            http,
            cookie,
            #[cfg(feature="owned-wps-loopback-fixture")]
            loopback_base: None,
            #[cfg(feature="owned-wps-loopback-fixture")]
            owned_fixture_listener: None,
        })
    }
    fn get(&self,request:FreshCodecRead)->Result<Value>{
        #[cfg(feature="owned-wps-loopback-fixture")]
        let (url,query)=request.fixed_request_with_base(self.loopback_base.as_deref());
        #[cfg(not(feature="owned-wps-loopback-fixture"))]
        let (url,query)=request.fixed_request();
        let response=self.http.get(url).header(COOKIE,self.cookie.clone())
            .header(ACCEPT,"application/json").header(reqwest::header::ACCEPT_ENCODING,"identity")
            .query(&query).send_io().map_err(|_|anyhow!("fresh codec readonly request failed"))?;
        ensure!(response.status().is_success(),"fresh codec readonly request not accepted");
        let advertised=WpsClient::parse_single_content_length(response.headers(),"fresh codec response")
            .map_err(|_|anyhow!("fresh codec response length unqualified"))?;
        let body=read_seed_only_metadata_body(response,advertised).map_err(|_|anyhow!("fresh codec bounded response unavailable"))?;
        let raw=parse_strict_unique_json(&body).map_err(|_|anyhow!("fresh codec response evidence unqualified"))?;
        ensure!(raw.get("result").is_none_or(|v|v.as_str()==Some("ok")),"fresh codec readonly response not accepted");
        Ok(raw)
    }
    /// Authenticated GET login→metadata→empty page→metadata→login only
    /// (with live v5 parent-listing corroboration when `deleted` is omitted).
    /// No storage mutation, account renewal, retry or provider CAS permit.
    pub fn observe(&self,group_id:i64,folder_id:i64)->Result<FreshCodecFolderObservationV2>{
        observe_fresh_codec_readonly(group_id,folder_id,|step|self.get(step))
    }
    /// Read-only account identity verification without cookie renewal.
    pub fn authenticate_readonly_v2(&self)->Result<LoginInfo>{
        fresh_codec_login(&self.get(FreshCodecRead::Login)?)
    }
    /// Read-only bracketed directory children census (`Login -> FolderMeta ->
    /// StrictDirectoryCollector -> FolderMeta -> Login`). Never mutates or renews.
    pub fn observe_directory_children_v2(&self,group_id:i64,folder_id:i64)->Result<(LoginInfo,Value,Vec<WpsFile>)>{
        ensure!(group_id>0&&folder_id>0,"fresh codec positive folder required");
        let mut read=|step:FreshCodecRead|self.get(step);
        let login=fresh_codec_login(&read(FreshCodecRead::Login)?)?;
        let raw_before=read(FreshCodecRead::FolderMetadata(folder_id))?;
        let before=corroborate_live_fresh_codec_folder(&raw_before,group_id,folder_id,&mut read)?;
        let mut collector=StrictDirectoryCollector::new(group_id,folder_id)?;
        let mut offset=0i64;
        loop{
            let page=read(FreshCodecRead::ListPage{group:group_id,folder:folder_id,offset})?;
            match collector.ingest(offset,&page)?{
                Some(next)=>offset=next,
                None=>break,
            }
        }
        let listing=collector.finish()?;
        let raw_after=read(FreshCodecRead::FolderMetadata(folder_id))?;
        let after=corroborate_live_fresh_codec_folder(&raw_after,group_id,folder_id,&mut read)?;
        ensure!(before==after,"fresh codec folder changed during directory observation");
        let ended=fresh_codec_login(&read(FreshCodecRead::Login)?)?;
        ensure!(login.userid==ended.userid&&login.companyid==ended.companyid
            &&login.is_company_account==ended.is_company_account,"fresh codec account changed");
        Ok((login,before,listing.files))
    }
    /// Re-observe the native version from an already obtained terminal live
    /// directory row, using the same fixed GET-only account transport. The row
    /// is not an authorization ticket and this is not a conditional operation.
    #[doc(hidden)]
    pub fn corroborate_existing_file_metadata_v2(&self,listed:&WpsFile)->Result<CommitMetadataObservation>{
        ensure!(listed.groupid>0&&listed.parentid>=0&&listed.id>0&&listed.fver>0&&listed.fsize>=0
            &&listed.ftype=="file"&&!listed.deleted&&!listed.fname.is_empty(),"invalid WPS live file observation");
        let raw=self.get(FreshCodecRead::FolderMetadata(listed.id))?;
        let meta=decode_commit_metadata_exact(&raw,listed.groupid,listed.id)?;
        ensure!(meta.version==listed.fver&&meta.parent_id.is_none_or(|p|p==listed.parentid)
            &&meta.name.as_deref().is_none_or(|n|n==listed.fname)
            &&meta.size.is_none_or(|size|size==listed.fsize as u64)
            &&meta.mtime.is_none_or(|mtime|mtime==listed.mtime)
            &&meta.deleted!=Some(true)&&meta.kind.as_deref().is_none_or(|kind|kind=="file")
            &&meta.sha1.as_deref().is_none_or(|sha|listed.fsha.is_empty()||sha.eq_ignore_ascii_case(&listed.fsha)),
            "WPS live file metadata contradicts terminal listing");
        Ok(meta)
    }

    /// Resolve and pin the signed HTTPS public storage authority for an object
    /// using the read-only control plane (`DownloadTicket` + public DNS filter).
    pub fn resolve_approved_storage_v2(&self,group_id:i64,file_id:i64,valid_for:Duration)->Result<ApprovedRawStorageV2>{

        ensure!(group_id>0&&file_id>0,"invalid WPS raw storage target identity");
        let ticket=self.get(FreshCodecRead::DownloadTicket{group:group_id,file:file_id})?;
        let url=ticket.get("url").and_then(Value::as_str).context("WPS raw storage ticket URL absent")?;
        let host=seed_only_storage_host(url)?;
        let addrs:Vec< std::net::SocketAddr >=cloudsync_transfer_io::wait(tokio::net::lookup_host((host.as_str(),443u16)))
            .map_err(|_|anyhow!("WPS raw storage DNS resolution unavailable"))?
            .filter(|addr|addr.port()==443&&seed_only_public_address(addr.ip()))
            .take(32)
            .collect();
        ApprovedRawStorageV2::new(&host,addrs,valid_for)
    }
}

#[cfg(test)]
#[test]
fn fresh_codec_readonly_owner_fixed_saved_session_and_read_sequence()->Result<()>{
    use crate::config::Config;
    let mut config=Config::wps().with_option("wps_fresh_path_policy_readonly_v1","true")
        .with_cookie_env("CLOUDSYNC_UI_STORAGE_0123456789abcdef0123456789abcdef");
    let mut resolved=0;
    let owner=FreshCodecReadOnlyOwnerV2::from_config_saved_session_only(&config,|name|{
        assert_eq!(name,"CLOUDSYNC_UI_STORAGE_0123456789abcdef0123456789abcdef");resolved+=1;
        Ok("wps_sid=synthetic-readonly-fixture".into())
    })?;
    assert_eq!(resolved,1);assert!(owner.cookie.is_sensitive());
    config=config.with_option("drive_base","https://invalid.example");
    assert!(FreshCodecReadOnlyOwnerV2::from_config_saved_session_only(&config,|_|panic!("override must refuse before credential resolution")).is_err());
    let login=json!({"result":"ok","userid":9,"companyid":0,"is_company_account":false});
    let folder=json!({"result":"ok","fileinfo":{"id":6,"groupid":7,"parentid":0,"fver":3,"fname":"Root","ftype":"folder","deleted":false}});
    let empty=json!({"result":"ok","files":[],"next_offset":-1});
    let mut steps=Vec::new();
    let proof=observe_fresh_codec_readonly(7,6,|step|{
        steps.push(step);
        let (url,_)=step.fixed_request();
        assert!(url.starts_with("https://account.wps.cn/")||url.starts_with("https://drive.wps.cn/"));
        Ok(match step{FreshCodecRead::Login=>login.clone(),FreshCodecRead::FolderMetadata(_)=>folder.clone(),
            FreshCodecRead::EmptyList{..}=>empty.clone(),_=>unreachable!("unexpected readonly step")})
    })?;
    assert_eq!(steps,vec![FreshCodecRead::Login,FreshCodecRead::FolderMetadata(6),
        FreshCodecRead::EmptyList{group:7,folder:6},FreshCodecRead::FolderMetadata(6),FreshCodecRead::Login]);
    assert_eq!(proof.numeric_scope(),(7,6));
    let mut reads=0;
    assert!(observe_fresh_codec_readonly(7,6,|step|{
        reads+=1;
        Ok(match step{FreshCodecRead::Login if reads==5=>json!({"result":"ok","userid":10,"companyid":0,"is_company_account":false}),
            FreshCodecRead::Login=>login.clone(),FreshCodecRead::FolderMetadata(_)=>folder.clone(),FreshCodecRead::EmptyList{..}=>empty.clone(),
            _=>unreachable!("unexpected readonly step")})
    }).is_err());
    Ok(())
}

// First prospective issuer deliberately requires explicit canonical raw
// fields, not WpsFile serde defaults. Accept a single canonical metadata
// wrapper, but not conflicting wrappers or mixed identity aliases.
fn strict_fresh_codec_folder_body(raw: &Value, group: i64, folder: i64) -> Result<Value> {
    ensure!(group>0&&folder>0&&raw.get("result").is_none_or(|v|v.as_str()==Some("ok")),"unqualified fresh codec folder wrapper or scope");
    let wrapper=match (raw.get("fileinfo"),raw.get("data")) {
        (Some(one),None)=>one,
        (None,Some(data))=>{
            // This first exact issuer permits only a simple one-level
            // canonical body inside data; nested data.fileinfo has a second
            // identity envelope and is held until an explicit strict issuer
            // can normalize every layer without discarding evidence.
            ensure!(data.get("fileinfo").is_none()&&data.get("data").is_none()
                &&data.get("result").is_none_or(|v|v.as_str()==Some("ok")),
                "mixed nested fresh codec metadata envelope");
            data
        },
        (None,None)=>raw,
        _=>bail!("conflicting fresh codec folder wrappers"),
    };
    if !std::ptr::eq(raw,wrapper) {
        ensure!(!["id","groupid","parentid","fver","fname","ftype","deleted","Id","fileid","fileId",
            "FileId","file_id","groupId","GroupId","group_id","parentId","ParentId","parent_id",
            "version","Version","filetype","type","Type","name","Name","file_name","Deleted"]
            .iter().any(|key|raw.get(*key).is_some()), "mixed fresh codec envelope identity");
    }
    let object=wrapper.as_object().context("unqualified fresh codec folder body")?;
    ensure!(wrapper.get("result").is_none_or(|v|v.as_str()==Some("ok")),"mixed fresh codec body result");
    ensure!(!["fileinfo","data","Id","fileid","fileId","FileId","file_id",
        "groupId","GroupId","group_id","parentId","ParentId","parent_id",
        "version","Version","filetype","type","Type","name","Name","file_name","Deleted"]
        .iter().any(|key|object.contains_key(*key)), "mixed fresh codec folder aliases");
    let number=|key:&str|wrapper.get(key).and_then(Value::as_i64).context("missing exact fresh codec folder number");
    let id=number("id")?;let group_id=number("groupid")?;let parent_id=number("parentid")?;let version=number("fver")?;
    let name=wrapper.get("fname").and_then(Value::as_str).context("missing fresh codec folder name")?;
    ensure!(id==folder&&group_id==group&&parent_id>=0&&parent_id!=id&&version>=0&&!name.is_empty()
        &&wrapper.get("ftype").and_then(Value::as_str)==Some("folder")
        &&wrapper.get("deleted").and_then(Value::as_bool)==Some(false),"fresh codec folder exact identity unqualified");
    Ok(json!({"id":id,"groupid":group_id,"parentid":parent_id,"fver":version,"fname":name,"ftype":"folder","deleted":false}))
}

fn qualify_fresh_codec_empty_page(group:i64,folder:i64,raw:&Value)->Result<()> {
    ensure!(raw.get("next_offset").and_then(Value::as_i64)==Some(-1)
        &&raw.get("files").and_then(Value::as_array).is_some_and(|v|v.is_empty()),
        "fresh codec folder is populated or not a terminal empty page");
    let mut collector=StrictDirectoryCollector::new(group,folder)?;
    ensure!(collector.ingest(0,raw)?.is_none(),"fresh codec folder listing was not terminal");
    let actual=collector.finish()?;
    ensure!(actual.group_id==group&&actual.parent_id==folder&&actual.files.is_empty(),
        "fresh codec folder strict observation differs");
    Ok(())
}

#[cfg(test)]
#[test]
fn fresh_codec_folder_issuer_rejects_missing_alias_or_partial_evidence()->Result<()> {
    let raw=json!({"result":"ok","fileinfo":{"id":6,"groupid":7,"parentid":0,"fver":3,"fname":"Root","ftype":"folder","deleted":false}});
    let body=strict_fresh_codec_folder_body(&raw,7,6)?;
    assert_eq!(body["id"],json!(6));
    let mut missing=raw.clone();missing["fileinfo"].as_object_mut().unwrap().remove("deleted");
    assert!(strict_fresh_codec_folder_body(&missing,7,6).is_err());
    let mut alias=raw.clone();alias["fileinfo"]["groupId"]=json!(8);
    assert!(strict_fresh_codec_folder_body(&alias,7,6).is_err());
    let mut envelope=raw.clone();envelope["groupid"]=json!(8);
    assert!(strict_fresh_codec_folder_body(&envelope,7,6).is_err());
    assert!(strict_fresh_codec_folder_body(&json!({"data":{"groupid":8,"fileinfo":body.clone()}}),7,6).is_err());
    assert!(strict_fresh_codec_folder_body(&json!({"data":{"result":"failed","fileinfo":body.clone()}}),7,6).is_err());
    assert_eq!(strict_fresh_codec_folder_body(&json!({"data":body.clone()}),7,6)?,body);
    assert!(strict_fresh_codec_folder_body(&raw,7,8).is_err());
    qualify_fresh_codec_empty_page(7,6,&json!({"files":[],"next_offset":-1}))?;
    assert!(qualify_fresh_codec_empty_page(7,6,&json!({"files":[],"next_offset":1})).is_err());
    assert!(qualify_fresh_codec_empty_page(7,6,&json!({"files":[{}],"next_offset":-1})).is_err());
    Ok(())
}

struct StrictDirectoryCollector {
    group:i64,parent:i64,expected:i64,pages:usize,terminal:bool,failed:bool,
    ids:BTreeSet<i64>,files:Vec<WpsFile>,
}
impl StrictDirectoryCollector {
    fn new(group:i64,parent:i64)->Result<Self> {
        ensure!(group>0&&parent>=0,"invalid WPS observation scope");
        Ok(Self{group,parent,expected:0,pages:0,terminal:false,failed:false,ids:BTreeSet::new(),files:Vec::new()})
    }
    fn ingest(&mut self,offset:i64,raw:&Value)->Result<Option<i64>>{
        let result=self.ingest_inner(offset,raw);
        if result.is_err(){self.failed=true}
        result
    }
    fn ingest_inner(&mut self,offset:i64,raw:&Value)->Result<Option<i64>>{
        ensure!(!self.failed&&!self.terminal&&offset==self.expected&&self.pages<500,"unproven WPS observation page sequence");
        let next=raw.get("next_offset").and_then(json_i64).context("WPS observation missing terminal evidence")?;
        ensure!(next>=-1,"WPS observation invalid terminal marker");
        let files=raw.get("files").and_then(Value::as_array).context("WPS observation missing files array")?;
        ensure!(!files.is_empty()||next<0,"WPS observation empty nonterminal page");
        for value in files {
            // Do not infer missing group, parent, type, size, version or live
            // state from defaults in the general WpsFile representation.
            let group=value.get("groupid").and_then(json_i64).context("WPS observation missing group")?;
            let parent=value.get("parentid").and_then(json_i64).context("WPS observation missing parent")?;
            ensure!(group==self.group&&parent==self.parent,"WPS observation wrong directory scope");
            ensure!(value.get("deleted").and_then(Value::as_bool)==Some(false),"WPS observation unproven live state");
            let file=decode_provider_file(value.clone())?;
            ensure!(file.id>0&&!file.fname.is_empty()&&!file.deleted&&self.ids.insert(file.id),"WPS observation invalid or duplicate identity");
            ensure!(matches!(file.ftype.as_str(),"folder"|"file")&&value.get("fsize").and_then(json_i64).is_some()&&file.fsize>=0,"WPS observation unproven representation or stored size");
            ensure!(value.get("fver").and_then(json_i64).is_some()&&file.fver>=0&&(file.ftype=="folder"||file.fver>0),"WPS observation unproven version");
            self.files.push(file);
        }
        self.pages+=1;
        if next<0 {self.terminal=true;Ok(None)}
        else{
            ensure!(next>offset&&self.pages<500,"WPS observation nonadvancing or bounded partial listing");
            self.expected=next;Ok(Some(next))
        }
    }
    fn finish(self)->Result<StrictDirectoryObservation>{
        ensure!(!self.failed&&self.terminal,"WPS observation not terminal");
        Ok(StrictDirectoryObservation{group_id:self.group,parent_id:self.parent,files:self.files})
    }
}

// Documented FileInfo identity fields may be canonical decimal strings.
// Keep numeric JSON support and reject ambiguous/out-of-range encodings.
fn wps_identity_decimal(value:&Value)->Option<i64>{
    if let Some(n)=value.as_i64(){return (n>=0).then_some(n)}
    let raw=value.as_str()?;
    if raw.is_empty()||raw.len()>19||!raw.bytes().all(|b|b.is_ascii_digit())||(raw.len()>1&&raw.starts_with('0')){return None}
    raw.parse::<i64>().ok()
}
fn require_group_file(group:i64,file:i64)->Result<()>{
    ensure!(group>0&&file>0,"WPS network group/file identity unavailable");Ok(())
}
fn require_group_parent(group:i64,parent:i64)->Result<()>{
    ensure!(group>0&&parent>=0,"WPS network group/parent identity unavailable");Ok(())
}
fn require_upload_identity(group:i64,parent:i64,existing:Option<&WpsFile>)->Result<()>{
    require_group_parent(group,parent)?;
    if let Some(f)=existing{
        // Legacy absent fields are zero; only real file id must be positive.
        // Confirmation already requires positive provider object/version.
        ensure!(f.id>0&&f.groupid>=0&&f.parentid>=0&&f.fver>=0,"WPS network update identity unavailable");
    }
    Ok(())
}
// Public local signed integers were accepted in HEAD. Retain the later
// canonical nonnegative string extension for existing clients too; provider
// inputs use the separate strict decoder, never this public compatibility seam.
fn deserialize_public_wps_identity<'de,D:serde::Deserializer<'de>>(deserializer:D)->std::result::Result<i64,D::Error>{
    let value=Value::deserialize(deserializer)?;
    value.as_i64().or_else(||wps_identity_decimal(&value))
        .ok_or_else(||serde::de::Error::custom("invalid WPS identity number"))
}
fn deserialize_wps_identity<'de,D:serde::Deserializer<'de>>(deserializer:D)->std::result::Result<i64,D::Error>{
    let value=Value::deserialize(deserializer)?;
    wps_identity_decimal(&value).ok_or_else(||serde::de::Error::custom("invalid WPS identity number"))
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WpsFile {
    #[serde(default, alias = "fileid", deserialize_with="deserialize_public_wps_identity")]
    pub id: i64,
    #[serde(default, deserialize_with="deserialize_public_wps_identity")]
    pub groupid: i64,
    #[serde(default, deserialize_with="deserialize_public_wps_identity")]
    pub parentid: i64,
    #[serde(default)]
    pub fname: String,
    #[serde(default)]
    pub fsize: i64,
    #[serde(default)]
    pub ftype: String,
    #[serde(default)]
    pub ctime: i64,
    #[serde(default)]
    pub mtime: i64,
    #[serde(default, deserialize_with="deserialize_public_wps_identity")]
    pub fver: i64,
    #[serde(default)]
    pub fsha: String,
    #[serde(default)]
    pub deleted: bool,
}

// Provider input must keep the same nonnegative canonical identity syntax
// independently of public WpsFile's externally visible representation.
// Preserve current default/alias rules: caller-specific validation still
// decides when a zero is an allowed root/omitted field versus invalid object.
#[derive(Deserialize)]
#[serde(rename = "WpsFile")]
struct ProviderWpsFile {
    #[serde(default, alias = "fileid", deserialize_with="deserialize_wps_identity")]
    id:i64,
    #[serde(default, deserialize_with="deserialize_wps_identity")]
    groupid:i64,
    #[serde(default, deserialize_with="deserialize_wps_identity")]
    parentid:i64,
    #[serde(default)]
    fname:String,
    #[serde(default)]
    fsize:i64,
    #[serde(default)]
    ftype:String,
    #[serde(default)]
    ctime:i64,
    #[serde(default)]
    mtime:i64,
    #[serde(default, deserialize_with="deserialize_wps_identity")]
    fver:i64,
    #[serde(default)]
    fsha:String,
    #[serde(default)]
    deleted:bool,
}
impl From<ProviderWpsFile> for WpsFile {
    fn from(p:ProviderWpsFile)->Self{
        Self{id:p.id,groupid:p.groupid,parentid:p.parentid,fname:p.fname,
            fsize:p.fsize,ftype:p.ftype,ctime:p.ctime,mtime:p.mtime,fver:p.fver,
            fsha:p.fsha,deleted:p.deleted}
    }
}
fn decode_provider_file(value:Value)->serde_json::Result<WpsFile>{
    serde_json::from_value::<ProviderWpsFile>(value).map(WpsFile::from)
}
fn decode_provider_files(value:Value)->serde_json::Result<Vec<WpsFile>>{
    serde_json::from_value::<Vec<ProviderWpsFile>>(value)
        .map(|files|files.into_iter().map(WpsFile::from).collect())
}

/// Baseline identity and content attributes required to qualify a unique WPS
/// recycle-bin entry before submitting an original-object restore request.
///
/// Native `POST /api/v3/recycles/batch/recover` accepts only
/// `{"fileids":[...],"groupids":[...]}` without a version, parent, or content
/// hash CAS field. Callers must match every baseline field against a complete
/// terminal recycle scan before issuing a single-shot restore, and
/// independently read back live metadata afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WpsRecycleTarget {
    pub group_id: i64,
    pub file_id: i64,
    pub parent_id: i64,
    pub name: String,
    pub ftype: String,
    pub version: i64,
    pub size: i64,
    pub sha1: Option<String>,
}

/// The file/folder recover wire has no per-entry group component. Refuse
/// repeated numeric IDs across groups before the caller can make any request.
fn recycle_request_file_ids(items: &[(i64, i64)]) -> Result<(Vec<i64>, BTreeSet<i64>)> {
    ensure!(!items.is_empty(), "WPS recycle recovery items must not be empty");
    let mut file_ids = Vec::with_capacity(items.len());
    let mut seen_pairs = BTreeSet::new();
    let mut allowed_file_ids = BTreeSet::new();
    for &(group_id, file_id) in items {
        ensure!(group_id > 0 && file_id > 0, "WPS recycle recovery requires positive (group_id, file_id)");
        ensure!(
            seen_pairs.insert((group_id, file_id)),
            "duplicate (group_id, file_id) pair in WPS recycle recovery request: {group_id}/{file_id}"
        );
        ensure!(
            allowed_file_ids.insert(file_id),
            "duplicate numeric file_id in WPS recycle recovery request: {file_id}; fileids wire cannot distinguish groups"
        );
        file_ids.push(file_id);
    }
    Ok((file_ids, allowed_file_ids))
}
fn canonical_recycle_ftype(raw: &str) -> &str {
    if raw.eq_ignore_ascii_case("file") || raw.eq_ignore_ascii_case("delfile") {
        "file"
    } else if raw.eq_ignore_ascii_case("folder") || raw.eq_ignore_ascii_case("delfolder") {
        "folder"
    } else {
        raw
    }
}

impl WpsRecycleTarget {
    pub fn new(
        group_id: i64,
        file_id: i64,
        parent_id: i64,
        name: impl Into<String>,
        ftype: impl Into<String>,
        version: i64,
        size: i64,
        sha1: Option<String>,
    ) -> Result<Self> {
        let target = Self {
            group_id,
            file_id,
            parent_id,
            name: name.into(),
            ftype: ftype.into(),
            version,
            size,
            sha1,
        };
        target.validate()?;
        Ok(target)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.group_id > 0, "WPS recycle target group_id must be positive");
        ensure!(self.file_id > 0, "WPS recycle target file_id must be positive");
        ensure!(self.parent_id >= 0, "WPS recycle target parent_id must be >= 0");
        ensure!(!self.name.is_empty(), "WPS recycle target name must not be empty");
        ensure!(!self.ftype.is_empty(), "WPS recycle target ftype must not be empty");
        ensure!(self.size >= 0, "WPS recycle target size must be >= 0");
        let is_file = canonical_recycle_ftype(&self.ftype) == "file";
        if is_file {
            ensure!(self.version > 0, "WPS recycle file target version must be positive");
        } else {
            ensure!(self.version >= 0, "WPS recycle target version must be >= 0");
        }
        match &self.sha1 {
            Some(sha) if !sha.is_empty() => {
                ensure!(
                    sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()),
                    "WPS recycle target sha1 must be 40 hexadecimal characters"
                );
            }
            _ if is_file => bail!("WPS recycle file target requires a 40-character hexadecimal sha1"),
            _ => {}
        }
        Ok(())
    }
}

/// One recycle-bin entry observed from `GET /api/v5/recycles`, retaining the
/// full raw JSON object alongside normalized identity, expiry, and duplicate flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WpsRecycleEntry {
    pub page_index: usize,
    pub entry_index: usize,
    pub record_id: Option<String>,
    pub group_id: Option<i64>,
    pub file_id: Option<i64>,
    pub parent_id: Option<i64>,
    pub name: Option<String>,
    pub ftype: Option<String>,
    pub version: Option<i64>,
    pub size: Option<i64>,
    pub sha1: Option<String>,
    pub ctime: Option<i64>,
    pub mtime: Option<i64>,
    pub deleted_at: Option<i64>,
    pub remaining_days: Option<i64>,
    pub expire_time: Option<i64>,
    pub deleted: Option<bool>,
    pub expired: bool,
    pub duplicate: bool,
    pub raw: Value,
}

impl WpsRecycleEntry {
    pub fn has_object_identity(&self) -> bool {
        self.group_id.is_some_and(|g| g > 0) && self.file_id.is_some_and(|f| f > 0)
    }
}

/// Complete multi-page observation of `GET /api/v5/recycles`.
///
/// A recycle listing observation does not prove server-side conditional restore.
/// Qualify a unique non-expired candidate via [`Self::find_unique_recoverable`],
/// issue at most one non-replaying [`WpsClient::recover_recycle_entry_once`],
/// and independently verify live metadata and parent listing afterwards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WpsRecycleScan {
    pub corp_id: Option<i64>,
    pub page_size: u32,
    pub expire: Option<i64>,
    pub terminal: bool,
    pub pages: Vec<Value>,
    pub entries: Vec<WpsRecycleEntry>,
    pub active_entries: Vec<WpsRecycleEntry>,
    pub expired_entries: Vec<WpsRecycleEntry>,
    pub duplicate_entries: Vec<WpsRecycleEntry>,
}

impl WpsRecycleScan {
    /// Count non-expired entries sharing `(group_id, parent_id, name)`.
    pub fn same_path_candidate_count(&self, group_id: i64, parent_id: i64, name: &str) -> usize {
        self.entries
            .iter()
            .filter(|e| {
                !e.expired
                    && e.group_id == Some(group_id)
                    && e.parent_id == Some(parent_id)
                    && e.name.as_deref() == Some(name)
            })
            .count()
    }

    /// Qualify exactly one non-expired, non-duplicate recycle entry matching
    /// every baseline identity and content attribute of `target`.
    pub fn find_unique_recoverable(&self, target: &WpsRecycleTarget) -> Result<&WpsRecycleEntry> {
        target.validate()?;
        ensure!(self.terminal, "WPS recycle scan did not reach a terminal page");
        let same_id: Vec<&WpsRecycleEntry> = self
            .entries
            .iter()
            .filter(|e| e.group_id == Some(target.group_id) && e.file_id == Some(target.file_id))
            .collect();
        ensure!(
            !same_id.is_empty(),
            "WPS recycle target ({}/{}) was not found",
            target.group_id,
            target.file_id
        );
        ensure!(
            same_id.len() == 1 && !same_id[0].duplicate,
            "WPS recycle target ({}/{}) has ambiguous duplicate recycle entries",
            target.group_id,
            target.file_id
        );
        let candidate = same_id[0];
        ensure!(
            !candidate.expired,
            "WPS recycle target ({}/{}) is expired",
            target.group_id,
            target.file_id
        );
        ensure!(
            candidate.deleted != Some(false),
            "WPS recycle target ({}/{}) explicitly reports deleted=false",
            target.group_id,
            target.file_id
        );
        let expected_kind = canonical_recycle_ftype(&target.ftype);
        let version_matches = candidate.version == Some(target.version)
            || (expected_kind == "folder" && target.version == 0 && candidate.version == Some(1));
        ensure!(
            candidate.parent_id == Some(target.parent_id)
                && candidate.name.as_deref() == Some(target.name.as_str())
                && candidate
                    .ftype
                    .as_deref()
                    .is_some_and(|t| canonical_recycle_ftype(t).eq_ignore_ascii_case(expected_kind))
                && version_matches
                && candidate.size == Some(target.size),
            "WPS recycle entry attributes do not match expected original object ({}/{})",
            target.group_id,
            target.file_id
        );
        if let Some(expected_sha) = target.sha1.as_deref().filter(|s| !s.is_empty()) {
            ensure!(
                candidate.sha1.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(expected_sha)),
                "WPS recycle entry SHA-1 does not match expected original object ({}/{})",
                target.group_id,
                target.file_id
            );
        }
        Ok(candidate)
    }
}

/// Entry returned by the native WPS file-history API. The `id` field is the
/// history revision identifier used by detail/download/recover calls (the
/// current version is represented by id 0), while `fileid` is the file's
/// stable object id. Older version entries carry a non-zero history id.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WpsHistoryEntry {
    #[serde(default, alias = "Id")]
    pub id: i64,
    #[serde(default, alias = "FileId")]
    pub fileid: i64,
    #[serde(default, alias = "GroupId")]
    pub groupid: i64,
    #[serde(default, alias = "ParentId")]
    pub parentid: i64,
    #[serde(default, alias = "Name")]
    pub fname: String,
    #[serde(default, alias = "Size")]
    pub fsize: i64,
    #[serde(default, alias = "MTime")]
    pub mtime: i64,
    #[serde(default, alias = "CTime")]
    pub ctime: i64,
    #[serde(default, alias = "Version")]
    pub fver: i64,
    #[serde(default, alias = "HexSha1")]
    pub fsha: String,
    #[serde(default)]
    pub devicename: String,
    #[serde(default)]
    pub reason: i64,
    #[serde(default)]
    pub deleted: bool,
}

impl WpsFile {
    pub fn is_folder(&self) -> bool {
        self.ftype.eq_ignore_ascii_case("folder")
    }
}

// The metadata endpoint uses several field spellings also supported by
// our Java SDK. Normalize only known spellings; contradictory identity
// or type evidence must never be used to select a synchronization root.
/// Strict readback metadata; absence is explicit, never a request default.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct CommitMetadataObservation{
    pub file_id:i64,pub version:i64,pub group_id:i64,pub parent_id:Option<i64>,
    pub name:Option<String>,pub size:Option<u64>,pub sha1:Option<String>,pub mtime:Option<i64>,
    pub kind:Option<String>,pub deleted:Option<bool>,
}
/// The authenticated metadata endpoint returned a positive but different
/// version than the upload receipt. This is a contradiction, not missing
/// listing evidence or permission to retry the write.
#[derive(Debug)]
pub struct CommitMetadataVersionMismatch;
impl std::fmt::Display for CommitMetadataVersionMismatch{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str("WPS committed metadata version differs from upload receipt")
    }
}
impl std::error::Error for CommitMetadataVersionMismatch{}
#[derive(Debug)]
pub struct CommitReadback{
    pub metadata:CommitMetadataObservation,pub download:Download,
}
/// Caller chooses finite object budget and independently measures the held
/// private staging volume. This is not an SDK-wide object-size limit.
#[derive(Debug,Clone,Copy)]
pub struct CommitReadbackBudget{
    pub owner_max_bytes:u64,pub owner_available_bytes:u64,pub owner_reserve_bytes:u64,pub timeout:Duration,
}
impl CommitReadbackBudget{
    fn deadline(self,size:u64)->Result<Instant>{
        let usable=self.owner_available_bytes.checked_sub(self.owner_reserve_bytes).context("WPS readback disk reserve unavailable")?;
        ensure!(self.owner_max_bytes>0&&self.owner_max_bytes!=u64::MAX&&size<=self.owner_max_bytes&&size<=usable&&
            !self.timeout.is_zero()&&self.timeout<=Duration::from_secs(86400),"WPS readback owner budget unavailable");
        Instant::now().checked_add(self.timeout).context("WPS readback deadline unavailable")
    }
}
fn commit_readback_remaining(deadline:Instant)->Result<Duration>{
    let remaining=deadline.checked_duration_since(Instant::now()).context("WPS readback deadline expired")?;
    ensure!(!remaining.is_zero(),"WPS readback deadline expired");Ok(remaining)
}
fn commit_metadata_field<'a>(body:&'a Value,keys:&[&str])->Result<Option<&'a Value>>{
    let mut found=None;
    for key in keys{
        if let Some(value)=body.get(*key){
            ensure!(found.is_none()&&!value.is_null(),"ambiguous or null WPS metadata field");
            found=Some(value);
        }
    }
    Ok(found)
}
fn commit_metadata_has_identity(body:&Value)->bool{
    ["id","Id","fileid","fileId","FileId","file_id","groupid","groupId","GroupId","group_id",
     "parentid","parentId","ParentId","parent_id","fver","version","Version"].iter().any(|k|body.get(*k).is_some())
}
fn decode_commit_metadata_exact(value:&Value,group:i64,file:i64)->Result<CommitMetadataObservation>{
    ensure!(group>0&&file>0,"invalid WPS metadata scope");
    let direct=value.get("fileinfo");let data=value.get("data");
    ensure!(direct.is_none()||data.is_none(),"ambiguous WPS metadata wrapper");
    if direct.is_some()||data.is_some(){ensure!(!commit_metadata_has_identity(value),"ambiguous WPS metadata identity wrapper");}
    let body=if let Some(v)=direct{v}else if let Some(v)=data{
        if let Some(inner)=v.get("fileinfo"){ensure!(!commit_metadata_has_identity(v),"ambiguous WPS metadata data wrapper");inner}else{v}
    }else{value};
    ensure!(body.is_object(),"invalid WPS metadata object");
    let num=|keys:&[&str]|->Result<Option<i64>>{commit_metadata_field(body,keys)?.map(|v|wps_identity_decimal(v).context("invalid WPS metadata identity")).transpose()};
    let text=|keys:&[&str]|->Result<Option<String>>{commit_metadata_field(body,keys)?.map(|v|v.as_str().map(str::to_owned).context("invalid WPS metadata text")).transpose()};
    let file_id=num(&["id","Id","fileid","fileId","FileId","file_id"])?.context("WPS metadata file identity absent")?;
    let version=num(&["fver","version","Version"])?.context("WPS metadata version absent")?;
    let group_id=num(&["groupid","groupId","GroupId","group_id"])?.context("WPS metadata group absent")?;
    ensure!(file_id==file&&version>0&&group_id==group,"WPS metadata scope or version differs");
    let size=commit_metadata_field(body,&["fsize","size","Size"])?.map(|v|wps_identity_decimal(v).and_then(|n|u64::try_from(n).ok()).context("invalid WPS metadata size")).transpose()?;
    let deleted=commit_metadata_field(body,&["deleted","Deleted"])?.map(|v|v.as_bool().context("invalid WPS metadata live state")).transpose()?;
    Ok(CommitMetadataObservation{file_id,version,group_id,parent_id:num(&["parentid","parentId","ParentId","parent_id"])?,
        name:text(&["fname","name","Name","file_name"])?,
        size,sha1:text(&["fsha","sha1","hex_sha1","HexSha1","file_sha1"])?,
        mtime:num(&["mtime","MTime","modified_at"])?,
        kind:text(&["ftype","filetype","type","Type"])?.map(|v|v.trim().to_ascii_lowercase()),deleted})
}
// V5 file metadata can be partial even when deleted=false is explicit.
// Only a complete parent listing can supply missing fields. A sharefile must
// independently appear as an ordinary file in that exact directory.
fn needs_commit_listing(meta:&CommitMetadataObservation)->bool {
    meta.deleted!=Some(true) && (meta.deleted.is_none() || meta.parent_id.is_none() ||
        meta.name.is_none() || meta.size.is_none() || meta.mtime.is_none() ||
        matches!(meta.kind.as_deref(),None|Some("sharefile")))
}
fn corroborate_commit_live(meta:&mut CommitMetadataObservation, listing:&StrictDirectoryObservation)->Result<()> {
    let is_sha1=|v:&str|v.len()==40 && v.bytes().all(|b|b.is_ascii_hexdigit());
    let row=listing.files.iter().find(|r|r.id==meta.file_id)
        .context("WPS committed item missing from live listing")?;
    let size=u64::try_from(row.fsize).context("WPS committed item size invalid")?;
    ensure!(needs_commit_listing(meta) && listing.group_id==meta.group_id &&
        listing.parent_id==row.parentid && meta.parent_id.is_none_or(|p|p==row.parentid) &&
        listing.files.iter().filter(|r|r.id==meta.file_id || r.fname==row.fname).count()==1 &&
        !row.deleted && row.fver==meta.version && row.groupid==meta.group_id &&
        !row.fname.is_empty() && meta.name.as_ref().is_none_or(|n|n==&row.fname) &&
        row.ftype=="file" && matches!(meta.kind.as_deref(),None|Some("file"|"sharefile")) &&
        meta.size.is_none_or(|s|s==size) && (meta.mtime.is_some() || row.mtime>0),
        "WPS committed item live listing differs");
    let meta_sha=meta.sha1.as_deref().unwrap_or("");
    let row_sha=row.fsha.as_str();
    if !meta_sha.is_empty(){
        ensure!(is_sha1(meta_sha),"WPS committed item live listing differs");
        if !row_sha.is_empty(){
            ensure!(is_sha1(row_sha)&&row_sha.eq_ignore_ascii_case(meta_sha),"WPS committed item live listing differs");
        }
    }else if !row_sha.is_empty(){
        ensure!(is_sha1(row_sha),"WPS committed item live listing differs");
        meta.sha1=Some(row_sha.to_owned());
    }
    meta.parent_id=Some(row.parentid);
    meta.name=Some(row.fname.clone());
    meta.size=Some(size);
    meta.kind=Some(row.ftype.clone());
    meta.mtime.get_or_insert(row.mtime);
    meta.deleted=Some(false);
    Ok(())
}
fn commit_metadata_sha1_compatible(provider:Option<&str>,local:&str)->bool{
    provider.is_none_or(|value|value.is_empty()||value.eq_ignore_ascii_case(local))
}
fn commit_metadata_readback_size(meta:&CommitMetadataObservation)->Result<u64>{
    let size=meta.size.context("WPS readback stored size absent")?;
    ensure!(meta.file_id>0&&meta.version>0&&meta.group_id>0&&meta.parent_id.is_some_and(|p|p>=0)&&
        meta.name.as_ref().is_some_and(|n|!n.is_empty())&&meta.kind.as_deref()==Some("file")&&meta.deleted==Some(false)&&meta.mtime.is_some()&&
        meta.sha1.as_ref().is_none_or(|s|s.is_empty()||(s.len()==40&&s.bytes().all(|b|b.is_ascii_hexdigit())))&&size<=i64::MAX as u64,
        "WPS bounded readback metadata incomplete");
    Ok(size)
}
// Scratch allocation policy only. Unknown/invalid advertised lengths use the
// historical 1 MiB size. Keep a modest floor for short or inconsistent
// responses and one byte for exact-length EOF/extra-byte checks.
// This describes requested buffer bytes, not allocator capacity or RSS.
fn download_scratch_len(expected:Option<u64>)->usize{
    const MIN:u64=8*1024;
    const MAX:u64=1024*1024;
    expected.map_or(MAX,|n|n.saturating_add(1).clamp(MIN,MAX)) as usize
}
// Tag only errors from the local staging writer, not response reads. A broken
// local destination cannot be repaired by downloading the same bytes again.
#[derive(Debug)]
struct LocalDownloadWriteFailure;
impl std::fmt::Display for LocalDownloadWriteFailure {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        f.write_str("write WPS download staging file failed")
    }
}
fn write_download_chunk(mut writer:impl Write,bytes:&[u8])->Result<()> {
    writer.write_all(bytes).context(LocalDownloadWriteFailure)
}
fn ordinary_download_retry_error(error:anyhow::Error)->Result<anyhow::Error> {
    if error.is::<LocalDownloadWriteFailure>() { return Err(error); }
    Ok(error.context("WPS download was truncated or interrupted"))
}
enum CompleteDownloadAttemptError{
    Retry(anyhow::Error),
    Terminal(anyhow::Error),
}
struct CompleteDownloadReader<'a,R>{
    input:R,cap:Option<u64>,total:u64,sha1:protocol_digest::Sha1,blake:blake3::Hasher,
    progress:Option<&'a TransferProgress>,display:Option<u64>,last:Instant,eof:bool,failed:bool,
}
impl<'a,R> CompleteDownloadReader<'a,R>{
    fn new(input:R,cap:Option<u64>,progress:Option<&'a TransferProgress>,display:Option<u64>)->Self{
        // The time the first report takes counts towards the next one.
        let last=Instant::now();
        if let (Some(cb),Some(total))=(progress,display){cb(0,total);}
        Self{input,cap,total:0,sha1:protocol_digest::Sha1::new(),blake:blake3::Hasher::new(),progress,display,last,eof:false,failed:false}
    }
    fn should_retry(&self)->bool{self.failed||self.eof&&self.cap.is_some_and(|n|n!=self.total)}
}
impl<R:Read> Read for CompleteDownloadReader<'_,R>{
    fn read(&mut self,b:&mut[u8])->std::io::Result<usize>{
        if b.is_empty(){return Ok(0)}if self.failed{return Err(std::io::Error::other("download reader already failed"))}if self.eof{return Ok(0)}
        let limit=self.cap.map(|n|n.saturating_sub(self.total).saturating_add(1)).unwrap_or(u64::MAX).min(b.len() as u64) as usize;
        match self.input.read(&mut b[..limit]){
            Ok(0)=>{self.eof=true;Ok(0)}
            Ok(n)=>{
                let Some(next)=self.total.checked_add(n as u64) else{self.failed=true;return Err(std::io::Error::other("download extent overflow"))};
                if self.cap.is_some_and(|max|next>max){self.failed=true;return Err(std::io::Error::other("download exceeds complete response extent"))}
                self.sha1.update(&b[..n]);self.blake.update(&b[..n]);self.total=next;
                if let (Some(cb),Some(total))=(self.progress,self.display){
                    if self.total>=total||self.last.elapsed()>=Duration::from_millis(250){cb(self.total.min(total),total);self.last=Instant::now();}
                }
                Ok(n)
            }
            Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>Err(e),
            Err(e)=>{self.failed=true;Err(e)}
        }
    }
}
struct CompleteDownloadWriter<W>{
    output:W,total:u64,blake:blake3::Hasher,sha1:Option<protocol_digest::Sha1>,failed:bool,max:Option<u64>,
}
impl<W> CompleteDownloadWriter<W>{
    fn new(output:W,legacy_logical_sha1:bool)->Self{Self{output,total:0,blake:blake3::Hasher::new(),
        sha1:legacy_logical_sha1.then(protocol_digest::Sha1::new),failed:false,max:None}}
}
impl<W:Write> Write for CompleteDownloadWriter<W>{
    fn write(&mut self,b:&[u8])->std::io::Result<usize>{
        if self.max.is_some_and(|cap|b.len() as u64>cap.saturating_sub(self.total)){
            self.failed=true;return Err(std::io::Error::other("owned final download exceeds admitted logical capacity"))
        }
        match self.output.write(b){
            Ok(n) if n<=b.len()=>{self.total=self.total.checked_add(n as u64).ok_or_else(||std::io::Error::other("download output overflow"))?;
                self.blake.update(&b[..n]);if let Some(sha)=&mut self.sha1{sha.update(&b[..n]);}Ok(n)}
            Ok(_)=>{self.failed=true;Err(std::io::Error::other("invalid download write count"))}
            Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>Err(e),
            Err(e)=>{self.failed=true;Err(e)}
        }
    }
    fn flush(&mut self)->std::io::Result<()>{self.output.flush().map_err(|e|{self.failed=true;e})}
}
/// Full SDK downloads have no caller-provided logical extent. Bound both wire
/// and expanded streams using the same supported large-source envelope as
/// predeclared upload proof. Only the one unpublished logical destination
/// consumes disk; no pre-decrypt or compressed wire file is produced.
fn complete_download_budget()->BoundedDecodeBudget{
    const CAP:u64=16*1024*1024*1024*1024;
    BoundedDecodeBudget{max_cipher_bytes:CAP,max_decoded_bytes:CAP,max_intermediate_bytes:CAP,max_peak_bytes:2*CAP,max_zstd_window_log:27}
}
fn decode_complete_download<R:Read,W:Write>(mut reader:R,stored_len:Option<u64>,output:W,
    relative_path:Option<&str>,recorded_codec:Option<&str>,legacy:Option<&TransformV2>,policy:Option<&TransformPolicyV2>,
)->Result<(u64,&'static str)>{
    let budget=complete_download_budget();
    if let Some(policy)=policy{return policy.decode_auto_stream_bounded(relative_path,recorded_codec,reader,stored_len,output,budget)}
    // Preserve the original legacy distinction: self-describing envelopes
    // are always decoded, even with recorded plain/current transforms off.
    let mut head=[0u8;crate::transform::CRYPT_HEADER_SIZE];let mut len=0;
    while len<head.len(){match reader.read(&mut head[len..]){
        Ok(0)=>break,Ok(n)=>len+=n,Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,Err(e)=>return Err(e.into()),
    }}
    let is_self_describing=head[..len].starts_with(crate::transform::CRYPT_MAGIC)||head[..len].starts_with(crate::transform::CS_COMP_MAGIC);
    let replay=std::io::Cursor::new(&head[..len]).chain(reader);
    let crypt=if let Some(tx)=legacy.filter(|t|t.config().encrypt){Some(crate::transform::RcloneCrypt::new(&tx.config().crypt_password,tx.config().crypt_password2.as_deref())?)}else{None};
    if is_self_describing{
        return crate::transform::decode_self_describing_stream_bounded(replay,stored_len,output,crypt.as_ref(),None,budget)
    }
    if recorded_codec==Some("plain"){
        return crate::transform::decode_self_describing_stream_bounded(replay,stored_len,output,None,None,budget)
    }
    let Some(legacy)=legacy else{
        if let Some(codec)=recorded_codec.filter(|c|*c!="plain"&&*c!="auto"){bail!("requires transform codec {codec:?}, which is not configured")}
        return crate::transform::decode_self_describing_stream_bounded(replay,stored_len,output,None,None,budget)
    };
    let eff=TransformEffectiveV2{encrypt:legacy.config().encrypt,compress:legacy.config().compress};
    // Legacy configured codec is strict here, unlike adaptive policy
    // detection: never turn missing required crypt/gzip into plaintext.
    let result=crate::transform::decode_self_describing_stream_bounded(replay,stored_len,output,crypt.as_ref(),Some(eff),budget)?;
    ensure!(result.1==eff.codec_tag(),"legacy transform codec mismatch: expected {}, got {}",eff.codec_tag(),result.1);
    Ok(result)
}
fn consume_decoded_download<R:Read,W:Write>(response:R,output:W,expected_len:Option<u64>,display_total:Option<u64>,
    progress:Option<&TransferProgress>,logical_cap:Option<u64>,
    decode:impl FnOnce(&mut CompleteDownloadReader<'_,R>,&mut CompleteDownloadWriter<W>)->Result<(u64,&'static str)>,
)->std::result::Result<OwnedDownloadReceipt,CompleteDownloadAttemptError>{
    consume_decoded_download_mode(response,output,expected_len,display_total,progress,logical_cap,true,decode)?
        .into_legacy().map_err(CompleteDownloadAttemptError::Terminal)
}
fn consume_decoded_download_mode<R:Read,W:Write>(response:R,output:W,expected_len:Option<u64>,display_total:Option<u64>,
    progress:Option<&TransferProgress>,logical_cap:Option<u64>,legacy_logical_sha1:bool,
    decode:impl FnOnce(&mut CompleteDownloadReader<'_,R>,&mut CompleteDownloadWriter<W>)->Result<(u64,&'static str)>,
)->std::result::Result<DecodedDownloadReceipt,CompleteDownloadAttemptError>{
    use CompleteDownloadAttemptError::{Retry,Terminal};
    let mut input=CompleteDownloadReader::new(response,expected_len,progress,display_total);
    let mut writer=CompleteDownloadWriter::new(output,legacy_logical_sha1);writer.max=logical_cap;
    let (size,codec)=match decode(&mut input,&mut writer){
        Ok(v)=>v,
        Err(e) if writer.failed=>return Err(Terminal(e.context(LocalDownloadWriteFailure))),
        Err(e) if input.should_retry()=>return Err(Retry(e.context("WPS download was truncated or interrupted"))),
        Err(e)=>return Err(Terminal(e)),
    };
    if !input.eof||input.failed||expected_len.is_some_and(|n|n!=input.total){
        return Err(Retry(anyhow!("WPS complete download EOF or extent differs")))
    }
    if writer.total!=size{return Err(Terminal(anyhow!("WPS decoded output extent differs")))}
    writer.flush().map_err(|e|Terminal(anyhow!(e).context(LocalDownloadWriteFailure)))?;
    Ok(DecodedDownloadReceipt{b3:OwnedB3DownloadReceipt{size,codec,hash:writer.blake.finalize().to_hex().to_string(),
        stored_size:input.total,stored_sha1:hex(&input.sha1.finalize()),stored_blake3:input.blake.finalize().to_hex().to_string()},
        legacy_logical_sha1:writer.sha1.map(|h|hex(&h.finalize()))})
}
fn consume_complete_download_body<R:Read>(response:R,expected_len:Option<u64>,display_total:Option<u64>,
    work:&Path,progress:Option<&TransferProgress>,decode:impl FnOnce(&mut CompleteDownloadReader<'_,R>,&mut CompleteDownloadWriter<payload::Writer>)->Result<(u64,&'static str)>,
)->std::result::Result<(Download,&'static str),CompleteDownloadAttemptError>{
    let (tmp,receipt)=consume_complete_download_body_mode(response,expected_len,display_total,work,progress,true,decode)?;
    let r=receipt.into_legacy().map_err(CompleteDownloadAttemptError::Terminal)?;
    Ok((Download{file:tmp,size:r.size,hash:r.hash,sha1:r.sha1,stored_size:r.stored_size,stored_sha1:r.stored_sha1},r.codec))
}
fn consume_complete_download_b3_body<R:Read>(response:R,expected_len:Option<u64>,display_total:Option<u64>,
    work:&Path,progress:Option<&TransferProgress>,decode:impl FnOnce(&mut CompleteDownloadReader<'_,R>,&mut CompleteDownloadWriter<payload::Writer>)->Result<(u64,&'static str)>,
)->std::result::Result<(B3Download,&'static str),CompleteDownloadAttemptError>{
    let (tmp,receipt)=consume_complete_download_body_mode(response,expected_len,display_total,work,progress,false,decode)?;
    let r=receipt.into_b3().map_err(CompleteDownloadAttemptError::Terminal)?;
    Ok((B3Download{file:tmp,size:r.size,hash:r.hash,stored_size:r.stored_size,stored_sha1:r.stored_sha1},r.codec))
}
fn consume_complete_download_body_mode<R:Read>(response:R,expected_len:Option<u64>,display_total:Option<u64>,
    work:&Path,progress:Option<&TransferProgress>,legacy_logical_sha1:bool,
    decode:impl FnOnce(&mut CompleteDownloadReader<'_,R>,&mut CompleteDownloadWriter<payload::Writer>)->Result<(u64,&'static str)>,
)->std::result::Result<(tempfile::NamedTempFile,DecodedDownloadReceipt),CompleteDownloadAttemptError>{
    use CompleteDownloadAttemptError::Terminal;
    let mut tmp=tempfile::NamedTempFile::new_in(work).map_err(|e|Terminal(e.into()))?;
    let receipt=consume_decoded_download_mode(response,payload::Writer::new(tmp.as_file(),0).map_err(|e|Terminal(e.into()))?,
        expected_len,display_total,progress,None,legacy_logical_sha1,decode)?;
    tmp.flush().map_err(|e|Terminal(e.into()))?;tmp.as_file().sync_all().map_err(|e|Terminal(e.into()))?;
    if receipt.b3.codec!="plain"{
        verify_logical_download_readback(payload::Reader::new(tmp.as_file(),0).map_err(|e|Terminal(e.into()))?,&receipt).map_err(Terminal)?;
    }
    Ok((tmp,receipt))
}
fn verify_logical_download_readback(mut reader:impl Read,receipt:&DecodedDownloadReceipt)->Result<()>{
    let mut h=blake3::Hasher::new();let mut sha=receipt.legacy_logical_sha1.is_some().then(protocol_digest::Sha1::new);
    let mut remaining=receipt.b3.size;let mut buf=[0u8;65536];
    while remaining>0{
        let cap=remaining.min(buf.len() as u64) as usize;
        let n=reader.read(&mut buf[..cap])?;
        ensure!(n!=0,"owned download physical stage truncated");
        remaining-=n as u64;h.update(&buf[..n]);if let Some(sha)=&mut sha{sha.update(&buf[..n]);}
    }
    let mut extra=[0u8;1];
    ensure!(reader.read(&mut extra)?==0&&h.finalize().to_hex().as_str()==receipt.b3.hash&&
        sha.map(|sha|hex(&sha.finalize()))==receipt.legacy_logical_sha1,"owned download physical stage readback differs");
    Ok(())
}
fn verify_owned_download_readback(stage:&impl OwnedFinalDownloadStage,receipt:&DecodedDownloadReceipt)->Result<()>{
    stage.verify_identity()?;
    verify_logical_download_readback(stage.readback()?,receipt)?;
    Ok(stage.verify_identity()?)
}
fn consume_complete_download_to_owner<R:Read,S:OwnedFinalDownloadStage>(
    response:R,expected_len:Option<u64>,display_total:Option<u64>,expected_sha1:Option<&str>,
    progress:Option<&TransferProgress>,stage:S,
    decode:impl for<'w> FnOnce(&mut CompleteDownloadReader<'_,R>,&mut CompleteDownloadWriter<Box<dyn Write+'w>>)->Result<(u64,&'static str)>,
)->std::result::Result<OwnedFinalDownload<S>,CompleteDownloadAttemptError>{
    consume_complete_download_to_owner_mode(response,expected_len,display_total,expected_sha1,progress,stage,true,decode)?
        .into_legacy().map_err(CompleteDownloadAttemptError::Terminal)
}
fn consume_complete_download_b3_to_owner<R:Read,S:OwnedFinalDownloadStage>(
    response:R,expected_len:Option<u64>,display_total:Option<u64>,expected_sha1:Option<&str>,
    progress:Option<&TransferProgress>,stage:S,
    decode:impl for<'w> FnOnce(&mut CompleteDownloadReader<'_,R>,&mut CompleteDownloadWriter<Box<dyn Write+'w>>)->Result<(u64,&'static str)>,
)->std::result::Result<OwnedB3FinalDownload<S>,CompleteDownloadAttemptError>{
    consume_complete_download_to_owner_mode(response,expected_len,display_total,expected_sha1,progress,stage,false,decode)?
        .into_b3().map_err(CompleteDownloadAttemptError::Terminal)
}
fn consume_complete_download_to_owner_mode<R:Read,S:OwnedFinalDownloadStage>(
    response:R,expected_len:Option<u64>,display_total:Option<u64>,expected_sha1:Option<&str>,
    progress:Option<&TransferProgress>,stage:S,legacy_logical_sha1:bool,
    decode:impl for<'w> FnOnce(&mut CompleteDownloadReader<'_,R>,&mut CompleteDownloadWriter<Box<dyn Write+'w>>)->Result<(u64,&'static str)>,
)->std::result::Result<OwnedDecodedDownload<S>,CompleteDownloadAttemptError>{
    use CompleteDownloadAttemptError::Terminal;
    let mut guard=OwnedFinalStageGuard::new(stage);
    let result=(||{
        let cap=guard.stage().max_logical_bytes();
        if cap==u64::MAX{return Err(Terminal(anyhow!("owned final download requires finite capacity")))}
        guard.stage().verify_identity().map_err(|e|Terminal(e.into()))?;
        let writer=guard.stage_mut().writer().map_err(|e|Terminal(e.into()))?;
        let receipt=consume_decoded_download_mode(response,writer,expected_len,display_total,progress,Some(cap),legacy_logical_sha1,decode)?;
        if expected_sha1.is_some_and(|sha|!sha.eq_ignore_ascii_case(&receipt.b3.stored_sha1)){
            return Err(Terminal(anyhow!("owned final download stored SHA-1 differs")))
        }
        guard.stage().sync().map_err(|e|Terminal(e.into()))?;
        verify_owned_download_readback(guard.stage(),&receipt).map_err(Terminal)?;
        Ok(receipt)
    })();
    match result{
        Ok(receipt)=>Ok(OwnedDecodedDownload{receipt,guard}),
        Err(error)=>{
            if let Err(e)=guard.stage().verify_identity(){
                return Err(Terminal(anyhow::Error::from(e).context("owned download stage identity uncertain; retain and no retry")))
            }
            if let Err(e)=guard.abort(){
                return Err(Terminal(anyhow::Error::from(e).context("owned download stage could not be safely discarded; no retry")))
            }
            Err(error)
        }
    }
}
fn read_commit_exact_bytes(reader:impl Read,output:impl Write,size:u64,expected_sha1:&str,expected_blake3:&str,deadline:Instant)->Result<(String,String)>{
    let (blake,sha)=hash_exact_version_bytes(reader,output,size,deadline)?;
    ensure!(sha.eq_ignore_ascii_case(expected_sha1)&&blake.eq_ignore_ascii_case(expected_blake3),"WPS readback exact content differs");
    Ok((blake,sha))
}
fn hash_exact_version_bytes(reader:impl Read,output:impl Write,size:u64,deadline:Instant)->Result<(String,String)>{
    let mut sha=protocol_digest::Sha1::new();
    let blake=hash_exact_version_b3_observed(reader,output,size,deadline,|bytes|sha.update(bytes))?;
    Ok((blake.to_hex().to_string(),hex(&sha.finalize())))
}
// Same byte count, EOF, deadline and output contract for both modes. SHA1 is
// supplied only by callers proving a real protocol checksum/positive receipt.
fn hash_exact_version_b3_observed(mut reader:impl Read,mut output:impl Write,size:u64,deadline:Instant,mut observe:impl FnMut(&[u8]))->Result<blake3::Hash>{
    ensure!(size<=i64::MAX as u64,"WPS readback size out of range");
    let mut remaining=size;let mut buffer=vec![0u8;download_scratch_len(Some(size))];let mut blake=blake3::Hasher::new();
    loop{
        commit_readback_remaining(deadline)?;
        let limit=remaining.saturating_add(1).min(buffer.len() as u64) as usize;
        let count=reader.read(&mut buffer[..limit]).map_err(|_|anyhow!("WPS readback stream unavailable"))?;
        commit_readback_remaining(deadline)?;
        if count==0{break}
        ensure!(count as u64<=remaining,"WPS readback exceeds exact size");
        blake.update(&buffer[..count]);observe(&buffer[..count]);
        output.write_all(&buffer[..count]).context("write private WPS readback staging")?;
        remaining-=count as u64;
    }
    ensure!(remaining==0,"WPS readback exact content differs");
    Ok(blake.finalize())
}
fn decode_wps_metadata(value: Value, requested_id: i64) -> Result<(WpsFile, bool)> {
    let direct = value.get("fileinfo").filter(|v| !v.is_null());
    let data = value.get("data").filter(|v| !v.is_null()).map(|v| v.get("fileinfo").unwrap_or(v));
    ensure!(direct.zip(data).is_none_or(|(one, other)| one == other), "conflicting WPS metadata wrappers");
    let body = direct.or(data).unwrap_or(&value);
    let mut fields = body.as_object().context("invalid WPS metadata object")?.clone();
    for (canonical, aliases) in [
        ("id", &["Id", "fileid", "fileId", "FileId", "file_id"][..]),
        ("groupid", &["groupId", "GroupId", "group_id"][..]),
        ("parentid", &["parentId", "ParentId", "parent_id"][..]),
        ("fsize", &["size", "Size"][..]),
        ("ctime", &["CTime", "created_at"][..]),
        ("mtime", &["MTime", "modified_at"][..]),
        ("fver", &["version", "Version"][..]),
    ] {
        let mut observed = None;
        for key in std::iter::once(canonical).chain(aliases.iter().copied()) {
            if let Some(value) = fields.remove(key).filter(|v| !v.is_null()) {
                let n=if matches!(canonical,"id"|"groupid"|"parentid"|"fver"){wps_identity_decimal(&value)}else{json_i64(&value)}.context("invalid WPS metadata number")?;
                ensure!(observed.is_none_or(|old| old == n), "conflicting WPS metadata numbers");
                observed = Some(n);
            }
        }
        if let Some(n) = observed {
            fields.insert(canonical.into(), json!(n));
        }
    }
    for (canonical, aliases) in [
        ("ftype", &["filetype", "type", "Type"][..]),
        ("fname", &["name", "Name", "file_name"][..]),
        ("fsha", &["sha1", "hex_sha1", "HexSha1", "file_sha1"][..]),
    ] {
        let mut observed: Option<String> = None;
        for key in std::iter::once(canonical).chain(aliases.iter().copied()) {
            if let Some(value) = fields.remove(key).filter(|v| !v.is_null()) {
                let s = value.as_str().context("invalid WPS metadata text")?;
                let s = if canonical == "ftype" { s.trim().to_ascii_lowercase() } else { s.to_owned() };
                if s.is_empty() { continue; }
                if observed.as_ref().is_some_and(|old| old != &s)&&canonical=="ftype"{
                    return Err(anyhow::anyhow!("conflicting WPS metadata text").context(FolderMetadataType::AliasConflict));
                }
                ensure!(observed.as_ref().is_none_or(|old| old == &s), "conflicting WPS metadata text");
                observed = Some(s);
            }
        }
        if let Some(s) = observed {
            fields.insert(canonical.into(), json!(s));
        }
    }
    if let Some(deleted) = fields.remove("Deleted") {
        ensure!(fields.get("deleted").is_none_or(|old| old == &deleted), "conflicting WPS metadata deletion status");
        fields.insert("deleted".into(), deleted);
    }
    let parent_known = fields.contains_key("parentid");
    let parsed=decode_provider_file(Value::Object(fields)).context("decode WPS file metadata")?;
    if requested_id<=0||parsed.id!=requested_id{return Err(FolderResolutionError::InvalidIdentity.into())}
    Ok((parsed, parent_known))
}

/// Closed, non-secret type evidence for diagnostics only. It must never
/// reinterpret an unrecognized or contradictory value as a folder.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum FolderMetadataType { File, Shortcut, OtherNonempty, Missing, AliasConflict }
impl FolderMetadataType {
    pub const fn key(self)->&'static str {match self{
        Self::File=>"file",Self::Shortcut=>"shortcut",Self::OtherNonempty=>"other-nonempty",
        Self::Missing=>"missing",Self::AliasConflict=>"alias-conflict",
    }}
}
impl std::fmt::Display for FolderMetadataType {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str(self.key())}
}
fn rejected_folder_type(value:&str)->FolderMetadataType {
    if value.eq_ignore_ascii_case("file"){FolderMetadataType::File}
    else if value.eq_ignore_ascii_case("shortcut"){FolderMetadataType::Shortcut}

    else{FolderMetadataType::OtherNonempty}
}
fn needs_parent_folder_confirmation(ftype:&str)->Option<FolderMetadataType> {
    if ftype.is_empty() {
        Some(FolderMetadataType::Missing)
    } else if ftype.eq_ignore_ascii_case("sharefolder") {
        // The wire distinction is private. Keep the existing public enum
        // and its diagnostic key stable for exhaustive downstream matches.
        Some(FolderMetadataType::OtherNonempty)
    } else {
        None
    }
}

/// Stable, non-secret classification for selected-folder startup diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderResolutionError {
    InvalidMetadata, InvalidIdentity, DifferentGroup, NotFolder, TypeUnconfirmed, ParentMissing,
}
impl std::fmt::Display for FolderResolutionError {
    fn fmt(&self, f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        f.write_str(match self {
            Self::InvalidMetadata=>"WPS metadata is invalid or inconsistent",
            Self::InvalidIdentity=>"WPS selected folder metadata is invalid",
            Self::DifferentGroup=>"WPS selected folder belongs to a different group",
            Self::NotFolder=>"WPS selection is not a folder",
            Self::TypeUnconfirmed=>"WPS selected folder could not be confirmed by its parent listing",
            Self::ParentMissing=>"WPS metadata omitted folder type and parent",
        })
    }
}
impl std::error::Error for FolderResolutionError {}

fn folder_metadata_group(file: &WpsFile, group_id: i64, file_id: i64) -> Result<i64> {
    if file_id<=0||file.id!=file_id||file.deleted{return Err(FolderResolutionError::InvalidIdentity.into())}
    let actual_group = if file.groupid != 0 { file.groupid } else { group_id };
    if actual_group<=0||(group_id!=0&&actual_group!=group_id){return Err(FolderResolutionError::DifferentGroup.into())}
    if !file.is_folder() && needs_parent_folder_confirmation(&file.ftype).is_none() {
        return Err(anyhow::Error::new(FolderResolutionError::NotFolder).context(rejected_folder_type(&file.ftype)));
    }
    Ok(actual_group)
}

fn folder_from_metadata(file: WpsFile, group_id: i64, file_id: i64, listed: Option<WpsFile>) -> Result<WpsSpace> {
    let actual_group = folder_metadata_group(&file, group_id, file_id)?;
    let name = if let Some(category) = needs_parent_folder_confirmation(&file.ftype) {
        let listed=listed.ok_or_else(||anyhow::Error::new(FolderResolutionError::TypeUnconfirmed).context(category))?;
        if !(listed.id==file_id
            && listed.groupid==actual_group
            && listed.parentid==file.parentid
            && !listed.deleted
            && listed.is_folder()
            // Preserve the old missing-type listing contract. A sharefolder
            // alias specifically requires corroborating the reported name.
            && (!file.ftype.eq_ignore_ascii_case("sharefolder") || file.fname.is_empty() || listed.fname == file.fname))
        {
            return Err(anyhow::Error::new(FolderResolutionError::TypeUnconfirmed).context(category));
        }
        listed.fname
    } else {
        file.fname
    };
    Ok(WpsSpace { kind: "folder".into(), group_id: actual_group, company_id: 0, name, root_folder_id: file_id })
}

#[derive(Debug)]
pub struct Download {
    /// Temporary file holding the logical (decrypted/decompressed) content.
    pub file: tempfile::NamedTempFile,
    /// Logical plaintext length (same as the stored object when transforms are off).
    pub size: u64,
    /// BLAKE3 of the logical plaintext.
    pub hash: String,
    /// SHA-1 of the logical plaintext.
    pub sha1: String,
    /// Size of the object actually stored in WPS (ciphertext when transforms are on).
    pub stored_size: u64,
    /// SHA-1 used by WPS for the stored object (ciphertext when transforms are on).
    pub stored_sha1: String,
}

/// Download with strong logical BLAKE3 only and the real WPS wire checksum.
#[derive(Debug)]
pub struct B3Download{
    pub file:tempfile::NamedTempFile,
    pub size:u64,pub hash:String,
    pub stored_size:u64,pub stored_sha1:String,
}

/// Result of an upload that may pass through the transparent transform
/// pipeline. [`Self::stored_size`] / [`Self::stored_sha1`] describe the stored-body
/// identity (ciphertext or compressed bytes when enabled); a returned provider
/// file is not independent proof of remote bytes. Reconcile remote metadata
/// before advancing a confirmed baseline.
#[derive(Debug)]
pub struct UploadOutcome {
    pub file: Option<WpsFile>,
    pub stored_size: u64,
    /// SHA-1 of the stored object; empty for ordinary plaintext mode.
    pub stored_sha1: String,
}

/// Extended observation for owners that need actual commit response evidence.
#[derive(Debug)]
pub struct ObservedUploadOutcome {
    pub file: Option<WpsFile>,
    /// Only fields explicitly returned by the commit response. This is a
    /// candidate identity, not verified remote bytes or a confirmed revision.
    pub commit_identity_hint: Option<CommitIdentityHint>,
    pub stored_size: u64,
    /// SHA-1 of the stored object; empty when transforms are off and the
    /// caller already knows the plaintext SHA-1 (avoids an extra hash pass).
    pub stored_sha1: String,
}

// A caller-visible outcome never manufactures remote confirmation. The
// stored digest is computed by the held-body path and selectively exposed to
// retain the historical ordinary plaintext API contract.
impl ObservedUploadOutcome{
    pub fn into_legacy(self)->UploadOutcome{
        UploadOutcome{file:self.file,stored_size:self.stored_size,stored_sha1:self.stored_sha1}
    }
}
fn upload_outcome_from_held_digest(file:Option<WpsFile>,hint:Option<CommitIdentityHint>,stored_size:u64,stored_sha1:String,expose:bool)->ObservedUploadOutcome{
    ObservedUploadOutcome{file,commit_identity_hint:hint,stored_size,stored_sha1:if expose{stored_sha1}else{String::new()}}
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct CommitIdentityHint{
    pub file_id:i64,pub version:i64,pub group_id:Option<i64>,pub parent_id:Option<i64>,
    pub name:Option<String>,pub size:Option<u64>,pub sha1:Option<String>,
}

// Private connection-test observation; never changes public upload contracts.
#[derive(Clone,Copy,PartialEq,Eq)]
pub(crate) enum ConnectionTestTransfer { RapidHit, RawPut }
impl ConnectionTestTransfer {
    pub(crate) fn label(self)->&'static str {
        match self { Self::RapidHit=>"rapid-hit",Self::RawPut=>"raw-put" }
    }
}
pub(crate) struct ConnectionTestUploadObservation {
    pub transfer:ConnectionTestTransfer,
    pub commit:CommitIdentityHint,
    pub stored_size:u64,
    pub stored_sha1:String,
}

/// Identity embedded in a Windows Cloud Filter placeholder for a WPS file.
///
/// WPS has no CloudSync content hash of its own. A placeholder therefore
/// carries the remote revision fields needed to recognize the version it
/// represents. `hash()` is a synthetic BLAKE3 digest over those fields; it is
/// deliberately *not* the BLAKE3 of the file contents, so a clean placeholder
/// can be scanned without hydrating it. `Entry::hash == hash()` only for the
/// version described by this identity; a dirty placeholder is hashed normally.
///
/// The path is not part of the synthetic digest. A rename or move of the same
/// remote version therefore keeps the same local content identity and can be
/// re-identified without replacing or hydrating the file.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WpsIdentity {
    pub provider: String,
    pub group_id: i64,
    pub file_id: i64,
    pub fver: i64,
    pub size: u64,
    pub remote_mtime: i64,
    pub fsha: String,
    pub path: String,
}

impl WpsIdentity {
    pub const PROVIDER: &'static str = "CloudSync.Wps";

    pub fn new(path: &str, group_id: i64, file_id: i64, fver: i64, size: u64, remote_mtime: i64, fsha: &str) -> Self {
        Self {
            provider: Self::PROVIDER.to_owned(),
            group_id,
            file_id,
            fver,
            size,
            remote_mtime,
            fsha: fsha.to_owned(),
            path: path.to_owned(),
        }
    }

    /// Deterministic 64-hex synthetic content identity derived only from the
    /// remote revision fields. Length-prefixing the SHA-1 avoids ambiguity.
    pub fn synthetic_hash(group_id: i64, file_id: i64, fver: i64, size: u64, fsha: &str) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"CloudSync.Wps.Placeholder\0");
        hasher.update(&group_id.to_le_bytes());
        hasher.update(&file_id.to_le_bytes());
        hasher.update(&fver.to_le_bytes());
        hasher.update(&size.to_le_bytes());
        hasher.update(&(fsha.len() as u64).to_le_bytes());
        hasher.update(fsha.as_bytes());
        hasher.finalize().to_hex().to_string()
    }

    pub fn hash(&self) -> String {
        Self::synthetic_hash(self.group_id, self.file_id, self.fver, self.size, &self.fsha)
    }

    /// WPS timestamps are seconds; `Entry::modified` carries nanoseconds.
    pub fn modified_nanos(&self) -> u64 {
        (self.remote_mtime.max(0) as u64).saturating_mul(1_000_000_000)
    }

    /// The synthetic local entry used by the WPS baseline while this clean
    /// placeholder is in sync.
    pub fn entry(&self) -> Entry {
        Entry {
            kind: "file".into(),
            hash: self.hash(),
            size: self.size,
            modified: self.modified_nanos(),
            ..Entry::default()
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.provider == Self::PROVIDER, "invalid WPS placeholder provider");
        ensure!(self.group_id > 0 && self.file_id > 0, "invalid WPS placeholder file identity");
        ensure!(self.fver >= 0 && (0..=4_000_000_000).contains(&self.remote_mtime), "invalid WPS placeholder revision");
        ensure!(self.size <= i64::MAX as u64, "invalid WPS placeholder size");
        ensure!(self.fsha.len() <= 512 && !self.fsha.bytes().any(|b| b.is_ascii_control()), "invalid WPS placeholder checksum");
        ensure!(valid_path(&self.path), "invalid WPS placeholder path");
        Ok(())
    }

    pub fn parsed(bytes: &[u8]) -> Result<Self> {
        let identity: Self = serde_json::from_slice(bytes).context("decode WPS placeholder identity")?;
        identity.validate()?;
        Ok(identity)
    }

    /// Compare the remote object/version fields, ignoring path and mtime.
    /// Used only to validate an old identity before updating/re-identifying.
    pub fn same_version(&self, other: &Self) -> bool {
        self.group_id == other.group_id
            && self.file_id == other.file_id
            && self.fver == other.fver
            && self.size == other.size
            && self.fsha == other.fsha
    }

    pub fn same_object(&self, other: &Self) -> bool {
        self.group_id == other.group_id && self.file_id == other.file_id
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionFile {
    source_hash: String,
    cookie: String,
}

#[derive(Debug, Deserialize, Default)]
struct TicketRequest {
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default, rename = "formData")]
    form_data: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, Default)]
struct TicketResponse {
    #[serde(default)]
    expect_code: Vec<u16>,
    #[serde(default)]
    args_etag: String,
    #[serde(default)]
    args_key: String,
}

#[derive(Debug, Deserialize, Default)]
struct UploadTicket {
    #[serde(default)]
    method: String,
    // create_upload already recognizes exactly these two response keys.
    // Serde rejects ambiguous dual fields and non-string values.
    #[serde(default, alias = "upload_url")]
    url: String,
    #[serde(default)]
    store: String,
    #[serde(default)]
    request: TicketRequest,
    #[serde(default)]
    response: TicketResponse,
}

// A private SDK snapshot is already bound to its original completion port.
// The file and reader always come from the same owner.
pub(crate) trait HeldInput {
    fn held_file(&self) -> &File;
    fn open_reader(&self) -> std::io::Result<payload::Reader>;
    // A live source has no immutable staging copy. Host verifies its identity
    // immediately before provider publication; legacy private stages retain
    // their prior immutable-source semantics.
    fn verify_source(&self)->Result<()>{Ok(())}
    fn qualified_placeholder(&self)->bool{false}
}
struct LiveHeldInput<'a>{file:&'a File,verify:&'a dyn Fn()->Result<()>,qualified_placeholder:bool}
impl HeldInput for LiveHeldInput<'_>{
    fn held_file(&self)->&File{self.file}
    fn open_reader(&self)->std::io::Result<payload::Reader>{payload::Reader::new(self.file,0)}
    fn verify_source(&self)->Result<()>{(self.verify)()}
    fn qualified_placeholder(&self)->bool{self.qualified_placeholder}
}
impl HeldInput for File {
    fn held_file(&self) -> &File { self }
    fn open_reader(&self) -> std::io::Result<payload::Reader> { payload::Reader::new(self, 0) }
}
impl HeldInput for crate::transform::PrivateStage {
    fn held_file(&self) -> &File { self.file() }
    fn open_reader(&self) -> std::io::Result<payload::Reader> { self.reader() }
}

/// Logical content declared by the source owner. The SDK independently
/// verifies the actual bytes/extent; there is deliberately no clear SHA1.
/// WPS's SHA1 is a separate stored-wire protocol checksum.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct LogicalUploadIdentity{
    bytes:u64,
    digest:blake3::Hash,
}
impl LogicalUploadIdentity{
    pub fn new(bytes:u64,digest:blake3::Hash)->Self{Self{bytes,digest}}
    pub fn from_hex(bytes:u64,digest:&str)->Result<Self>{
        Ok(Self::new(bytes,blake3::Hash::from_hex(digest).context("invalid WPS logical BLAKE3")?))
    }
    pub fn bytes(self)->u64{self.bytes}
    pub fn blake3(self)->blake3::Hash{self.digest}
}
/// An actual raw WPS wire observation from the admitted stable source. Only
/// the SDK can construct it, by reading the held source once, not by accepting
/// a caller-provided SHA string. Its exact file handle and source generation
/// remain attached until consumption; the wire pass still proves actual B3.
pub struct ObservedRawWireSha1{
    held:File,
    generation:cloudsync_transfer_io::source::SourceGenerationToken,
    logical:LogicalUploadIdentity,
    sha1:String,
}
impl ObservedRawWireSha1{
    pub fn observe(source:&cloudsync_transfer_io::source::StableSource)->Result<Self>{
        let generation=source.generation_token()?;
        let held=source.open_reader()?;
        let size=source.len();
        let (sha1,_,_,b3)=hash_held_reader_exact(&held,payload::Reader::new(&held,0)?,size,None,false,false)?;
        source.verify_generation_token(&generation)?;
        Ok(Self{held,generation,logical:LogicalUploadIdentity::new(size,b3),sha1})
    }
    pub fn logical(&self)->LogicalUploadIdentity{self.logical}
    pub fn sha1(&self)->&str{&self.sha1}
    pub fn held_file(&self)->&File{&self.held}
}
/// A bounded generated projection has no filesystem generation. Construct
/// its wire evidence only from the actual immutable bytes; recheck B3+extent
/// of that same memory at dispatch, and never reuse for transformed wire.
pub struct ObservedRawGeneratedSha1{
    logical:LogicalUploadIdentity,
    sha1:String,
}
impl ObservedRawGeneratedSha1{
    pub fn observe(bytes:&[u8])->Result<Self>{
        ensure!(bytes.len()<=64*1024,"WPS generated raw observation exceeds bound");
        Ok(Self{logical:LogicalUploadIdentity::new(bytes.len() as u64,blake3::hash(bytes)),
            sha1:hex(&protocol_digest::Sha1::digest(bytes))})
    }
    pub fn logical(&self)->LogicalUploadIdentity{self.logical}
    pub fn sha1(&self)->&str{&self.sha1}
}
#[derive(Clone,Copy)]
enum HeldWireSha1<'a>{Compute(Option<&'a str>),ReuseObserved(&'a str)}
enum UploadSource<'a>{GuardedHeldStage(&'a dyn HeldInput),PreparedStream(crate::transform::PreparedStreamingUpload,&'a dyn HeldInput),QualifiedHeldStage(&'a dyn HeldInput,&'a str,HeldWireSha1<'a>),Memory(Vec<u8>),OwnedLogicalBytes(Vec<u8>,LogicalUploadIdentity),GeneratedMemory(Vec<u8>,&'a dyn Fn()->Result<()>,Option<&'a str>),SeedOnly(Vec<u8>)}
// Prepared encrypted/compressed wire: one consuming replay. The calling job
// reads and encodes one chunk at a time while it drives the request, so the
// I/O reactor never runs the codec. EOF is proven before the last declared
// chunk is offered.
type PreparedWireProducer=futures_util::future::LocalBoxFuture<'static,()>;
fn prepared_wire_body(mut reader:Box<dyn std::io::Read+Send>,length:u64,observe:impl FnMut(&[u8],u64)->std::io::Result<()>+Send+'static)
    ->(impl futures_util::Stream<Item=std::io::Result<bytes::Bytes>>+Send+'static,PreparedWireProducer){
    let (send,receive)=tokio::sync::mpsc::channel::<std::io::Result<bytes::Bytes>>(1);
    let produce=cloudsync_transfer_io::task(move||{
        let mut pos=0u64;
        while pos<length{
            let want=(length-pos).min(1024*1024) as usize;
            let chunk=(||{
                let mut buf=vec![0u8;want];reader.read_exact(&mut buf)?;
                if pos+want as u64==length&&reader.read(&mut [0u8;1])?!=0{return Err(std::io::Error::other("WPS prepared wire exceeds declared length"));}
                Ok(bytes::Bytes::from(buf))
            })();
            let failed=chunk.is_err();
            // A closed channel means the request already ended.
            if cloudsync_transfer_io::wait(send.send(chunk)).is_err()||failed{return}
            pos+=want as u64;
        }
    });
    let body=futures_util::stream::try_unfold((receive,0u64,observe),move|(mut receive,pos,mut observe)|async move{
        if pos==length{return Ok(None)}
        let chunk=receive.recv().await.ok_or_else(||std::io::Error::other("WPS prepared wire ended early"))??;
        let end=pos+chunk.len() as u64;
        observe(&chunk,end)?;
        Ok(Some((chunk,(receive,end,observe))))
    });
    (body,produce)
}
#[cfg(test)]
#[test]
fn prepared_wire_body_checks_eof_before_last_chunk_is_offered() -> Result<()> {
    use futures_util::StreamExt;
    let run=|input:Vec<u8>,declared:u64|->Result<(usize,bool)>{
        let observed=std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let evidence=observed.clone();
        let (stream,produce)=prepared_wire_body(Box::new(std::io::Cursor::new(input)),declared,move|bytes,_|{
            evidence.fetch_add(bytes.len(),std::sync::atomic::Ordering::SeqCst);Ok(())
        });
        let consume=async move{
            futures_util::pin_mut!(stream);
            while let Some(chunk)=stream.next().await{if chunk.is_err(){return true;}}
            false
        };
        let (failed,())=cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime()?,futures_util::future::join(consume,produce));
        Ok((observed.load(std::sync::atomic::Ordering::SeqCst),failed))
    };
    assert_eq!(run(vec![1,2,3],3)?,(3,false));
    assert_eq!(run(vec![1,2,3,4],3)?,(0,true));
    assert_eq!(run(vec![1,2],3)?,(0,true));
    Ok(())
}
// Compare the independent transmitted stream with the held preflight identity.
// SHA-1 / SHA-256 belong to the WPS ticket, never to this local proof.
struct UploadBodyProof{bytes:u64,hash:blake3::Hasher,failed:bool}
impl UploadBodyProof{
    fn new()->Self{Self{bytes:0,hash:blake3::Hasher::new(),failed:false}}
    fn matches(&self,size:u64,hash:&blake3::Hash)->bool{
        !self.failed&&self.bytes==size&&self.hash.finalize()==*hash
    }
}
// Synchronous reference reader for proof tests; the async upload feeds the
// shared UploadBodyProof directly from its streamed bytes.
#[cfg(test)]
struct VerifiedUploadReader<R>{reader:R,expected:u64,proof:Arc<Mutex<UploadBodyProof>>}
#[cfg(test)]
impl<R:Read> Read for VerifiedUploadReader<R>{
    fn read(&mut self,buffer:&mut[u8])->std::io::Result<usize>{
        if buffer.is_empty(){return Ok(0)}
        let mut proof=self.proof.lock().map_err(|_|std::io::Error::other("WPS body proof unavailable"))?;
        let remaining=self.expected.checked_sub(proof.bytes).ok_or_else(||std::io::Error::other("WPS body exceeds expected size"))?;
        let limit=remaining.saturating_add(1).min(buffer.len() as u64) as usize;
        let n=match self.reader.read(&mut buffer[..limit]){
            Ok(n)=>n,Err(e)=>{proof.failed=true;return Err(e);}
        };
        if n as u64>remaining{proof.failed=true;return Err(std::io::Error::other("WPS body exceeds expected size"))}
        proof.bytes+=n as u64;proof.hash.update(&buffer[..n]);Ok(n)
    }
}
fn ordinary_direct_source(path:&Path,size:u64)->Result<File>{
    let before=fs::symlink_metadata(path)?;
    ensure!(before.is_file()&&!before.file_type().is_symlink()&&before.len()==size,"WPS direct source unavailable");
    let mut options=fs::OpenOptions::new();options.read(true);
    #[cfg(windows)]{
        use std::os::windows::fs::{OpenOptionsExt,MetadataExt};
        ensure!(before.file_attributes()&0x400==0,"WPS direct source reparse refused");
        options.share_mode(1).custom_flags(0x00200000);
    }
    let file=options.open(path)?;let held=file.metadata()?;
    ensure!(held.is_file()&&held.len()==size,"WPS direct held source differs");
    #[cfg(windows)]{
        use std::os::windows::fs::MetadataExt;
        ensure!(held.file_attributes()&0x400==0,"WPS direct held reparse refused");
    }
    #[cfg(unix)]{
        use std::os::unix::fs::MetadataExt;
        let after=fs::symlink_metadata(path)?;
        ensure!(after.is_file()&&!after.file_type().is_symlink()&&before.dev()==held.dev()&&before.ino()==held.ino()&&
            after.dev()==held.dev()&&after.ino()==held.ino(),"WPS direct source changed during open");
    }
    #[cfg(not(any(windows,unix)))]{bail!("WPS direct source hold unavailable on this platform");}
    Ok(file)
}
// A private transform/connection-test stage is already open read/write.
// Reopening its path with FILE_SHARE_READ conflicts with that existing
// Windows write handle. Duplicate the actual stage handle instead; the
// caller retains its NamedTempFile owner, and body proofs still check bytes.
fn ordinary_held_upload_source(source:&File,size:u64,qualified_placeholder:bool)->Result<File>{
    let file=source.try_clone()?;
    let meta=file.metadata()?;
    ensure!(meta.is_file()&&meta.len()==size,"WPS held stage source differs");
    #[cfg(windows)]{
        use std::os::windows::fs::MetadataExt;
        ensure!(meta.file_attributes()&0x400==0||qualified_placeholder,"WPS held stage reparse refused");
    }
    Ok(file)
}
#[cfg(test)]
fn hash_held_direct_file(file:&mut File,size:u64)->Result<(String,String,String)>{
    hash_held_direct_file_exact(file,size,None)
}
fn ordinary_expected_logical_identity(hash:&str)->Result<()>{
    ensure!(hash.len()==64&&hash.bytes().all(|b|b.is_ascii_hexdigit()),"WPS held logical BLAKE3 invalid");
    Ok(())
}
fn ordinary_expected_plain_identity(hash:&str,sha1:&str)->Result<()>{
    ensure!(hash.len()==64&&hash.bytes().all(|b|b.is_ascii_hexdigit())&&sha1.len()==40&&sha1.bytes().all(|b|b.is_ascii_hexdigit()),"WPS held plaintext identity invalid");
    Ok(())
}
// A held prehash never reads beyond expected size plus the existing one-byte
// excess probe. For tiny ordinary files, don't allocate the unused 64-KiB tail.
fn held_direct_prehash_scratch_len(size:u64)->usize{
    size.saturating_add(1).min(64*1024) as usize
}
#[cfg(test)]
fn hash_held_direct_file_exact(file:&mut File,size:u64,expected:Option<(&str,&str)>)->Result<(String,String,String)>{
    let (sha1,sha256,md5,_)=hash_held_file_for_upload(file,size,expected,true,true)?;
    Ok((sha1,sha256.context("WPS ticket SHA-256 unavailable")?,md5.context("WPS local MD5 unavailable")?))
}
#[cfg(test)]
fn hash_held_file_for_upload(file:&mut File,size:u64,expected:Option<(&str,&str)>,need_md5:bool,need_sha256:bool)->Result<(String,Option<String>,Option<String>,blake3::Hash)>{
    file.seek(SeekFrom::Start(0))?;
    hash_held_reader_exact(file,payload::Reader::new(file,0)?,size,expected.map(|(h,s)|(h,HeldWireSha1::Compute(Some(s)))),need_md5,need_sha256)
}
// A logical-only readback never creates a protocol hash engine. Use the
// same bounded actual-byte observer as the other no-body source proofs.
fn hash_held_logical_b3_exact(file:&File,mut source:payload::Reader,size:u64)->Result<blake3::Hash>{
    let mut proof=cloudsync_transfer_io::source::ContentProofObserver::new(size);
    let mut left=size;let mut buffer=vec![0u8;held_direct_prehash_scratch_len(size)];
    loop{
        let want=left.saturating_add(1).min(buffer.len() as u64) as usize;
        let n=source.read(&mut buffer[..want])?;
        if n==0{break}
        ensure!(n as u64<=left,"WPS logical source exceeds size");
        proof.observe(&buffer[..n])?;left-=n as u64;
    }
    ensure!(left==0&&file.metadata()?.len()==size,"WPS logical source length changed");
    Ok(blake3::Hash::from_bytes(proof.finish()?.digest().blake3))
}
#[cfg(test)]
thread_local!{static HELD_WIRE_PREHASHES:std::cell::Cell<usize>=const{std::cell::Cell::new(0)};}
fn hash_held_reader_exact(file:&File,mut source:payload::Reader,size:u64,expected:Option<(&str,HeldWireSha1<'_>)>,need_md5:bool,need_sha256:bool)->Result<(String,Option<String>,Option<String>,blake3::Hash)>{
    if let Some((hash,sha1))=expected{
        match sha1{
            HeldWireSha1::Compute(None)=>ordinary_expected_logical_identity(hash)?,
            HeldWireSha1::Compute(Some(value))|HeldWireSha1::ReuseObserved(value)=>ordinary_expected_plain_identity(hash,value)?,
        }
    }
    let reused=expected.and_then(|(_,sha1)|if let HeldWireSha1::ReuseObserved(value)=sha1{Some(value)}else{None});
    #[cfg(test)]
    if reused.is_none(){HELD_WIRE_PREHASHES.with(|n|n.set(n.get()+1));}
    let mut b3=blake3::Hasher::new();
    let mut sha1=reused.is_none().then(protocol_digest::Sha1::new);let mut sha256=need_sha256.then(protocol_digest::Sha256::new);let mut md5=need_md5.then(protocol_digest::Md5::new);
    let mut left=size;let mut buffer=vec![0u8;held_direct_prehash_scratch_len(size)];
    loop{
        let want=left.saturating_add(1).min(buffer.len() as u64) as usize;
        let n=source.read(&mut buffer[..want])?;
        if n==0{break}ensure!(n as u64<=left,"WPS direct source exceeds size");
        if let Some(h)=&mut sha1{h.update(&buffer[..n]);}if let Some(h)=&mut sha256{h.update(&buffer[..n]);}
        if let Some(md5)=&mut md5{md5.update(&buffer[..n]);}
        b3.update(&buffer[..n]);
        left-=n as u64;
    }
    ensure!(left==0&&file.metadata()?.len()==size,"WPS direct source length changed");
    let actual_sha1=sha1.map(|h|hex(&h.finalize())).or_else(||reused.map(str::to_owned)).context("WPS wire SHA1 unavailable")?;
    let body_hash=b3.finalize();
    if let Some((expected_hash,expected_sha1))=expected{
        let legacy=if let HeldWireSha1::Compute(Some(value))=expected_sha1{Some(value)}else{None};
        ensure!(legacy.is_none_or(|v|actual_sha1.eq_ignore_ascii_case(v))&&body_hash.to_hex().as_str().eq_ignore_ascii_case(expected_hash),"WPS held plaintext identity differs");
    }
    Ok((actual_sha1,sha256.map(|h|hex(&h.finalize())),md5.map(|h|hex(&h.finalize())),body_hash))
}
// Hash the actual plaintext consumed by the transform, while bounding reads
// to the expected length plus one. The owned output stage is not published
// to an upload until its complete input observation agrees with the host.
#[cfg(test)]
struct QualifiedPlainReader{
    file:payload::Reader,expected:u64,bytes:u64,sha1:protocol_digest::Sha1,b3:blake3::Hasher,
}
#[cfg(test)]
impl Read for QualifiedPlainReader{
    fn read(&mut self,buf:&mut[u8])->std::io::Result<usize>{
        if buf.is_empty(){return Ok(0)}
        let remaining=self.expected.checked_sub(self.bytes).ok_or_else(||std::io::Error::other("WPS held plaintext count invalid"))?;
        let limit=remaining.saturating_add(1).min(buf.len() as u64) as usize;
        let n=self.file.read(&mut buf[..limit])?;
        if n as u64>remaining{return Err(std::io::Error::other("WPS held plaintext exceeds size"));}
        self.bytes+=n as u64;self.sha1.update(&buf[..n]);self.b3.update(&buf[..n]);Ok(n)
    }
}
#[cfg(test)]
fn stage_qualified_held_transform(transform:&TransformV2,source:&dyn HeldInput,expected_size:u64,expected_hash:&str,expected_sha1:&str,work:&Path)->Result<(tempfile::NamedTempFile,u64)>{
    ordinary_expected_plain_identity(expected_hash,expected_sha1)?;
    let held=ordinary_held_upload_source(source.held_file(),expected_size,source.qualified_placeholder())?;
    let mut stage=tempfile::NamedTempFile::new_in(work)?;
    let mut reader=QualifiedPlainReader{file:source.open_reader()?,expected:expected_size,bytes:0,sha1:protocol_digest::Sha1::new(),b3:blake3::Hasher::new()};
    let stored_size=transform.encode_reader_known_len(&mut reader,expected_size,payload::Writer::new(stage.as_file(),0)?)?;
    ensure!(reader.bytes==expected_size,"WPS held transform input incomplete");
    let mut eof=[0u8;1];ensure!(reader.read(&mut eof)?==0,"WPS held transform input exceeds size");
    ensure!(hex(&reader.sha1.finalize()).eq_ignore_ascii_case(expected_sha1)&&reader.b3.finalize().to_hex().as_str().eq_ignore_ascii_case(expected_hash),"WPS held transform plaintext identity differs");
    ensure!(held.metadata()?.len()==expected_size,"WPS held transform source length changed");
    stage.flush()?;stage.as_file().sync_all()?;
    ensure!(stage.as_file().metadata()?.len()==stored_size,"WPS held transformed stage length differs");
    Ok((stage,stored_size))
}
// Append-only receipt records avoid rewriting every previous part at each
// mutation boundary. A partial final line remains unknown; this is evidence
// for a future explicit owner recovery, never an automatic resume grant.
fn block_journal_session_for_phase(phase:&str,key:&str,store:&str,upload_id:&str)->Value{
    // Only the durable created record serializes session identity. Avoid
    // rebuilding all three opaque strings for every later part arm/ACK.
    if phase=="created"{json!({"key":key,"store":store,"upload_id":upload_id})}else{Value::Null}
}
fn block_journal_record(sequence:u64,phase:&str,scope:&Value,session:&Value,parts:&[Value],part_len:Option<u64>)->Result<Vec<u8>>{
    ensure!(parts.len()<=10_000,"WPS block journal part count unavailable");
    let mut value=json!({"schema":2,"sequence":sequence,"phase":phase,"observed_parts":parts.len()});
    match phase{
        "create-armed"=>{ensure!(sequence==0&&parts.is_empty()&&part_len.is_none(),"WPS block initial journal invalid");value["scope"]=scope.clone();}
        "created"=>{ensure!(sequence>0&&parts.is_empty()&&part_len.is_none(),"WPS block session journal invalid");value["session"]=session.clone();}
        "part-ticket-armed"|"part-send-armed"=>{ensure!(part_len.is_none()&&parts.len()<10_000,"WPS block next part journal invalid");value["next_part"]=json!(parts.len()+1);}
        "parts-armed"=>{
            // This durable record authorizes ticket requests and body sends
            // for exactly this contiguous window. ACKs are logged in order.
            let count=part_len.filter(|n|(1..=16).contains(n)).context("WPS block window count invalid")?;
            ensure!(parts.len()+count as usize<=10_000,"WPS block window exceeds part limit");
            value["next_part"]=json!(parts.len()+1);
            value["count"]=json!(count);
        }
        "part-observed"=>{
            let part=parts.last().context("WPS block observed part absent")?;
            let len=part_len.filter(|n|*n>0).context("WPS block observed size absent")?;
            ensure!(part.get("part_number").and_then(Value::as_u64)==Some(parts.len() as u64),"WPS block observed ordinal differs");
            value["part"]=part.clone();value["part_size"]=json!(len);
        }
        "merge-ticket-armed"|"merge-send-armed"|"commit-armed"|"commit-response-seen"=>{
            ensure!(!parts.is_empty()&&part_len.is_none(),"WPS block terminal journal invalid");
        }
        _=>bail!("WPS block journal phase unavailable"),
    }
    let mut bytes=serde_json::to_vec(&value)?;
    ensure!(bytes.len()<64*1024,"WPS block receipt record exceeds bound");bytes.push(b'\n');Ok(bytes)
}
// This is only actual positive identity observed in the commit response, not
// a host-confirmed baseline, a recovery grant or evidence of complete recovery.
fn block_journal_identity_record(sequence:u64,observed_parts:usize,file_id:i64,version:i64)->Result<Vec<u8>>{
    ensure!(sequence>0&&(1..=10_000).contains(&observed_parts)&&file_id>0&&version>0,
        "WPS block commit identity journal invalid");
    let mut bytes=serde_json::to_vec(&json!({"schema":2,"sequence":sequence,"phase":"commit-identity-observed",
        "observed_parts":observed_parts,"file_id":file_id,"version":version}))?;
    ensure!(bytes.len()<64*1024,"WPS block receipt record exceeds bound");bytes.push(b'\n');Ok(bytes)
}
/// A complete prefix of the schema-2 block journal. This alone is never
/// proof that a file exists or its contents match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockPublication {
    BeforeCommit,
    CommitAttempted,
    ResponseIdentity(i64, i64),
}

/// A namespace change must never allow an ambiguous legacy commit to be retried.
/// Read only the bounded first record of old receipts. Unknown evidence fails closed.
pub fn check_legacy_block_sessions(state:&Path,group:i64,parent:i64,name:&str,_size:u64,_sha1:&str)->Result<()> {
    // Legacy caller API delegates to the single durable state authority.
    // The actual block key is target-wide, never just the current content.
    state_journal::require_clear_target(state,None,group,parent,name)
}

/// Read-only baseline rebuild fence. Unknown/unreadable receipt evidence
/// must not disappear when an ordinary WPS index is repaired.
pub fn has_durable_block_evidence_for_rebuild(state:&Path)->Result<bool>{
    state_journal::has_evidence_for_rebuild(state,None)
}
/// Host-only scoped target observation/migration. No network or replay grant.
#[doc(hidden)]
pub fn require_clear_block_target_scoped(state:&Path,scope:&cloudsync_workspace_state::LocalExcludedScope<'_>,group:i64,parent:i64,name:&str)->Result<()>{
    state_journal::require_clear_target(state,Some(scope),group,parent,name)
}

pub use state_journal::{ImportedBlockReceipt,ImportedBlockRecoveryDigest};
#[doc(hidden)]
pub fn imported_block_receipt_for_recovery(state:&Path,group:i64,parent:i64,name:&str,size:u64,sha1:&str,b3:&str,sha256:&str,revision:&str)->Result<Option<ImportedBlockReceipt>>{
    state_journal::legacy_for_recovery(state,None,group,parent,name,size,sha1,b3,sha256,revision)
}
#[doc(hidden)]
pub fn retire_imported_block_receipt_for_host(state:&Path,receipt:&ImportedBlockReceipt,revision:&str)->Result<()>{
    state_journal::retire_imported_for_host(state,None,receipt,revision)
}


pub fn block_journal_name(group:i64,parent:i64,name:&str,size:u64,sha1:&str,blake3:&str)->Result<String>{
    let scope=serde_json::to_vec(&json!([group,parent,name,size,sha1,blake3]))?;
    Ok(format!("wps-block-session-b3-{}.json",blake3::hash(&scope).to_hex()))
}

/// Only accept complete records in the order written by upload_block_new.
/// Truncation, unknown phases and inconsistent scope cannot authorize retry.
pub fn inspect_block_journal(bytes:&[u8],group:i64,parent:i64,name:&str,size:u64,sha1:&str,blake3:&str)->Result<BlockPublication>{
    let scope=json!({"group_id":group,"parent_id":parent,"name":name,"size":size,"sha1":sha1,"blake3":blake3});
    inspect_block_journal_scope(bytes,&scope)
}
/// Diagnostic only: exact durable receipt part count, no session credentials.
#[doc(hidden)]
pub fn observed_block_parts(state:&Path,group:i64,parent:i64,name:&str,size:u64,sha1:&str,b3:&str,id:i64,version:i64)->Result<usize>{
    state_journal::observed_block_parts(state,None,&state_journal::Scope{group,parent,name:name.to_owned(),size,sha1:sha1.to_owned(),wire_b3:b3.to_owned()},id,version)
}

// Old SHA256 and new BLAKE3 source namespace have the same strict schema-2
// phase syntax. The exact first scope is supplied by the migration parser.
fn inspect_block_journal_scope(bytes:&[u8],scope:&Value)->Result<BlockPublication>{
    use BlockPublication::*;
    ensure!(!bytes.is_empty()&&bytes.len()<=16*1024*1024&&bytes.ends_with(b"\n"),"WPS block receipt incomplete");
    let size=scope["size"].as_u64().context("WPS block scope size")?;
    let mut last=String::new();
    let mut parts=Vec::new();
    let mut observed=0u64;
    let mut publication=BeforeCommit;
    let mut window_remaining=0u64;
    for (index,line) in bytes.split_inclusive(|&b|b==b'\n').enumerate(){
        ensure!(index<=30006&&line.len()<=65536,"WPS block journal bounds");
        let row:Value=serde_json::from_slice(line)?;
        let phase=row["phase"].as_str().context("WPS block phase missing")?;
        let mut length=None;
        let mut session=Value::Null;
        match (last.as_str(),phase) {
            ("","create-armed")=>{}
            ("create-armed","created")=>{
                let field=|k:&str|row["session"][k].as_str().filter(|s|!s.is_empty()&&s.len()<=8192)
                    .context("WPS block session value invalid");
                session=block_journal_session_for_phase("created",field("key")?,field("store")?,field("upload_id")?);
            }
            ("created"|"part-observed","part-ticket-armed") if observed<size && window_remaining==0=>{}
            ("part-ticket-armed","part-send-armed")=>{}
            ("created"|"part-observed","parts-armed") if observed<size && window_remaining==0=>{
                let count=row["count"].as_u64().context("WPS block window missing")?;
                ensure!(count<=size-observed,"WPS block window exceeds remaining byte count");
                length=Some(count);
                window_remaining=count;
            }
            ("part-send-armed"|"parts-armed"|"part-observed","part-observed")
                if last=="part-send-armed" || window_remaining>0=>{
                window_remaining=window_remaining.saturating_sub(1);
                let n=row["part_size"].as_u64().context("WPS block part size missing")?;
                observed=observed.checked_add(n).filter(|&v|v<=size).context("WPS block part size invalid")?;
                length=Some(n);
                let part=&row["part"];
                ensure!(part["md5"].as_str().is_some_and(|m|m.len()==32&&m.bytes().all(|b|b.is_ascii_hexdigit()))
                    &&part["etag"].as_str().is_some_and(|e|!e.is_empty()&&e.len()<=8192),"WPS block part evidence invalid");
                parts.push(json!({"part_number":parts.len()+1,"md5":part["md5"],"etag":part["etag"]}));
            }
            ("part-observed","merge-ticket-armed") if observed==size && window_remaining==0=>{}
            ("merge-ticket-armed","merge-send-armed")=>{}
            ("merge-send-armed","commit-armed")=>publication=CommitAttempted,
            ("commit-armed","commit-response-seen")=>{}
            ("commit-response-seen","commit-identity-observed")=>{
                let id=row["file_id"].as_i64().context("WPS block file id absent")?;
                let version=row["version"].as_i64().context("WPS block version absent")?;
                publication=ResponseIdentity(id,version);
            }
            _=>bail!("WPS block journal phase differs"),
        }
        let expected=match publication {
            ResponseIdentity(id,version)=>block_journal_identity_record(index as u64,parts.len(),id,version)?,
            _=>block_journal_record(index as u64,phase,&scope,&session,&parts,length)?,
        };
        ensure!(line==expected,"WPS block journal content differs");
        last=phase.to_owned();
    }
    Ok(publication)
}

// Limit the exact compact serialized part array (not content bytes). A
// received part is first journaled, then this budget can stop all next writes.
const WPS_BLOCK_PART_METADATA_BUDGET:usize=4*1024*1024;
fn block_next_metadata_bytes(prior:usize,prior_count:usize,part:&Value)->Result<usize>{
    ensure!(prior>=2&&prior_count<10_000,"WPS block part metadata state invalid");
    let len=serde_json::to_vec(part)?.len();
    let next=prior.checked_add(if prior_count>0{1}else{0}).and_then(|n|n.checked_add(len))
        .context("WPS block part metadata size overflow")?;
    ensure!(next<=WPS_BLOCK_PART_METADATA_BUDGET,"WPS block part metadata budget exhausted; session retained");
    Ok(next)
}
// Kept after the existing verified part receipt; legacy display is ACK-only.
fn report_verified_block_part(progress:Option<&TransferProgress>,offset:u64,len:u64,size:u64){
    if let Some(cb)=progress{cb(offset+len,size);}
}
// Shared byte-count and MD5 proof used by parallel_parts::Session.
struct BlockPartProof{bytes:u64,md5:protocol_digest::Md5,failed:bool}
// Local reference reader for proof/display tests and the ignored local benchmark.
#[cfg(test)]
struct BlockPartReader<R>{inner:R,proof:Arc<Mutex<BlockPartProof>>}
#[cfg(test)]
impl<R:Read> Read for BlockPartReader<R>{
    fn read(&mut self,buf:&mut[u8])->std::io::Result<usize>{
        let mut proof=self.proof.lock().map_err(|_|std::io::Error::other("WPS block part proof unavailable"))?;
        let n=match self.inner.read(buf){Ok(n)=>n,Err(e)=>{proof.failed=true;return Err(e)}};
        proof.bytes=proof.bytes.checked_add(n as u64).ok_or_else(||std::io::Error::other("WPS block part count overflow"))?;
        proof.md5.update(&buf[..n]);Ok(n)
    }
}
#[derive(Debug,PartialEq,Eq)]
enum RapidUploadLookup{Unavailable,Miss,Hit{store:String,etag:String,key:String}}
// Only the optional read-only GET can choose an ordinary upload. Treat a
// missing route separately from a real miss: the former must not enable
// with_rapid on create_update. Never infer availability from a transport
// error, auth failure, ambiguous body or any mutating request.
fn rapid_lookup_response(status:u16,bytes:&[u8])->Result<RapidUploadLookup>{
    if matches!(status,404|405|501) && bytes.is_empty(){
        return Ok(RapidUploadLookup::Unavailable);
    }
    let value:Value=serde_json::from_slice(bytes).map_err(|_|anyhow!("WPS rapid response invalid"))?;
    if value.as_object().is_some_and(|obj|obj.len()==1) && matches!(
        (status,value.get("result").and_then(Value::as_str)),
        (404,Some("notFound"))|(405,Some("methodNotAllowed"))|(501,Some("notImplemented"))
    ){
        return Ok(RapidUploadLookup::Unavailable);
    }
    decode_rapid_lookup(status,&value)
}
fn decode_rapid_lookup(status:u16,value:&Value)->Result<RapidUploadLookup>{
    ensure!(value.is_object(),"WPS rapid response unavailable");
    if status==403&&value.get("result").and_then(Value::as_str)==Some("fileNotExists"){
        ensure!(["store","etag","key"].iter().all(|k|value.get(*k).is_none()),"WPS rapid miss response ambiguous");
        return Ok(RapidUploadLookup::Miss)
    }
    ensure!(status==200,"WPS rapid lookup outcome unverified");
    ensure!(value.get("result").is_none_or(|v|v.is_object()||v.as_str()==Some("ok")),"WPS rapid lookup result unverified");
    let payload=block_payload(value,&["store","etag","key"])?;
    let field=|k:&str|->Result<String>{let v=payload.get(k).and_then(Value::as_str).context("WPS rapid hit identity missing")?;
        ensure!(!v.is_empty()&&v.len()<=8192,"WPS rapid hit identity invalid");Ok(v.to_owned())};
    let store=field("store")?;let etag=normalize_etag(&field("etag")?);let key=field("key")?;
    ensure!(!etag.is_empty(),"WPS rapid hit ETag invalid");
    Ok(RapidUploadLookup::Hit{store,etag,key})
}
fn rapid_create_context_accepted(value:&Value)->bool{
    // Existing documented successful API result or an actual existing ticket
    // address. No ticket-body upload or identity is inferred from this step.
    if !value.is_object(){return false}
    if value.get("result").and_then(Value::as_str)==Some("ok"){return true}
    if value.get("result").is_some_and(|v|!v.is_object()){return false}
    let Ok(payload)=block_payload(value,&["url","upload_url"]) else{return false};
    let primary=payload.get("url");let alternate=payload.get("upload_url");
    (primary.is_none()||alternate.is_none())&&primary.or(alternate).and_then(Value::as_str).is_some_and(|s|!s.is_empty())
}
fn block_payload<'a>(value:&'a Value,keys:&[&str])->Result<&'a Value>{
    let nested=value.get("result").filter(|v|v.is_object());
    if let Some(nested)=nested{
        ensure!(!keys.iter().any(|k|value.get(*k).is_some()),"WPS block response wrapper ambiguous");Ok(nested)
    }else{ensure!(value.is_object(),"WPS block response unavailable");Ok(value)}
}
fn block_response_status(ticket:&Value,status:u16)->Result<()>{
    ensure!((200..300).contains(&status),"WPS block storage response rejected");
    if let Some(codes)=ticket.pointer("/response/expect_code"){
        ensure!(codes.as_array().is_some_and(|a|!a.is_empty()&&a.iter().all(|v|v.as_u64().is_some())&&a.iter().any(|v|v.as_u64()==Some(status as u64))),"WPS block ticket status differs");
    }
    Ok(())
}
// Local supplied docs establish KSS Authorization/date fields, not every
// possible value syntax. Treat its bounded printable request-specific value
// as opaque; do not invent token internals or expand the authorized scheme.
fn canonical_kss_authorization(value:&str)->bool{
    let Some(value)=value.strip_prefix("KSS ") else{return false};
    !value.is_empty()&&value.len()<=8188&&value.trim()==value&&value.bytes().all(|b|(0x20..=0x7e).contains(&b))
}
fn canonical_kss_date(value:&str)->bool{
    !value.is_empty()&&value.len()<=128&&value.trim()==value&&value.bytes().all(|b|(0x20..=0x7e).contains(&b))
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
enum StorageTicketHeaderPhase{DirectPut,BlockPart,BlockMerge}
impl StorageTicketHeaderPhase{
    fn label(self)->&'static str{match self{
        Self::DirectPut=>"direct-put",Self::BlockPart=>"block-part",Self::BlockMerge=>"block-merge",
    }}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
enum StorageTicketStore{Ks3,BigKs3,Obscn,Other,Unspecified}
impl StorageTicketStore{
    fn from_name(name:Option<&str>)->Self{match name{
        Some("ks3")=>Self::Ks3,Some("bigks3")=>Self::BigKs3,Some("obscn")=>Self::Obscn,
        None|Some("")=>Self::Unspecified,Some(_)=>Self::Other,
    }}
    fn from_ticket_or_session(ticket:&Value,session_store:Option<&str>)->Self{
        match ticket.get("store").and_then(Value::as_str){
            Some(s) if !s.is_empty()=>Self::from_name(Some(s)),
            _=>Self::from_name(session_store),
        }
    }
    fn label(self)->&'static str{match self{
        Self::Ks3=>"ks3",Self::BigKs3=>"bigks3",Self::Obscn=>"obscn",Self::Other=>"other",Self::Unspecified=>"unspecified",
    }}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
enum StorageTicketHeaderReason{
    HeadersShape,HeaderCount,ValueShape,DuplicateName,ValueBounds,AuthorizationSignature,KssDate,
    ContentMd5,ContentLength,ContentType,CredentialHeader,OtherStorageSignatureHeader,UnknownHeader,SignatureFieldsIncomplete,
}
impl StorageTicketHeaderReason{
    fn label(self)->&'static str{match self{
        Self::HeadersShape=>"headers-shape",Self::HeaderCount=>"header-count",Self::ValueShape=>"value-shape",
        Self::DuplicateName=>"duplicate-name",Self::ValueBounds=>"value-bounds",
        Self::AuthorizationSignature=>"authorization-signature",Self::KssDate=>"kss-date",
        Self::ContentMd5=>"content-md5",Self::ContentLength=>"content-length",Self::ContentType=>"content-type",
        Self::CredentialHeader=>"credential-header",Self::OtherStorageSignatureHeader=>"other-storage-signature-header",
        Self::UnknownHeader=>"unknown-header",Self::SignatureFieldsIncomplete=>"signature-fields-incomplete",
    }}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
struct StorageTicketHeaderFault{phase:StorageTicketHeaderPhase,store:StorageTicketStore,reason:StorageTicketHeaderReason}
impl std::fmt::Display for StorageTicketHeaderFault{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        write!(f,"WPS upload ticket header rejected: phase={} store={} reason={}",self.phase.label(),self.store.label(),self.reason.label())
    }
}
impl std::error::Error for StorageTicketHeaderFault{}
// Only this closed diagnostic is safe to expose from an upload error chain.
pub(crate) fn connection_test_upload_fault(error:&anyhow::Error)->Option<String>{
    error.chain().find_map(|e|e.downcast_ref::<StorageTicketHeaderFault>().map(ToString::to_string)
        .or_else(||e.downcast_ref::<DirectResponseSelectorFault>().map(ToString::to_string)))
}
/// Safe, closed diagnostic for upload ticket or response selector rejections.
pub fn upload_ticket_fault_diagnostic(error:&anyhow::Error)->Option<String>{
    connection_test_upload_fault(error)
}
// Namespace publication happens only at the final file POST. A successful
// object PUT/merge is not a committed file. Once armed, never infer failure
// from a timeout, response decoding error or a later missing listing.
enum Publication {
    NotStarted,
    StagingBlock{state:PathBuf,id:String},
    Armed,
}
#[derive(Debug)]
struct UnpublishedUpload;
impl std::fmt::Display for UnpublishedUpload {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        f.write_str("WPS upload stopped before file commit")
    }
}
/// A successful remote response was observed, but the live source changed
/// afterwards. It is not an unpublished/deferred source error: retain the
/// positive receipt for reconciliation and never blindly repeat a write.
#[derive(Debug)]
pub struct PostCommitSourceUncertain {
    pub observed: ObservedUploadOutcome,
}
impl std::fmt::Display for PostCommitSourceUncertain {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str("WPS source changed after upload response; outcome requires reconciliation")
    }
}
impl std::error::Error for PostCommitSourceUncertain {}
#[cfg(all(test,feature="owned-wps-loopback-fixture"))]
#[test]
fn live_preflight_source_change_is_unpublished_without_transport(){
    let socket=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let client=WpsClient::from_owned_loopback_fixture(&socket).unwrap();
    let mut file=tempfile::tempfile().unwrap();file.write_all(b"live source").unwrap();
    let hash=blake3::hash(b"live source").to_hex().to_string();
    let sha=hex(&protocol_digest::Sha1::digest(b"live source"));
    let guard=||->Result<()> {Err(cloudsync_transfer_io::source::UploadSourceError::Changed.into())};
    let reopen=std::sync::Arc::new(||->Result<File>{panic!("preflight must not open reader")});
    let err=client.upload_ordinary_live_source_observed_with_codec(1,0,"a.bin","a.bin",&file,11,&hash,&sha,None,None,false,&guard,reopen,false).unwrap_err();
    assert!(is_unpublished_upload_error(&err));
    assert!(err.is::<cloudsync_transfer_io::source::UploadSourceError>());
    assert!(matches!(socket.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
}
#[cfg(all(test,feature="owned-wps-loopback-fixture"))]
#[test]
fn b3_live_upload_actual_preflight_selects_only_stored_protocol_sha1(){
    use std::net::TcpListener;
    let data=b"owned fixture repeated source bytes, compressible\n".repeat(2048);
    let raw_sha1=hex(&protocol_digest::Sha1::digest(&data));
    for (compress,name,transformed,reuse,owned) in [(false,"a.txt",false,false,false),(true,"a.txt",true,false,false),(true,"a.zip",false,false,false),(false,"a.txt",false,true,false),(false,"manifest.bin",false,false,true)]{
        eprintln!("WPS_OWNED_RAPID_CASE compress={compress} name={name} transformed={transformed} reuse={reuse} owned={owned}");
        let socket=TcpListener::bind(("127.0.0.1",0)).unwrap();socket.set_nonblocking(true).unwrap();
        let config=crate::config::Config::wps().with_option("transform_compress",if compress{"gzip"}else{"off"});
        let client=WpsClient::from_owned_transformed_fixture(&socket,&config).unwrap();
        let source=tempfile::NamedTempFile::new().unwrap();
        source.as_file().set_len(0).unwrap();
        let mut writer=source.as_file().try_clone().unwrap();writer.write_all(&data).unwrap();writer.flush().unwrap();drop(writer);
        let owner=source.path().to_owned();let file=File::open(&owner).unwrap();
        let stable=cloudsync_transfer_io::source::StableSource::open_caller_path(&owner).unwrap();
        let identity=LogicalUploadIdentity::new(data.len() as u64,blake3::hash(&data));
        // Owned synthetic rapid-hit protocol: capture actual first request,
        // then independently check the exact stored digest sent on ticket
        // and commit. Only these three local control requests are accepted.
        let server=std::thread::spawn(move||->Result<BTreeMap<String,String>>{
            let mut query=BTreeMap::<String,String>::new();
            for phase in 0..3{
                let deadline=Instant::now()+Duration::from_secs(8);
                let (mut stream,peer)=loop{
                    match socket.accept(){
                        Ok(v)=>break v,
                        Err(e) if e.kind()==std::io::ErrorKind::WouldBlock&&Instant::now()<deadline=>std::thread::sleep(Duration::from_millis(10)),
                        Err(e)=>return Err(e.into()),
                    }
                };
                ensure!(peer.ip().is_loopback(),"nonlocal fixture peer");
                // The listener remains nonblocking for the acceptance
                // deadline; its accepted Windows stream can inherit that
                // mode. The fixture itself uses blocking exact read/write.
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                let mut headers=Vec::new();
                while !headers.ends_with(b"\r\n\r\n"){
                    ensure!(headers.len()<8192,"fixture headers too large");let mut byte=[0u8;1];stream.read_exact(&mut byte)?;headers.push(byte[0]);
                }
                let request=std::str::from_utf8(&headers)?;
                let line=request.lines().next().context("fixture request missing")?;
                let content_len=request.lines().find_map(|line|line.split_once(':').filter(|(key,_)|key.eq_ignore_ascii_case("Content-Length")).map(|(_,v)|v.trim().parse::<usize>())).transpose()?.unwrap_or(0);
                ensure!(content_len<=8192&&(phase==0||content_len>0),"fixture request body length invalid at phase {phase}");
                let mut payload=vec![0u8;content_len];stream.read_exact(&mut payload)?;
                let body=match phase{
                    0=>{
                        let target=line.strip_prefix("GET ").and_then(|v|v.strip_suffix(" HTTP/1.1")).context("unexpected fixture request")?;
                        let url=reqwest::Url::parse(&format!("http://127.0.0.1{target}"))?;
                        ensure!(url.path()=="/api/v5/files/rapidupload","expected rapid preflight");
                        query=url.query_pairs().map(|(k,v)|(k.into_owned(),v.into_owned())).collect();
                        json!({"result":"ok","store":"fixture","etag":"fixture-etag","key":"fixture-key"})
                    }
                    1=>{
                        ensure!(line=="PUT /api/v5/files/upload/create_update HTTP/1.1","unexpected fixture ticket request: {line}");
                        let ticket:Value=serde_json::from_slice(&payload)?;
                        ensure!(ticket["sha1"].as_str()==Some(query["sha1"].as_str())
                            &&ticket["size"].as_str()==Some(query["size"].as_str()),"fixture ticket stored identity differs: actual size={} expected={}",ticket["size"],query["size"]);
                        json!({"result":"ok"})
                    }
                    _=>{
                        ensure!(line=="POST /api/v5/files/file HTTP/1.1","unexpected fixture commit request: {line}");
                        let commit:Value=serde_json::from_slice(&payload)?;
                        let size=query["size"].parse::<u64>()?;
                        ensure!(commit["sha1"].as_str()==Some(query["sha1"].as_str())
                            &&commit["size"].as_u64()==Some(size),"fixture commit stored identity differs: actual size={} expected={}",commit["size"],size);
                        json!({"id":71,"fver":2,"groupid":1,"parentid":7,"fname":name,"fsize":size,"fsha":query["sha1"],"ftype":"file"})
                    }
                }.to_string();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len())?;
                stream.write_all(body.as_bytes())?;
            }
            Ok(query)
        });
        HELD_WIRE_PREHASHES.with(|n|n.set(0));
        let guard=||->Result<()>{Ok(())};
        let reopen=std::sync::Arc::new(move||Ok(File::open(&owner)?));
        let result=if owned{
            client.upload_owned_raw_bytes_b3_observed(1,7,name,data.clone(),identity).map(|out|(out,"plain"))
        }else if reuse{
            let observed=ObservedRawWireSha1::observe(&stable).unwrap();
            assert_eq!(observed.logical(),identity);
            assert_eq!(observed.sha1(),raw_sha1);
            client.upload_ordinary_live_source_b3_with_raw_observation(1,7,name,name,&stable,&observed,None,None,false,&guard,reopen,false)
        }else{
            client.upload_ordinary_live_source_b3_observed_with_codec(1,7,name,name,&file,identity,None,None,false,&guard,reopen,false)
        };
        // Always report the real mock failure before panicking on the
        // client's generic incomplete-response category. Never mask either.
        let query=server.join().expect("owned rapid fixture server panicked").unwrap_or_else(|server_error|
            panic!("owned rapid fixture server: {server_error:#}; client result: {result:?}"));
        let (outcome,codec)=result.unwrap();
        let actual=outcome.commit_identity_hint.as_ref().unwrap();
        assert_eq!((actual.file_id,actual.version),(71,2));
        assert_eq!(outcome.stored_sha1,query["sha1"]);
        assert_eq!(outcome.stored_size,query["size"].parse::<u64>().unwrap());
        assert_eq!(codec,if transformed{"gzip"}else{"plain"});
        // No held clear SHA1 on transformed path. Raw and adaptive skip
        // each use the original one protocol prehash pass, never two.
        assert_eq!(HELD_WIRE_PREHASHES.with(|n|n.get()),if transformed||owned{0}else{1});
        let wire_size=query["size"].parse::<u64>().unwrap();
        if transformed{assert!(wire_size<identity.bytes());assert_ne!(query["sha1"],raw_sha1);}
        else{assert_eq!(wire_size,identity.bytes());assert_eq!(query["sha1"],raw_sha1);}
        assert_eq!(query["sha1"].len(),40);
        assert_eq!(query["sha256"].len(),64);
        assert_eq!(query["md5"].len(),32);
    }
}
#[cfg(all(test,feature="owned-wps-loopback-fixture"))]
#[test]
fn b3_live_upload_rejects_changed_logical_bytes_before_any_transport(){
    let socket=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let client=WpsClient::from_owned_loopback_fixture(&socket).unwrap();
    let mut file=tempfile::tempfile().unwrap();file.write_all(b"actual").unwrap();
    let identity=LogicalUploadIdentity::new(6,blake3::hash(b"forged"));
    let guard=||->Result<()>{Ok(())};
    let reopen=std::sync::Arc::new(||->Result<File>{panic!("raw preflight must not request another named source")});
    let failure=client.upload_ordinary_live_source_b3_observed_with_codec(1,7,"a.bin","a.bin",&file,identity,None,None,false,&guard,reopen,false).unwrap_err();
    assert!(is_unpublished_upload_error(&failure));
    assert!(matches!(socket.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
}
#[cfg(all(test,feature="owned-wps-loopback-fixture"))]
#[test]
fn owned_raw_generated_bytes_reject_forged_blake3_before_any_transport(){
    let socket=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let client=WpsClient::from_owned_loopback_fixture(&socket).unwrap();
    let failure=client.upload_owned_raw_bytes_b3_observed(1,7,"manifest.bin",b"actual".to_vec(),LogicalUploadIdentity::new(6,blake3::hash(b"forged"))).unwrap_err();
    assert!(is_unpublished_upload_error(&failure));
    let too_large=vec![0u8;16*1024*1024+65537];
    let claimed=LogicalUploadIdentity::new(too_large.len() as u64,blake3::hash(b"unused"));
    assert!(client.upload_owned_raw_bytes_b3_observed(1,7,"oversize.bin",too_large,claimed).is_err());
    assert!(matches!(socket.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
}
#[cfg(all(test,feature="owned-wps-loopback-fixture"))]
#[test]
fn raw_wire_observation_rejects_foreign_same_bytes_source_generation(){
    let socket=std::net::TcpListener::bind(("127.0.0.1",0)).unwrap();socket.set_nonblocking(true).unwrap();
    let client=WpsClient::from_owned_loopback_fixture(&socket).unwrap();
    let temp=tempfile::tempdir().unwrap();
    let a=temp.path().join("a");let b=temp.path().join("b");
    fs::write(&a,b"same").unwrap();fs::write(&b,b"same").unwrap();
    let a=cloudsync_transfer_io::source::StableSource::open_caller_path(&a).unwrap();
    let b=cloudsync_transfer_io::source::StableSource::open_caller_path(&b).unwrap();
    let observed=ObservedRawWireSha1::observe(&a).unwrap();
    let guard=||->Result<()>{Ok(())};
    let reopen=std::sync::Arc::new(||->Result<File>{panic!("foreign observation must not open reader")});
    let failure=client.upload_ordinary_live_source_b3_with_raw_observation(1,7,"b","b",&b,&observed,None,None,false,&guard,reopen,false).unwrap_err();
    assert!(is_unpublished_upload_error(&failure));
    assert!(matches!(socket.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
}
#[cfg(test)]
#[test]
fn postcommit_source_uncertainty_is_never_unpublished(){
    let err:anyhow::Error=PostCommitSourceUncertain{observed:ObservedUploadOutcome{file:None,commit_identity_hint:Some(CommitIdentityHint{file_id:7,version:2,group_id:Some(1),parent_id:Some(0),name:None,size:Some(5),sha1:None}),stored_size:5,stored_sha1:String::new()}}.into();
    assert!(!is_unpublished_upload_error(&err));
    let receipt=err.downcast_ref::<PostCommitSourceUncertain>().unwrap();
    assert_eq!(receipt.observed.commit_identity_hint.as_ref().unwrap().file_id,7);
}
pub fn is_unpublished_upload_error(error:&anyhow::Error)->bool {
    error.is::<UnpublishedUpload>()
}
#[derive(Debug)]
struct NamespaceUnchanged;
impl std::fmt::Display for NamespaceUnchanged {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result {
        f.write_str("WPS has not carried out the rename or move")
    }
}
/// A rename or move that was never sent, or that WPS answered with a refusal.
/// A lost or unclear answer is neither.
pub fn is_namespace_unchanged_error(error:&anyhow::Error)->bool {
    error.is::<NamespaceUnchanged>()
}
/// Only a known-unpublished allocation cooldown is a file-local deferral.
/// A raw retry clock error after ambiguous commit is not replay authorization.
pub fn is_allocation_retry_deferred(error:&anyhow::Error)->bool{
    is_unpublished_upload_error(error)&&error.is::<cloudsync_workspace_state::allocation_retry::RetryDeferred>()
}


/// True only when direct PUT ticket header validation failed strictly before
/// any storage PUT request was transmitted.
pub fn is_pre_upload_ticket_fault(error:&anyhow::Error)->bool{
    error.chain().any(|e|e.downcast_ref::<StorageTicketHeaderFault>().is_some_and(|f|f.phase==StorageTicketHeaderPhase::DirectPut))
}
#[derive(Debug)]
struct DirectResponseSelectorFault;
impl std::fmt::Display for DirectResponseSelectorFault{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str("WPS upload response rejected: phase=direct-response reason=selector-contradiction")
    }
}
impl std::error::Error for DirectResponseSelectorFault{}
// Preserve existing literal JSON member and pointer lookup, plus the documented
// body.<one key> and two response header selectors. Conflicting representations
// are not a commit identity. Never forward headers or use a provider message.
fn ordinary_direct_response_arg(selector:&str,json:&Value,headers:&reqwest::header::HeaderMap,etag:bool)->Result<String>{
    // An empty key selector means the commit intentionally discards the key.
    // Ignore irrelevant response-key headers; ETag is always required.
    if !etag&&selector.is_empty(){return Ok(String::new())}
    let normalize=|s:&str|if etag{normalize_etag(s)}else{s.trim().to_owned()};
    let standard=if etag{"etag"}else{"x-obs-save-key"};
    let values=headers.get_all(standard);let mut iter=values.iter();
    let fallback=iter.next().map(|v|v.to_str().map(normalize).map_err(|_|DirectResponseSelectorFault)).transpose()?.unwrap_or_default();
    ensure!(iter.next().is_none(),DirectResponseSelectorFault);
    let old=if selector.is_empty(){None}else if selector.starts_with('/') {json.pointer(selector)} else {json.get(selector)};
    let literal=old.and_then(Value::as_str).map(normalize).unwrap_or_default();
    let selected=if let Some((prefix,field))=selector.split_once('.') {
        if prefix.eq_ignore_ascii_case("body"){
            let field=field.trim();
            if !field.is_empty()&&field.len()<=128&&field.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-')){
                json.get(field).and_then(Value::as_str).map(normalize).unwrap_or_default()
            }else{String::new()}
        }else if prefix.eq_ignore_ascii_case("header")&&field.trim().eq_ignore_ascii_case(standard){
            fallback.clone()
        }else{String::new()}
    }else{String::new()};
    ensure!(selected.is_empty()||literal.is_empty()||selected==literal,DirectResponseSelectorFault);
    let exact=if selected.is_empty(){literal}else{selected};
    ensure!(exact.is_empty()||fallback.is_empty()||exact==fallback,DirectResponseSelectorFault);
    Ok(if exact.is_empty(){fallback}else{exact})
}

// KS3 may retain the header selector even when the signed directive
// explicitly moves the new filename to the response body. It remains an
// opaque storage key, never a source for the local content digest.
fn direct_storage_key(ticket:&UploadTicket,body:&Value,headers:&reqwest::header::HeaderMap)->Result<String>{
    let selector=&ticket.response.args_key;
    let key=ordinary_direct_response_arg(selector,body,headers,false)?;
    if ticket.store!="ks3" || !selector.eq_ignore_ascii_case("header.newfilename"){
        return Ok(key);
    }
    if !ticket.request.headers.iter().any(|(k,v)|k.eq_ignore_ascii_case("x-kss-newfilename-in-body") && v=="true"){
        // The ordinary KS3 selector names this response header explicitly.
        // Preserve the legacy literal/OBS fallback when it is absent; a
        // present header must be unique and agree with any such fallback.
        let mut names=headers.get_all("newfilename").iter();
        let Some(name)=names.next() else{return Ok(key)};
        let selected=name.to_str().map_err(|_|DirectResponseSelectorFault)?;
        ensure!(names.next().is_none() && !selected.is_empty() && selected.len()<=1024 &&
            selected.bytes().all(|b|b.is_ascii_graphic()) &&
            (key.is_empty() || key==selected),DirectResponseSelectorFault);
        return Ok(selected.to_owned());
    }
    let selected=body.get("newfilename").and_then(Value::as_str).ok_or(DirectResponseSelectorFault)?;
    ensure!(!selected.is_empty() && selected.len()<=1024 && selected.bytes().all(|b|b.is_ascii_graphic()) &&
        (key.is_empty() || key==selected),DirectResponseSelectorFault);
    let mut names=headers.get_all("newfilename").iter();
    if let Some(name)=names.next(){
        ensure!(name.as_bytes()==selected.as_bytes() && names.next().is_none(),DirectResponseSelectorFault);
    }
    Ok(selected.to_owned())
}

// Raw direct PUT uses the provider's signed representation metadata exactly.
fn direct_raw_content_type(value:&str)->bool{
    if value.is_empty()||value.len()>256||value.trim()!=value||value.contains(',')||
        !value.bytes().all(|b|(0x20..=0x7e).contains(&b)){return false}
    // mime_guess already reexports the pinned mime parser; no new dependency.
    let Ok(parsed)=value.parse::<mime_guess::Mime>() else{return false};
    if parsed.type_().as_str().eq_ignore_ascii_case("multipart")||parsed.essence_str().contains('*'){return false}
    // Allow no parameters or exactly one bounded charset. Other parameters,
    // multipart framing, duplicate parameters and lists remain unsupported.
    let mut count=0;
    for (name,charset) in parsed.params(){
        count+=1;
        let charset=charset.as_str();
        if count!=1||!name.as_str().eq_ignore_ascii_case("charset")||charset.is_empty()||charset.len()>40||
            !charset.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.')){return false}
    }
    value.bytes().filter(|b|*b==b';').count()==count
}
fn direct_ticket_content_type(headers:&[(String,String)])->&str{
    headers.iter().find(|(name,_)|name=="content-type").map(|(_,value)|value.as_str()).unwrap_or("application/octet-stream")
}
fn block_ticket_headers(ticket:&Value,size:u64,md5_b64:&str,merge:bool,require_md5_with_kss:bool)->Result<Vec<(String,String)>>{
    block_ticket_headers_with_store(ticket,None,size,md5_b64,merge,require_md5_with_kss)
}
fn block_ticket_headers_with_store(ticket:&Value,session_store:Option<&str>,size:u64,md5_b64:&str,merge:bool,require_md5_with_kss:bool)->Result<Vec<(String,String)>>{
    use StorageTicketHeaderReason as Reason;
    let phase=if merge{StorageTicketHeaderPhase::BlockMerge}else if require_md5_with_kss{StorageTicketHeaderPhase::BlockPart}else{StorageTicketHeaderPhase::DirectPut};
    let store=StorageTicketStore::from_ticket_or_session(ticket,session_store);
    let fault=|reason|StorageTicketHeaderFault{phase,store,reason};
    let mut seen=BTreeSet::new();let mut result=Vec::new();
    if let Some(headers)=ticket.pointer("/request/headers"){
        let headers=headers.as_object().ok_or_else(||fault(Reason::HeadersShape))?;
        if headers.len()>12{return Err(fault(Reason::HeaderCount).into());}
        for (name,value) in headers{
            let name=name.to_ascii_lowercase();let value=value.as_str().ok_or_else(||fault(Reason::ValueShape))?;
            if !seen.insert(name.clone()){return Err(fault(Reason::DuplicateName).into());}
            if value.len()>8192||!value.bytes().all(|b|(0x20..=0x7e).contains(&b)){return Err(fault(Reason::ValueBounds).into());}
            let rejected=match name.as_str(){
                // WPS KS3 direct PUT tickets sign these exact directives.
                "x-kss-newfilename-in-body" | "x-kss-server-side-encryption"
                    if phase == StorageTicketHeaderPhase::DirectPut && store == StorageTicketStore::Ks3 &&
                       matches!((name.as_str(), value), ("x-kss-newfilename-in-body", "true") |
                           ("x-kss-server-side-encryption", "AES256")) => None,
                // Live WPS 365 KS3 upload tickets include signed cross-region
                // replication and auto-compress hints (`true|false`).
                "x-kss-meta-skipcrr" | "x-kss-auto-compress"
                    if matches!(store, StorageTicketStore::Ks3 | StorageTicketStore::BigKs3)
                        && matches!(value, "true" | "false") => None,
                // Live WPS 365 OBS (obscn) URL-signed upload tickets include
                // `x-obs-meta-skipcrr: true|false` without an Authorization header.
                "x-obs-meta-skipcrr"
                    if store == StorageTicketStore::Obscn
                        && matches!(value, "true" | "false") => None,
                "authorization"=> (!canonical_kss_authorization(value)).then_some(Reason::AuthorizationSignature),
                "x-kss-date"=> (!canonical_kss_date(value)).then_some(Reason::KssDate),
                // Live WPS bigks3 CompleteMultipartUpload tickets sign an empty Content-MD5
                // slot while emitting `"Content-MD5": ""` in request.headers.
                "content-md5"=> (value!=md5_b64 && !(merge && value.is_empty())).then_some(Reason::ContentMd5),
                "content-length"=> (value!=size.to_string()).then_some(Reason::ContentLength),
                "content-type"=> (!if merge{matches!(value,"application/octet-stream"|"application/xml"|"text/xml")}
                    else if phase==StorageTicketHeaderPhase::DirectPut{direct_raw_content_type(value)}
                    else{value=="application/octet-stream"}).then_some(Reason::ContentType),
                "cookie"|"proxy-authorization"=>Some(Reason::CredentialHeader),
                _ if name.starts_with("x-amz-")||name.starts_with("x-obs-")||name.starts_with("x-cos-")||name.starts_with("x-oss-")=>Some(Reason::OtherStorageSignatureHeader),
                _=>Some(Reason::UnknownHeader),
            };
            if let Some(reason)=rejected{return Err(fault(reason).into());}
            result.push((name,value.to_owned()));
        }
    }
    if (seen.contains("x-kss-newfilename-in-body")
        || seen.contains("x-kss-server-side-encryption")
        || seen.contains("x-kss-meta-skipcrr")
        || seen.contains("x-kss-auto-compress"))
        && !seen.contains("authorization") {
        return Err(fault(Reason::SignatureFieldsIncomplete).into());
    }
    if seen.contains("authorization")!=seen.contains("x-kss-date")||
        (require_md5_with_kss&&seen.contains("authorization")&&!seen.contains("content-md5")){
        return Err(fault(Reason::SignatureFieldsIncomplete).into());
    }
    Ok(result)
}
fn alternate_upload_ticket_family(value:&Value)->bool{
    // Diagnostic only for a positively explicit non-PUT alternate form.
    // Missing/empty/trimmed PUT and harmless extra fields follow old gates.
    value.get("method").and_then(Value::as_str).is_some_and(|v|!v.trim().is_empty()&&!v.trim().eq_ignore_ascii_case("PUT"))
        &&["put_auth","authorization","date","storekey","upload_id"].iter().any(|name|value.get(*name).is_some())
}
fn direct_ticket_headers(ticket:&UploadTicket,method:&str,size:u64,md5_b64:&str)->Result<Vec<(String,String)>>{
    // The local documentation exposes formData as an untyped map, but does
    // not identify a qualified POST form's exact field semantics. Do not
    // forward unknown form fields; raw PUT and block merge are distinct.
    ensure!(method=="PUT"&&ticket.method.eq_ignore_ascii_case("PUT")&&ticket.request.form_data.is_empty()&&
        !ticket.url.is_empty()&&ticket.url.len()<=16384&&ticket.response.expect_code.len()<=16&&
        ticket.response.expect_code.iter().all(|status|(200..300).contains(status))&&
        ticket.response.args_key.len()<=256&&ticket.response.args_etag.len()<=256,
        "WPS direct signed ticket method or fields unsupported");
    block_ticket_headers(&json!({"store":ticket.store,"request":{"headers":ticket.request.headers}}),size,md5_b64,false,false)
}
fn md5_hex_to_b64(md5_hex:&str)->Result<String>{
    use base64::{engine::general_purpose::STANDARD,Engine as _};
    ensure!(md5_hex.len()==32&&md5_hex.bytes().all(|b|b.is_ascii_hexdigit()),"WPS local MD5 unavailable");
    let mut bytes=[0u8;16];
    for (i,v) in bytes.iter_mut().enumerate(){*v=u8::from_str_radix(&md5_hex[2*i..2*i+2],16)?;}
    Ok(STANDARD.encode(bytes))
}
fn block_ticket_shape(ticket:&Value,method:&str,merge:bool)->Result<()>{
    ensure!(ticket.get("method").and_then(Value::as_str)==Some(method),"WPS block ticket method unavailable");
    ensure!(merge==ticket.pointer("/request/body_data").is_some()&&ticket.pointer("/request/formData").is_none(),"WPS block ticket body shape unavailable");
    if let Some(value)=ticket.pointer("/request/body_type"){ensure!(value.as_str()==Some(if merge{"data"}else{"file"}),"WPS block ticket body type differs");}
    let singular=ticket.pointer("/response/arg_etag");let plural=ticket.pointer("/response/args_etag");
    ensure!(singular.is_none()||plural.is_none(),"WPS block ticket ETag selector ambiguous");
    if let Some(value)=singular.or(plural){
        ensure!(value.as_str()==Some(if merge{"body.CompleteMultipartUploadResult.ETag"}else{"header.ETag"}),"WPS block ticket ETag selector unsupported");
    }
    Ok(())
}
fn block_storage_ticket<'a>(owner:&WpsClient,upload_id:&str,part:Option<u64>,ticket:&'a Value,session_store:Option<&str>,method:&str,size:u64,md5_b64:&str,merge:bool)->Result<(&'a str,Vec<(String,String)>)>{
    if let (Some(ts),Some(ss))=(
        ticket.get("store").and_then(Value::as_str).filter(|s|!s.is_empty()),
        session_store.filter(|s|!s.is_empty()),
    ){
        ensure!(ts==ss,"WPS block ticket store differs from session store");
    }
    block_ticket_shape(ticket,method,merge)?;
    let headers=block_ticket_headers_with_store(ticket,session_store,size,md5_b64,merge,!merge)?;
    let raw=ticket.get("url").and_then(Value::as_str).context("WPS block signed address unavailable")?;
    #[cfg(feature="owned-wps-loopback-fixture")]
    if owner.is_owned_loopback_fixture(){
        owner.enforce_owned_fixture_url(raw)?;
        ensure!(upload_id.starts_with("block-session-")&&upload_id.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'),
            "WPS fixture block id invalid");
        let suffix=match (part,merge){
            (Some(n),false) if n>0=>format!("part/{n}"),
            (None,true)=>"merge".to_owned(),
            _=>bail!("WPS fixture block operation invalid"),
        };
        ensure!(raw==format!("{}/block-storage/{upload_id}/{suffix}",owner.drive_base),
            "WPS fixture block destination differs");
    }
    let _=(owner,upload_id,part);
    Ok((raw,headers))
}

fn block_storage_request(owner:&WpsClient,upload_id:&str,part:Option<u64>,ticket:&Value,session_store:Option<&str>,method:&str,size:u64,md5_b64:&str,merge:bool)->Result<reqwest::RequestBuilder>{
    owner.require_current_connection_policy()?;
    let (raw,headers)=block_storage_ticket(owner,upload_id,part,ticket,session_store,method,size,md5_b64,merge)?;
    let client=if owner.is_owned_loopback_fixture(){owner.http.clone()}else{seed_only_provider_storage_client(raw,owner.connection_security)?};
    let mut req=client.request(if merge{Method::POST}else{Method::PUT},raw);
    if !headers.iter().any(|(name,_)|name.eq_ignore_ascii_case("content-length")){
        req=req.header(reqwest::header::CONTENT_LENGTH,size);
    }
    for (name,value) in headers{req=req.header(name,value);}
    Ok(req)
}
fn wps_block_geometry(size:u64,min_part:u64,max_part:u64,max_parts:u64)->Result<(u64,u64)>{
    ensure!(size>0&&min_part>0&&max_part>=min_part&&max_part<=5*1024*1024*1024&&max_parts>0&&max_parts<=10_000,
        "WPS block limits unavailable");
    let need=size.div_ceil(max_parts);
    let part_size=min_part.max(10*1024*1024).min(max_part).max(need);
    ensure!(part_size>=min_part&&part_size<=max_part,"WPS block object exceeds supplied limit");
    let count=size.div_ceil(part_size);
    ensure!(count>0&&count<=max_parts,"WPS block part count exceeds supplied limit");
    Ok((part_size,count))
}
// Geometry reference checked by the local unit test; create responses use
// wps_block_geometry in the production block path.
#[cfg(test)]
fn validate_cached_block_geometry(size:u64,part_size:u64,count:u64)->Result<()>{
    ensure!(size>0&&part_size>0&&part_size<=5*1024*1024*1024&&count>0&&count<=10_000,
        "WPS cached block limits unavailable");
    ensure!(count==size.div_ceil(part_size),"WPS cached block geometry differs");
    Ok(())
}
fn commit_response_sha1(json:&Value,local_sha1:&str)->Result<String>{
    ensure!(local_sha1.len()==40&&local_sha1.bytes().all(|b|b.is_ascii_hexdigit()),"WPS local upload SHA1 unavailable");
    if let Some(value)=json.get("sha1"){
        let value=value.as_str().context("WPS storage SHA1 malformed")?;
        ensure!(value.len()==40&&value.bytes().all(|b|b.is_ascii_hexdigit())&&value.eq_ignore_ascii_case(local_sha1),"WPS storage SHA1 differs");
    }
    Ok(local_sha1.to_owned())
}
const SEED_ONLY_MAX_UPLOAD_BYTES:u64=20*1024*1024;
fn read_seed_only_upload_payload(reader:impl Read,expected_size:u64,expected_hash:&str)->Result<Vec<u8>>{
    ensure!(expected_size<SEED_ONLY_MAX_UPLOAD_BYTES&&expected_hash.len()==64&&expected_hash.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),
        "saved-seed upload expected identity unavailable");
    let mut bytes=Vec::with_capacity(expected_size as usize);
    reader.take(expected_size+1).read_to_end(&mut bytes).map_err(|_|anyhow!("saved-seed held upload read failed"))?;
    ensure!(bytes.len() as u64==expected_size&&blake3::hash(&bytes).to_hex().as_str()==expected_hash,
        "saved-seed held upload identity mismatch");
    Ok(bytes)
}
fn check_seed_only_upload_ticket(ticket:&UploadTicket,method:&str)->Result<()>{
    ensure!(matches!(method,"PUT"|"POST")&&!ticket.method.trim().is_empty()&&ticket.url.len()<=16384&&
        ticket.request.headers.len()<=64&&ticket.request.form_data.len()<=128&&ticket.response.expect_code.len()<=16&&
        ticket.response.expect_code.iter().all(|code|(200..300).contains(code))&&
        ticket.response.args_key.len()<=256&&ticket.response.args_etag.len()<=256,
        "saved-seed upload ticket shape unavailable");
    let mut names=BTreeSet::new();let mut total=0usize;
    for (key,value) in &ticket.request.headers{
        let name=key.to_ascii_lowercase();
        ensure!(key.len()<=128&&value.len()<=16384&&reqwest::header::HeaderName::from_bytes(key.as_bytes()).is_ok()&&
            reqwest::header::HeaderValue::from_str(value).is_ok()&&names.insert(name.clone()),
            "saved-seed upload ticket header shape unavailable");
        // No implicit vendor Authorization credential or duplicate of the
        // request's own framing/agent headers. A future vendor-specific auth
        // route requires a separately qualified exact ticket scheme/authority.
        ensure!(!matches!(name.as_str(),"authorization"|"cookie"|"cookie2"|"set-cookie"|"host"|"proxy-authorization"|"proxy-connection"|"connection"|
            "content-length"|"content-type"|"user-agent"|"transfer-encoding"|"te"|"trailer"|"upgrade"|"expect"|"forwarded"|"x-original-url"|"x-rewrite-url")&&
            !name.starts_with("x-forwarded-"),"saved-seed upload ticket routing, reserved or credential header refused");
        total=total.checked_add(key.len()+value.len()).context("saved-seed ticket header size overflow")?;
        ensure!(total<=65536,"saved-seed ticket headers exceed bound");
    }
    ensure!(method=="POST"||ticket.request.form_data.is_empty(),"saved-seed upload form requires POST");
    // These are the actual normalized outgoing maps. Earlier JSON Value /
    // BTreeMap decoding may already have folded identical raw keys; this is
    // not a claim to reject duplicate key spellings in the raw JSON wire.
    names.clear();total=0;
    for (key,value) in &ticket.request.form_data{
        let name=key.to_ascii_lowercase();
        ensure!(!key.is_empty()&&key.len()<=128&&key.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'))&&
            name!="file"&&names.insert(name)&&value.len()<=65536,
            "saved-seed upload ticket form field refused");
        total=total.checked_add(key.len()+value.len()).context("saved-seed ticket form size overflow")?;
        ensure!(total<=262144,"saved-seed ticket form exceeds bound");
    }
    Ok(())
}
// Dynamic authority is deliberately URL-signed PUT only until the precise
// v5 returned vendor signature/form scheme is independently documented.
// The only ticket headers accepted are ordinary content facts that we derive
// from the held synthetic bytes. Never forward any opaque ticket credential.
fn check_seed_only_provider_signed_ticket(ticket:&UploadTicket,method:&str,expected_size:u64,expected_md5:&str)->Result<bool>{
    seed_only_dynamic_check(method=="PUT"&&ticket.method.trim().eq_ignore_ascii_case("PUT")&&ticket.request.form_data.is_empty()&&
        ticket.request.headers.len()<=3&&ticket.response.expect_code.len()<=16&&
        ticket.response.expect_code.iter().all(|code|(200..300).contains(code))&&
        ticket.response.args_key.len()<=256&&ticket.response.args_etag.len()<=256,
        SeedOnlyStorageFault::TicketUnsupported)?;
    seed_only_dynamic_check(!ticket.url.is_empty()&&ticket.url.len()<=16384,SeedOnlyStorageFault::UrlUnqualified)?;
    let mut seen=BTreeSet::new();let mut include_md5=false;
    let size=expected_size.to_string();
    for (key,value) in &ticket.request.headers{
        let name=key.to_ascii_lowercase();
        seed_only_dynamic_check(seen.insert(name.clone()),SeedOnlyStorageFault::TicketUnsupported)?;
        let exact=match name.as_str(){
            "content-type"=>value=="application/octet-stream",
            "content-length"=>value==&size,
            "content-md5"=>{include_md5=true;value==expected_md5},
            _=>false,
        };
        seed_only_dynamic_check(exact,SeedOnlyStorageFault::TicketUnsupported)?;
    }
    Ok(include_md5)
}
fn read_seed_only_storage_response(response:cloudsync_transfer_io::http::Response)->Result<Vec<u8>>{
    let advertised={
        let all=response.headers().get_all(CONTENT_LENGTH);
        let mut lengths=all.iter();
        let n=match lengths.next(){
            Some(raw)=>Some(raw.to_str().ok().and_then(|v|v.parse::<u64>().ok()).context("saved-seed storage response length invalid")?),
            None=>None,
        };
        ensure!(lengths.next().is_none(),"saved-seed storage response length ambiguous");n
    };
    read_seed_only_metadata_body(response,advertised)
}
fn parse_enable_rapid_upload(value:Option<&str>)->Result<bool>{
    match value {
        None|Some("true")=>Ok(true),
        Some("false")=>Ok(false),
        _=>bail!("invalid WPS enable_rapid_upload; expected true or false"),
    }
}

/// Server ignored a Range request. Only this answer may cause an ordinary
/// whole-object fallback. A malformed or inconsistent 206 remains an error.
#[derive(Debug)]
pub struct RangeIgnored;
impl std::fmt::Display for RangeIgnored {
    fn fmt(&self, f:&mut std::fmt::Formatter<'_>)->std::fmt::Result { f.write_str("WPS storage does not support byte ranges") }
}
impl std::error::Error for RangeIgnored {}

#[path="upload_fault.rs"]
mod upload_fault;
pub use upload_fault::UploadFault;
#[path="parallel_ranges.rs"]
mod parallel_ranges;
pub use parallel_ranges::{RangePressure,RangeSession};
#[path="parallel_parts.rs"]
mod parallel_parts;

pub type StateJournalLocalExcludedProof=Arc<dyn Fn(&Path,&File,bool)->Result<()>+Send+Sync>;
pub struct WpsClient {
    http: Client,
    connection_security: ConnectionSecurity,
    connection_config_stale: AtomicBool,
    strict_control_http: std::sync::OnceLock<Client>,
    transfer_threads: std::sync::RwLock<Arc<dyn Fn(u64) -> usize + Send + Sync>>,
    block_contention: Mutex<Option<Instant>>,
    rejected_parallel_parts: AtomicU32,
    media_http: std::sync::OnceLock<Client>,
    #[cfg(feature="owned-wps-loopback-fixture")]
    owned_fixture_listener:Option<std::net::TcpListener>,
    drive_base: String,
    account_base: String,
    plus_base: String,
    user_agent: String,
    cookie: Mutex<String>,
    source_hash: String,
    state_path: Option<PathBuf>,
    state_journal_local_proof:std::sync::OnceLock<StateJournalLocalExcludedProof>,
    // Explicit single-pass seed use only. Keep state_path for unrelated block
    // cache/staging, but never read/write a session cache or rotate this seed.
    seed_only_ephemeral: bool,
    enable_rapid_upload:bool,
    seed_only_storage_hosts:Vec<String>,
    seed_only_provider_signed_storage:bool,
    next_refresh: Mutex<SystemTime>,
    retry_delay: Mutex<Duration>,
    refresh_lock: tokio::sync::Mutex<()>,
    failures: AtomicU32,
    nwafu: Option<NwafuLoginRequest>,
    /// Native WPS email/password login (browser helper). Preferred over NWAFU
    /// credentials when both are configured; an explicit cookie still wins.
    wps_email: Option<WpsEmailLoginRequest>,
    transforms: std::sync::RwLock<(Option<TransformV2>, Option<TransformPolicyV2>)>,
    /// True when a fresh credential login (NWAFU or email/password) was just
    /// performed, so callers do not immediately spend another login on a
    /// proactive grant refresh.
    just_logged_in: AtomicBool,
    /// True when `ensure_fresh` already attempted a renewal (and, in NWAFU /
    /// email mode, a full re-login) before the current request.
    last_refresh_failed: AtomicBool,
    /// Completion counter for renewal/login attempts. Concurrent callers
    /// capture it before waiting on `refresh_lock`; a changed value after
    /// acquiring the lock means another thread already attempted the refresh,
    /// so no duplicate `grant_token` / helper login is performed.
    refresh_serial: AtomicU64,
    // Opt-in host synchronization invariant. Generic SDK clients keep their
    // existing login/refresh/cache contract unless they explicitly bind.
    sync_account: Mutex<Option<SyncAccountIdentity>>,
    sync_account_unverified: AtomicBool,
}

impl WpsClient {
    /// An explicit bound per file. SDK users that do not opt in stay serial.
    pub fn set_transfer_schedule(&self, schedule: impl Fn(u64) -> usize + Send + Sync + 'static) {
        *self.transfer_threads.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(schedule);
    }

    // Scoped to this client. Keep sibling files and downloads independent.
    /// Only explicit rejections of concurrently submitted storage parts.
    /// Transport uncertainty, file conflicts and control failures do not count.
    pub fn take_part_rejections(&self) -> u32 {
        self.rejected_parallel_parts.swap(0, Ordering::AcqRel)
    }

    fn note_block_contention(&self, count: usize) {
        self.rejected_parallel_parts.fetch_add(count as u32, Ordering::AcqRel);
        *self.block_contention.lock().unwrap_or_else(|e|e.into_inner()) = Some(Instant::now());
    }

    pub fn serial_block_uploads(&self) -> bool {
        self.block_contention.lock().unwrap_or_else(|e|e.into_inner())
            .is_some_and(|stamp|stamp.elapsed() < Duration::from_secs(15 * 60))
    }

    pub fn transfer_threads(&self, size: u64) -> usize {
        let schedule = self.transfer_threads.read().unwrap_or_else(|e| e.into_inner()).clone();
        schedule(size).clamp(1, 16)
    }
    // Debug-only integration fixture constructor. No config, environment,
    // account login, state cache, real cookie, DNS or caller URL is accepted.
    // A cloned already-bound listener retains the exact owned local port.
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[doc(hidden)]
    pub fn from_owned_loopback_fixture(listener:&std::net::TcpListener)->Result<Self>{
        Self::from_owned_loopback_fixture_with_rapid(listener,true)
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[doc(hidden)]
    pub fn from_owned_loopback_fixture_with_rapid(listener:&std::net::TcpListener,enable_rapid_upload:bool)->Result<Self>{
        Self::owned_fixture_session(listener,enable_rapid_upload,false,false)
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[doc(hidden)]
    pub fn from_owned_second_fixture(listener:&std::net::TcpListener)->Result<Self>{
        Self::owned_fixture_session(listener,true,true,false)
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[doc(hidden)]
    pub fn from_owned_visual_transfer_fixture(listener:&std::net::TcpListener)->Result<Self>{
        // Hashing a GiB in a debug build and pausing for every live Shell
        // sample can outlast the ordinary one-minute synthetic identity.
        // Still fixed, local-only, never refreshed and unavailable in releases.
        Self::owned_fixture_session(listener,false,false,true)
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    fn owned_fixture_session(listener:&std::net::TcpListener,enable_rapid_upload:bool,second:bool,visual:bool)->Result<Self>{
        let addr=listener.local_addr()?;
        ensure!(addr.ip()==std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)&&addr.port()>0,
            "WPS fixture requires an owned IPv4 loopback listener");
        let origin=format!("http://{addr}");
        let cookie=if visual{"wps_sid=test; kso_sid=fixture-fixed; exp=600; nexp=600"}
            else if second{"wps_sid=test; kso_sid=fixture-second; exp=60; nexp=60"}
            else{"wps_sid=test; kso_sid=fixture-fixed; exp=60; nexp=60"};
        let http=Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never()).connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(10)).user_agent(DEFAULT_UA).build()?;
        Ok(Self{
            http,
            connection_security:ConnectionSecurity::default(),
            connection_config_stale:AtomicBool::new(false),
            transfer_threads:std::sync::RwLock::new(Arc::new(|_| 1)),
            block_contention:Mutex::new(None),
            rejected_parallel_parts:AtomicU32::new(0),
            strict_control_http:std::sync::OnceLock::new(),
            media_http:std::sync::OnceLock::new(),
            owned_fixture_listener:Some(listener.try_clone()?),
            drive_base:origin.clone(),account_base:origin.clone(),plus_base:origin,
            user_agent:DEFAULT_UA.into(),cookie:Mutex::new(cookie.into()),
            source_hash:blake3::hash(cookie.as_bytes()).to_hex().to_string(),state_path:None,state_journal_local_proof:std::sync::OnceLock::new(),
            seed_only_ephemeral:false,enable_rapid_upload,seed_only_storage_hosts:Vec::new(),seed_only_provider_signed_storage:false,
            next_refresh:Mutex::new(SystemTime::now()+ttl_or_default(cookie)),
            retry_delay:Mutex::new(DEFAULT_RETRY),refresh_lock: tokio::sync::Mutex::new(()),failures:AtomicU32::new(0),
            nwafu:None,wps_email:None,transforms:std::sync::RwLock::new((None,None)),just_logged_in:AtomicBool::new(false),
            last_refresh_failed:AtomicBool::new(false),refresh_serial:AtomicU64::new(0),
            sync_account:Mutex::new(None),sync_account_unverified:AtomicBool::new(false),
        })
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[doc(hidden)]
    pub fn from_owned_transformed_fixture<C: WpsConfig + ?Sized>(listener:&std::net::TcpListener,config:&C)->Result<Self>{
        let client=Self::from_owned_loopback_fixture(listener)?;
        *client.transforms.write().unwrap_or_else(|e|e.into_inner()) = resolve_transform_and_policy(config)?;
        Ok(client)
    }
    // Explicit synthetic long-payload transform acceptance only. Same owned
    // IPv4 listener, inert cookie, fixed deadline and no renewal. Never used
    // by normal sessions or the ordinary short fixture.
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[doc(hidden)]
    pub fn from_owned_large_transformed_fixture<C: WpsConfig + ?Sized>(listener:&std::net::TcpListener,config:&C)->Result<Self>{
        let client=Self::owned_fixture_session(listener,true,false,true)?;
        *client.transforms.write().unwrap_or_else(|e|e.into_inner()) = resolve_transform_and_policy(config)?;
        Ok(client)
    }
    pub(crate) fn is_owned_loopback_fixture(&self)->bool{
        #[cfg(feature="owned-wps-loopback-fixture")]
        {self.owned_fixture_listener.is_some()}
        #[cfg(not(feature="owned-wps-loopback-fixture"))]
        {false}
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[doc(hidden)]
    pub fn with_owned_block_state(mut self,state:&Path)->Result<Self>{
        ensure!(self.is_owned_loopback_fixture()&&self.state_path.is_none(),"fixture state unavailable");
        self.state_path=Some(state.join("fixture-no-session"));
        Ok(self)
    }
    fn enforce_owned_fixture_url(&self,raw:&str)->Result<()>{
        #[cfg(feature="owned-wps-loopback-fixture")]
        if let Some(listener)=&self.owned_fixture_listener{
            self.ensure_fresh()?;
            let addr=listener.local_addr()?;
            let url=reqwest::Url::parse(raw).context("WPS fixture URL invalid")?;
            let origin=format!("http://{addr}");
            ensure!(raw==origin||raw.strip_prefix(&origin).is_some_and(|tail|tail.starts_with('/')),
                "WPS fixture raw origin differs");
            ensure!(addr.ip()==std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)&&addr.port()>0&&
             url.scheme()=="http"&&url.host_str()==Some("127.0.0.1")&&url.port()==Some(addr.port())&&
             url.username().is_empty()&&url.password().is_none()&&url.fragment().is_none(),
             "WPS fixture destination is not its retained loopback listener");
        }
        let _=raw;
        Ok(())
    }
    fn ordinary_control_origin(&self)->Result<&str>{
        ensure!(!self.seed_only_ephemeral,"WPS ordinary control unavailable");
        if self.is_owned_loopback_fixture(){
            self.enforce_owned_fixture_url(&self.drive_base)?;
            return Ok(&self.drive_base);
        }
        ensure!(self.drive_base==DEFAULT_DRIVE,"WPS ordinary control endpoint unavailable");
        Ok(DEFAULT_DRIVE)
    }
    fn ordinary_storage_client(&self,raw:&str)->Result<Client>{
        self.require_current_connection_policy()?;
        if self.is_owned_loopback_fixture(){
            self.enforce_owned_fixture_url(raw)?;
            let url=reqwest::Url::parse(raw)?;
            ensure!(url.query().is_none()&&(url.path().starts_with("/upload/")||url.path().starts_with("/blob/")),
                "WPS fixture storage path unavailable");
            return Ok(self.http.clone());
        }
        seed_only_provider_storage_client(raw,self.connection_security)
    }

    /// Build a client from any [`WpsConfig`], e.g. the SDK's own [`crate::Config`]
    /// or a host application's configuration type.
    ///
    /// An explicit `state_dir` retains legacy persistent rotation in
    /// `state_dir/wps-session.json` (unencrypted JSON containing a session value).
    /// Use a caller-owned private directory; pass `None` for memory-only rotation.
    /// This constructor does not automatically migrate or enable protected storage.
    pub fn from_config<C: WpsConfig + ?Sized>(config: &C, state_dir: Option<&Path>) -> Result<Self> {
        Self::from_config_policy(config,state_dir,false,|_|unreachable!("normal policy uses existing resolver"))
    }

    /// Open a WPS client using a caller-supplied secret resolver for transform
    /// credentials (for example, Windows DPAPI entries written by CloudSyncDesktop).
    pub fn from_config_with_secret_resolver<C: WpsConfig + ?Sized>(
        config: &C,
        state_dir: Option<&Path>,
        resolve_secret: impl Fn(&str, &str) -> Result<Option<String>>,
    ) -> Result<Self> {
        Self::open_with_session_check_and_resolver(
            config,
            state_dir,
            false,
            |_| unreachable!("normal policy uses existing resolver"),
            Self::initial_login,
            resolve_secret,
            |_| Ok(()),
        )
    }

    /// Shared, read-only host companion: reuse a positively qualified matching
    /// session cache in memory, never persist login/refresh or block journals
    /// into another workspace owner's state. No initial password login for an
    /// absent/foreign cache unless an explicit configured cookie already exists.
    /// Authentication/refresh can still contact the configured provider.
    pub fn from_config_with_readonly_session_cache_and_secret_resolver<C:WpsConfig+?Sized>(
        config:&C,state_dir:&Path,resolve_secret:impl Fn(&str,&str)->Result<Option<String>>,
    )->Result<Self>{
        Self::open_with_session_cache_policy(
            config,Some(state_dir),false,|_|unreachable!("normal policy uses existing resolver"),
            Self::initial_login,resolve_secret,|_|Ok(()),false)
    }

    /// Explicit saved-seed single-pass mode. The host must qualify its
    /// dedicated Workspace and use its normal managed reference resolution.
    /// This mode never reads or writes a raw session cache, performs a grant
    /// renewal, or falls back to another credential/login source.
    pub fn from_config_seed_only_ephemeral<C: WpsConfig + ?Sized>(config:&C,state_dir:&Path)->Result<Self>{
        Self::from_config_policy(config,Some(state_dir),true,|name|
            std::env::var(name).map_err(|_|anyhow!("managed saved WPS seed is unavailable")))
    }
    pub fn checked_seed_only_storage_authorities(input:&[String])->Result<Vec<String>>{
        seed_only_approved_authorities(input)
    }
    /// Explicit ordinary test authority supplied by the qualified owner after
    /// independent exact service verification. Pin ordinary public DNS
    /// addresses for the lifetime of this no-proxy/no-redirect client.
    pub fn from_config_seed_only_ephemeral_with_authorities<C:WpsConfig+?Sized>(config:&C,state_dir:&Path,input:&[String])->Result<Self>{

        let exact=seed_only_approved_authorities(input)?;
        let mut client=Self::from_config_seed_only_ephemeral(config,state_dir)?;
        if !exact.is_empty(){
            let mut builder=reqwest12_builder(client.connection_security).no_proxy()
                .connect_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(300)).user_agent(DEFAULT_UA);
            for host in &exact{
                let mut addrs=cloudsync_transfer_io::wait(tokio::net::lookup_host((host.as_str(),443))).map_err(|_|anyhow!("saved-seed approved authority DNS unavailable"))?.collect::<Vec<_>>();
                addrs.sort();addrs.dedup();
                ensure!(!addrs.is_empty()&&addrs.len()<=32&&addrs.iter().all(|a|a.port()==443&&seed_only_public_address(a.ip())),
                    "saved-seed approved authority public addresses unavailable");
                builder=builder.resolve_to_addrs(host,&addrs);
            }
            client.http=builder.build().context("build approved saved-seed HTTP client")?;
        }
        client.seed_only_storage_hosts=exact;
        Ok(client)
    }
    /// Explicit provider-signed mode authorizes only a private authenticated
    /// API response for the owner's one synthetic operation. No DNS/storage
    /// request is made here, including in metadata-only mode.
    pub fn from_config_seed_only_ephemeral_with_storage_policy<C:WpsConfig+?Sized>(config:&C,state_dir:&Path,input:&[String],allow_provider_signed_storage:bool)->Result<Self>{
        seed_only_provider_signed_policy(input,allow_provider_signed_storage)?;
        if !allow_provider_signed_storage{return Self::from_config_seed_only_ephemeral_with_authorities(config,state_dir,input)}
        let mut client=Self::from_config_seed_only_ephemeral(config,state_dir)?;
        client.http=reqwest12_builder(client.connection_security).no_proxy()
            .connect_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(300)).user_agent(DEFAULT_UA)
            .build().map_err(seed_only_safe_transport_error)?;
        client.seed_only_provider_signed_storage=true;
        Ok(client)
    }
    fn from_config_policy<C: WpsConfig + ?Sized>(config:&C,state_dir:Option<&Path>,seed_only_ephemeral:bool,
            seed_reader:impl FnOnce(&str)->Result<String>)->Result<Self>{
        Self::from_config_policy_with_login(config,state_dir,seed_only_ephemeral,seed_reader,Self::initial_login)
    }
    fn initial_login(email:Option<&WpsEmailLoginRequest>,nwafu:Option<&NwafuLoginRequest>)->Result<String>{
            if let Some(request)=email{
                Ok(wps_email::login(request).context("initial WPS native email/password login failed")?.cookie)
            }else{
                let request=nwafu.context("WPS storage requires credentials.cookie (environment variable name), options.cookie, wps_email/wps_password, or NWAFU credentials")?;
                Ok(nwafu::login(request).context("initial NWAFU direct login failed")?.cookie)
            }
    }
    /// Reuse a matching cached login, but allow no session writes before
    /// the caller verifies the account and the selected synchronization roots.
    pub fn from_config_checked<C:WpsConfig+?Sized>(config:&C,state_dir:&Path,
        check:impl FnOnce(&Self)->Result<()>)->Result<Self>{
        Self::open_with_session_check(config,Some(state_dir),false,|_|unreachable!(),Self::initial_login,check)
    }
    /// Variant of [`Self::from_config_checked`] that uses a caller-supplied
    /// transform secret resolver.
    pub fn from_config_checked_with_secret_resolver<C:WpsConfig+?Sized>(config:&C,state_dir:&Path,
        resolve_secret:impl Fn(&str,&str)->Result<Option<String>>,
        check:impl FnOnce(&Self)->Result<()>)->Result<Self>{
        Self::open_with_session_check_and_resolver(config,Some(state_dir),false,|_|unreachable!(),Self::initial_login,resolve_secret,check)
    }
    fn from_config_policy_with_login<C:WpsConfig+?Sized>(config:&C,state_dir:Option<&Path>,seed_only_ephemeral:bool,
        seed_reader:impl FnOnce(&str)->Result<String>,
        initial_login:impl FnOnce(Option<&WpsEmailLoginRequest>,Option<&NwafuLoginRequest>)->Result<String>)->Result<Self>{
        Self::open_with_session_check(config,state_dir,seed_only_ephemeral,seed_reader,initial_login,|_|Ok(()))
    }
    fn open_with_session_check<C:WpsConfig+?Sized>(config:&C,state_dir:Option<&Path>,seed_only_ephemeral:bool,
        seed_reader:impl FnOnce(&str)->Result<String>,
        initial_login:impl FnOnce(Option<&WpsEmailLoginRequest>,Option<&NwafuLoginRequest>)->Result<String>,
        check:impl FnOnce(&Self)->Result<()>)->Result<Self>{
        Self::open_with_session_check_and_resolver(
            config,
            state_dir,
            seed_only_ephemeral,
            seed_reader,
            initial_login,
            |key, name| {
                let value = std::env::var(name)
                    .with_context(|| format!("missing WPS credential environment variable {name} ({key})"))?;
                Ok(Some(value))
            },
            check,
        )
    }
    fn open_with_session_check_and_resolver<C:WpsConfig+?Sized>(config:&C,state_dir:Option<&Path>,seed_only_ephemeral:bool,
        seed_reader:impl FnOnce(&str)->Result<String>,
        initial_login:impl FnOnce(Option<&WpsEmailLoginRequest>,Option<&NwafuLoginRequest>)->Result<String>,
        resolve_secret:impl Fn(&str,&str)->Result<Option<String>>,
        check:impl FnOnce(&Self)->Result<()>)->Result<Self>{
        Self::open_with_session_cache_policy(config,state_dir,seed_only_ephemeral,seed_reader,initial_login,resolve_secret,check,true)
    }
    fn open_with_session_cache_policy<C:WpsConfig+?Sized>(config:&C,state_dir:Option<&Path>,seed_only_ephemeral:bool,
        seed_reader:impl FnOnce(&str)->Result<String>,
        initial_login:impl FnOnce(Option<&WpsEmailLoginRequest>,Option<&NwafuLoginRequest>)->Result<String>,
        resolve_secret:impl Fn(&str,&str)->Result<Option<String>>,
        check:impl FnOnce(&Self)->Result<()>,persist_session:bool)->Result<Self>{
        ensure!(config.backend() == "wps", "WPS client requires backend 'wps'");
        let connection_security=connection_security_for_config(config)?;
        // Saved-seed proof mode is exact, authenticated storage evidence,
        // not an ordinary connection. An insecure TLS peer cannot qualify it.
        ensure!(!seed_only_ephemeral||!connection_security.ignore_tls_certificate_errors,
            "WPS saved-seed proof requires verified TLS; the connection's TLS exception is incompatible");
        // Parse before credential resolution or request. Saved-seed mode always
        // suppresses rapid regardless of the ordinary configuration preference.
        let enable_rapid_upload=parse_enable_rapid_upload(config.option("enable_rapid_upload"))?;
        if seed_only_ephemeral{ensure_seed_only_transform_disabled(config)?;}
        let AuthSources { configured_cookie, wps_email, nwafu } = if seed_only_ephemeral{
            resolve_seed_only_auth(config,seed_reader)?
        }else{resolve_auth_sources_with_resolver(config,&resolve_secret)?};
        let drive_base = config.option("drive_base").filter(|v| !v.trim().is_empty()).map(str::to_owned).unwrap_or_else(|| DEFAULT_DRIVE.into());
        let account_base = config.option("account_base").filter(|v| !v.trim().is_empty()).map(str::to_owned).unwrap_or_else(|| DEFAULT_ACCOUNT.into());
        let plus_base = config.option("plus_base").filter(|v| !v.trim().is_empty()).map(str::to_owned).unwrap_or_else(|| DEFAULT_PLUS.into());
        for (name, base) in [("drive_base", &drive_base), ("account_base", &account_base), ("plus_base", &plus_base)] {
            let url = reqwest::Url::parse(base).with_context(|| format!("invalid WPS option {name}"))?;
            ensure!(matches!(url.scheme(), "http" | "https") && url.host_str().is_some() && url.username().is_empty() && url.password().is_none(), "invalid WPS option {name}");
        }
        let state_path = state_dir.map(|dir| dir.join("wps-session.json"));
        // Cookie mode keys the rotated session by the configured cookie.
        // Credential-only mode has no stable seed cookie (every login mints a
        // new one), so key it by the email address (or NWAFU username) + the
        // account base. This lets subsequent processes reuse wps-session.json
        // instead of performing another password login (which can also trip
        // WPS risk controls or the campus account-freeze limit).
        let source_material = match &configured_cookie {
            Some(cookie) => cookie.clone(),
            None => match &wps_email {
                Some(request) => wps_email::session_source(&request.email, &account_base),
                None => format!(
                    "nwafu-login-v1:{}:{}",
                    nwafu.as_ref().context("WPS cookie, wps_email, or NWAFU credentials are required")?.username,
                    account_base.trim_end_matches('/')
                ),
            },
        };
        let source_hash = blake3::hash(source_material.as_bytes()).to_hex().to_string();
        let mut active_cookie = configured_cookie.clone().unwrap_or_default();
        let mut fresh_login = false;
        if let Some(path) = state_path.as_ref().filter(|_| !seed_only_ephemeral) {
            if persist_session{
                if let Ok(bytes) = fs::read(path) {
                    if let Ok(session) = serde_json::from_slice::<SessionFile>(&bytes) {
                        if session.source_hash == source_hash && !session.cookie.trim().is_empty() {
                            active_cookie = session.cookie;
                        }
                    }
                }
            }else{
                // Cache metadata is bounded and held by ordinary exact native
                // identity. Do not traverse a foreign link/reparse or treat a
                // read conflict as cache absence and initiate a password login.
                match fs::symlink_metadata(path){
                    Ok(_)=>{
                        let held=cloudsync_transfer_io::source::StableSource::open(path)?;
                        ensure!(held.len()<=1024*1024,"WPS readonly session cache exceeds bound");
                        let mut reader=held.open_reader()?.take(1024*1024+1);
                        let mut bytes=Vec::new();reader.read_to_end(&mut bytes)?;
                        ensure!(bytes.len() as u64==held.len(),"WPS readonly session cache extent changed");
                        held.verify_no_body_content(cloudsync_transfer_io::source::ContentDigest::new(
                            bytes.len() as u64,blake3::hash(&bytes)))?;
                        let session:SessionFile=serde_json::from_slice(&bytes).context("invalid WPS readonly session cache")?;
                        ensure!(session.source_hash==source_hash&&!session.cookie.trim().is_empty(),
                            "WPS readonly session cache does not match configured identity");
                        active_cookie=session.cookie;
                    },
                    Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
                    Err(e)=>return Err(e.into()),
                }
            }
        }
        if active_cookie.trim().is_empty() {
            ensure!(persist_session,"shared WPS companion has no qualified saved session; start owning sync first");
            ensure!(!seed_only_ephemeral,"managed saved WPS seed is unavailable");
            // These are credential-producing identity protocols, not ordinary
            // storage reads. Their TLS and explicit OAuth/browser continuation
            // boundaries cannot be relaxed by the storage HTTP policy.
            if connection_security.ignore_tls_certificate_errors {
                eprintln!("WPS credential login still requires verified TLS; the storage TLS exception does not apply to the identity provider.");
            }
            active_cookie=initial_login(wps_email.as_ref(),nwafu.as_ref())?;
            fresh_login=true;
        }
        let next_refresh = SystemTime::now() + ttl_or_default(&active_cookie);
        // All clients start with automatic redirects/retries disabled. Only
        // ordinary replayable requests opt into the common per-hop executor.
        let builder=reqwest12_builder(connection_security)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(300))
            .user_agent(DEFAULT_UA);
        let builder=if seed_only_ephemeral{builder.no_proxy()}else{builder};
        let http = builder.build()
            .context("build WPS HTTP client")?;
        let (transform, transform_policy) = if seed_only_ephemeral {
            (None, None)
        } else {
            resolve_transform_and_policy_with_resolver(config, resolve_secret).context("initialize WPS transparent transform pipeline")?
        };
        let mut client = Self {
            http,
            connection_security,
            connection_config_stale:AtomicBool::new(false),
            transfer_threads:std::sync::RwLock::new(Arc::new(|_| 1)),
            block_contention:Mutex::new(None),
            rejected_parallel_parts:AtomicU32::new(0),
            strict_control_http: std::sync::OnceLock::new(),
            media_http: std::sync::OnceLock::new(),
            #[cfg(feature="owned-wps-loopback-fixture")]
            owned_fixture_listener:None,
            drive_base: drive_base.trim_end_matches('/').to_owned(),
            account_base: account_base.trim_end_matches('/').to_owned(),
            plus_base: plus_base.trim_end_matches('/').to_owned(),
            user_agent: DEFAULT_UA.into(),
            cookie: Mutex::new(active_cookie),
            source_hash,
            state_path:None,state_journal_local_proof:std::sync::OnceLock::new(),
            seed_only_ephemeral,
            enable_rapid_upload,
            seed_only_storage_hosts:Vec::new(),
            seed_only_provider_signed_storage:false,
            next_refresh: Mutex::new(next_refresh),
            retry_delay: Mutex::new(DEFAULT_RETRY),
            refresh_lock: tokio::sync::Mutex::new(()),
            failures: AtomicU32::new(0),
            nwafu,
            wps_email,
            transforms: std::sync::RwLock::new((transform, transform_policy)),
            just_logged_in: AtomicBool::new(fresh_login),
            last_refresh_failed: AtomicBool::new(false),
            refresh_serial: AtomicU64::new(0),
            sync_account: Mutex::new(None),
            sync_account_unverified: AtomicBool::new(false),
        };
        check(&client)?;
        client.state_path=if persist_session{state_path}else{None};
        if persist_session&&(fresh_login || client.refresh_serial.load(Ordering::Relaxed)!=0) {
            client.save_session(&client.cookie_header())?;
        }
        Ok(client)
    }

    fn snapshot_transforms(&self) -> (Option<TransformV2>, Option<TransformPolicyV2>) {
        let guard = self.transforms.read().unwrap_or_else(|e| e.into_inner());
        (guard.0.clone(), guard.1.clone())
    }

    /// Non-secret, effective policy of this admitted HTTP connection.
    pub fn connection_security(&self)->ConnectionSecurity {
        self.connection_security
    }

    fn require_current_connection_policy(&self)->Result<()> {
        ensure!(!self.connection_config_stale.load(Ordering::Acquire),
            "WPS connection security changed or is invalid; disconnect and reconnect to apply the saved settings");
        Ok(())
    }

    /// Confirm a new config snapshot still describes this connection. Do not
    /// silently retain an older, potentially weaker TLS/redirect policy after
    /// an external edit. The UI requires disconnect before editing storage
    /// settings; the caller must create a new client to apply changed choices.
    /// Already admitted operations may finish; further admissions are held.
    pub fn require_connection_security_config<C:WpsConfig+?Sized>(&self,config:&C)->Result<()> {
        match connection_security_for_config(config) {
            Ok(next) if next==self.connection_security => self.require_current_connection_policy(),
            Ok(_) => {
                self.connection_config_stale.store(true,Ordering::Release);
                self.require_current_connection_policy()
            },
            Err(error) => {
                self.connection_config_stale.store(true,Ordering::Release);
                Err(error.context(
                    "WPS connection security is invalid; disconnect and reconnect with valid settings"))
            },
        }
    }

    /// Hot-reload transparent transform options/rules from `config` without
    /// rebuilding the HTTP client or dropping active CFAPI callbacks.
    /// Returns `Ok(true)` if the effective policy changed.
    pub fn reload_transform_policy<C: WpsConfig + ?Sized>(&self, config: &C) -> Result<bool> {
        self.reload_transform_policy_with_resolver(config, |key, name| {
            let value = std::env::var(name)
                .with_context(|| format!("missing WPS credential environment variable {name} ({key})"))?;
            Ok(Some(value))
        })
    }

    /// Hot-reload transparent transform options/rules using a custom secret resolver.
    pub fn reload_transform_policy_with_resolver<C: WpsConfig + ?Sized>(
        &self,
        config: &C,
        resolve_secret: impl Fn(&str, &str) -> Result<Option<String>>,
    ) -> Result<bool> {
        ensure!(!self.seed_only_ephemeral, "saved-seed client cannot reload transforms");
        self.require_connection_security_config(config)?;
        let next = resolve_transform_and_policy_with_resolver(config, resolve_secret)?;
        let mut guard = self.transforms.write().unwrap_or_else(|e| e.into_inner());
        let old_fp = guard.1.as_ref().and_then(TransformPolicyV2::fingerprint)
            .or_else(|| guard.0.as_ref().map(|t| t.config().fingerprint()));
        let new_fp = next.1.as_ref().and_then(TransformPolicyV2::fingerprint)
            .or_else(|| next.0.as_ref().map(|t| t.config().fingerprint()));
        let changed = old_fp != new_fp || guard.1 != next.1 || guard.0.as_ref().map(TransformV2::config) != next.0.as_ref().map(TransformV2::config);
        *guard = next;
        Ok(changed)
    }

    /// Whether transparent compression and/or encryption is active for this
    /// client (configured through `transform_*` options or `transform_rules`).
    pub fn transform_active(&self) -> bool {
        let guard = self.transforms.read().unwrap_or_else(|e| e.into_inner());
        guard.0.is_some() || guard.1.as_ref().is_some_and(TransformPolicyV2::any_active)
    }

    /// Non-secret fingerprint of the active transparent transform settings.
    pub fn transform_fingerprint(&self) -> Option<String> {
        let guard = self.transforms.read().unwrap_or_else(|e| e.into_inner());
        if let Some(policy) = &guard.1 {
            return policy.fingerprint();
        }
        guard.0.as_ref().map(|transform| transform.config().fingerprint())
    }
    pub fn crypt_key_fingerprint(&self) -> Option<String> {
        let guard = self.transforms.read().unwrap_or_else(|e| e.into_inner());
        if let Some(policy) = &guard.1 {
            return policy.crypt_key_fingerprint();
        }
        guard.0.as_ref().and_then(|t| {
            let cfg = t.config();
            if cfg.crypt_password.is_empty() {
                return None;
            }
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"cloudsync-crypt-key-v1\0");
            hasher.update(blake3::hash(cfg.crypt_password.as_bytes()).as_bytes());
            hasher.update(blake3::hash(cfg.crypt_password2.as_deref().unwrap_or("").as_bytes()).as_bytes());
            Some(hasher.finalize().to_hex().to_string())
        })
    }
    pub fn codec_tag_for_path(&self, relative_path: &str) -> Result<&'static str> {
        let guard = self.transforms.read().unwrap_or_else(|e| e.into_inner());
        if let Some(policy) = &guard.1 {
            return Ok(policy.resolve(relative_path)?.codec_tag());
        }
        if let Some(legacy) = &guard.0 {
            let cfg = legacy.config();
            let eff = TransformEffectiveV2 { encrypt: cfg.encrypt, compress: cfg.compress };
            return Ok(eff.codec_tag());
        }
        Ok("plain")
    }

    /// Active per-subfolder / per-file transform policy, if configured.
    pub fn transform_policy(&self) -> Option<TransformPolicyV2> {
        self.transforms.read().unwrap_or_else(|e| e.into_inner()).1.clone()
    }

    /// Resolve effective transparent transform stages for a workspace-relative path.
    pub fn resolve_transform_for_path(&self, relative_path: &str) -> Result<TransformEffectiveV2> {
        let guard = self.transforms.read().unwrap_or_else(|e| e.into_inner());
        if let Some(policy) = &guard.1 {
            return policy.resolve(relative_path);
        }
        Ok(match &guard.0 {
            Some(t) => TransformEffectiveV2 { encrypt: t.config().encrypt, compress: t.config().compress },
            None => TransformEffectiveV2::default(),
        })
    }

    /// Whether a specific workspace-relative path has any active transform stage.
    pub fn transform_active_for_path(&self, relative_path: &str) -> bool {
        self.resolve_transform_for_path(relative_path).map(|e| e.active()).unwrap_or_else(|_| self.transform_active())
    }

    fn select_transform_for_path(&self, relative_path: Option<&str>) -> Result<Option<TransformV2>> {
        let guard = self.transforms.read().unwrap_or_else(|e| e.into_inner());
        Ok(select_path_transform(guard.0.as_ref(), guard.1.as_ref(), relative_path)?.cloned())
    }

    /// Configured WPS drive API base, used by `cloud_media` endpoints.
    pub(crate) fn drive_endpoint(&self) -> &str {
        &self.drive_base
    }

    /// WPS client User-Agent, reused for signed thumbnail requests.
    pub(crate) fn media_user_agent(&self) -> &str {
        &self.user_agent
    }

    /// Pooled no-proxy/no-redirect/no-retry HTTP client for strict control
    /// requests so repeated API calls reuse TLS sessions and keep-alive sockets.
    fn strict_control_client(&self) -> Result<&Client> {
        self.require_current_connection_policy()?;
        if let Some(client) = self.strict_control_http.get() {
            return Ok(client);
        }
        // A proof or mutation is tied to its exact control endpoint; the
        // ordinary redirect settings never authorize repeating it elsewhere.
        let built = reqwest12_builder(self.connection_security)
            .no_proxy()
            .connect_timeout(Duration::from_secs(15))
            .build()
            .context("build WPS strict control HTTP client")?;
        Ok(self.strict_control_http.get_or_init(|| built))
    }

    /// Pooled no-proxy/no-redirect HTTP client for signed thumbnail fetches.
    pub(crate) fn media_http_client(&self) -> Result<Client> {
        self.require_current_connection_policy()?;
        if let Some(client) = self.media_http.get() {
            return Ok(client.clone());
        }
        let built = reqwest12_builder(self.connection_security)
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .user_agent(&self.user_agent)
            .build()
            .context("build WPS signed-thumbnail HTTP client")?;
        Ok(self.media_http.get_or_init(|| built).clone())
    }

    pub fn cookie_header(&self) -> String {
        self.cookie.lock().map(|v| v.clone()).unwrap_or_default()
    }

    fn set_cookie(&self, value: String) {
        if let Ok(mut guard) = self.cookie.lock() {
            *guard = value;
        }
    }

    fn save_session(&self, cookie: &str) -> Result<()> {
        if self.seed_only_ephemeral||self.is_owned_loopback_fixture(){return Ok(())}
        let Some(path) = &self.state_path else { return Ok(()) };
        let dir = path.parent().context("WPS session path has no parent")?;
        fs::create_dir_all(dir)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut tmp, &SessionFile { source_hash: self.source_hash.clone(), cookie: cookie.to_owned() })?;
        tmp.write_all(b"\n")?;
        tmp.as_file().sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600));
        }
        tmp.persist(path).map_err(|e| anyhow!("persist WPS session: {}", e.error))?;
        Ok(())
    }

    /// Host sync preflight for a known failed account witness, before even
    /// pruning the local baseline. This does not renew or send any request.
    pub fn check_bound_sync_session(&self)->Result<()>{
        self.require_current_connection_policy()?;
        ensure!(!self.sync_account_unverified.load(Ordering::Acquire),
            "WPS sync session account no longer verified; stop and reopen the original workspace");
        Ok(())
    }

    /// Explicit host policy observation only, never a refresh or saved-session
    /// cache write. Reuse the already admitted live sync account witness and
    /// the exact current cookie under the existing renewal serialization.
    /// Returned numeric IDs do not authorize a storage or policy mutation.
    #[doc(hidden)]
    pub fn observe_bound_sync_account_ids(&self)->Result<(i64,i64)>{
        let _renewal=cloudsync_transfer_io::wait(self.refresh_lock.lock());
        self.check_bound_sync_session()?;
        let expected=(*self.sync_account.lock().map_err(|_|anyhow!("WPS sync account guard unavailable"))?)
            .context("WPS live bound account witness unavailable")?;
        let actual=self.observe_sync_account(&self.cookie_header())?;
        if actual!=expected{
            self.sync_account_unverified.store(true,Ordering::Release);
            bail!("WPS live bound account identity differs");
        }
        self.check_bound_sync_session()?;
        Ok((actual.userid,actual.companyid))
    }

    pub(crate) fn ensure_fresh(&self) -> Result<()> {
        self.check_bound_sync_session()?;
        if self.is_owned_loopback_fixture(){
            let deadline=self.next_refresh.lock().map_err(|_|anyhow!("WPS fixture deadline unavailable"))?;
            ensure!(SystemTime::now()<*deadline,"WPS fixture expired; no request or renewal");
            return Ok(())
        }
        // Capture the attempt generation before checking the deadline: if
        // another thread completes a refresh between these two reads, either
        // the deadline is now in the future (skip) or the generation differs
        // inside refresh_session_observed (skip).
        let observed = self.refresh_serial.load(Ordering::Acquire);
        let due = self.next_refresh.lock().map(|t| *t <= SystemTime::now()).unwrap_or(false);
        if self.seed_only_ephemeral{
            ensure!(!due,"saved WPS seed reached its local validity boundary; no renewal attempted");
            return Ok(())
        }
        if !due {
            return Ok(());
        }
        // The scheduled result (including failure backoff) is published
        // under the same refresh lock as the attempt and its serial.
        // Only pre-attempt lock errors or a terminal account failure can
        // reach this outer handler; keep the historical nonterminal policy.
        match self.refresh_session_observed_inner(observed,true,||self.refresh_session_locked()) {
            Ok(())=>Ok(()),
            Err(error)=>self.complete_scheduled_refresh(Err(error)),
        }
    }

    fn complete_scheduled_refresh(&self,result:Result<()>)->Result<()>{
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                if self.sync_account_unverified.load(Ordering::Acquire) {
                    bail!("WPS sync session account no longer verified; stop and reopen the original workspace");
                }
                let failures = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
                let mut delay = self.retry_delay.lock().map(|v| *v).unwrap_or(DEFAULT_RETRY);
                delay = (delay * 2).min(MAX_RETRY);
                if let Ok(mut guard) = self.retry_delay.lock() {
                    *guard = delay;
                }
                if let Ok(mut guard) = self.next_refresh.lock() {
                    *guard = SystemTime::now() + delay;
                }
                if self.nwafu.is_some() || self.wps_email.is_some() {
                    self.last_refresh_failed.store(true, Ordering::Relaxed);
                }
                eprintln!("WPS session renewal failed (attempt {failures}); keeping existing cookie and retrying later: {error:#}");
                Ok(())
            }
        }
    }

    /// Renew the cookie jar with the native `refresh_token` grant. Applies
    /// cookies only after HTTP success and JSON `result == "ok"`.
    pub fn refresh_session(&self) -> Result<()> {
        ensure!(!self.is_owned_loopback_fixture(),"WPS fixture does not renew");
        let observed = self.refresh_serial.load(Ordering::Acquire);
        self.refresh_session_observed(observed)
    }

    /// Perform one refresh attempt unless another thread already completed
    /// one since `observed` was captured. `ensure_fresh` passes the generation
    /// observed before its due check, so N threads that observed an expired
    /// session at the same time produce one grant/helper login, not N.
    fn refresh_session_observed(&self, observed: u64) -> Result<()> {
        self.refresh_session_observed_inner(observed,false,||self.refresh_session_locked())
    }

    fn refresh_session_observed_inner(&self,observed:u64,scheduled:bool,attempt:impl FnOnce()->Result<()>)->Result<()>{
        ensure!(!self.is_owned_loopback_fixture(),"WPS fixture does not renew");
        ensure!(!self.seed_only_ephemeral,"saved WPS seed-only mode does not renew or re-login");
        // Cloud Filter callbacks and the synchronization thread share one
        // client. Serialize renewals so a rotated refresh token/cookie jar is
        // never applied concurrently and so stale waiters can skip after the
        // winner updates the cookie generation.
        let _refresh = cloudsync_transfer_io::wait(self.refresh_lock.lock());
        self.require_current_connection_policy()?;
        ensure!(!self.sync_account_unverified.load(Ordering::Acquire),
            "WPS sync session account no longer verified; stop and reopen the original workspace");
        if self.refresh_serial.load(Ordering::Acquire) != observed {
            return Ok(());
        }
        // A scheduled caller may have observed a stale deadline while the
        // previous attempt was completing. Under the same lock, the
        // current deadline always wins. Explicit manual refresh retains
        // its original immediate-attempt contract (no deadline gate).
        if scheduled&&!self.next_refresh.lock().map(|t|*t<=SystemTime::now()).unwrap_or(false){
            return Ok(())
        }
        let result = attempt();
        // Install scheduled failure backoff and terminal classification
        // BEFORE publishing the completed attempt generation. No newer
        // scheduled caller can see a new serial and the previous deadline,
        // and an older completion cannot overwrite a newer success.
        let result=if scheduled{self.complete_scheduled_refresh(result)}else{result};
        // Count completed attempts (success or failure): concurrent callers
        // that started before this attempt skip; a later caller starts a new
        // attempt. This also avoids N sequential helper logins after a failure.
        self.refresh_serial.fetch_add(1, Ordering::AcqRel);
        result
    }

    fn refresh_session_locked(&self) -> Result<()> {
        ensure!(!self.is_owned_loopback_fixture(),"WPS fixture does not renew");
        ensure!(!self.seed_only_ephemeral,"saved WPS seed-only mode does not renew or re-login");
        match self.refresh_session_grant_locked() {
            Ok(()) => {
                self.just_logged_in.store(false, Ordering::Relaxed);
                self.last_refresh_failed.store(false, Ordering::Relaxed);
                Ok(())
            }
            Err(grant_error) => {
                // A successfully issued but unqualified candidate cookie is
                // not a failed grant that may be replaced by another login.
                if self.sync_account_unverified.load(Ordering::Acquire)
                    || grant_error.downcast_ref::<WpsGrantRedirect>().is_some() {
                    return Err(grant_error);
                }
                // Native email/password login is preferred when configured;
                // otherwise fall back to the pure-HTTP NWAFU flow. One failed
                // renewal triggers exactly one full login attempt.
                if self.connection_security.ignore_tls_certificate_errors
                    && (self.wps_email.is_some()||self.nwafu.is_some()) {
                    eprintln!("WPS credential re-login still requires verified TLS; the storage TLS exception does not apply to the identity provider.");
                }
                let cookie = if let Some(request) = &self.wps_email {
                    wps_email::login(request)
                        .with_context(|| format!("WPS automatic email/password re-login after WPS renewal failure ({grant_error:#})"))?
                        .cookie
                } else if let Some(request) = &self.nwafu {
                    nwafu::login(request).context("NWAFU automatic re-login after WPS renewal failure")?.cookie
                } else {
                    return Err(grant_error);
                };
                self.qualify_sync_session_candidate(&cookie)?;
                let ttl = ttl_or_default(&cookie);
                self.set_cookie(cookie.clone());
                self.save_session(&cookie)?;
                if let Ok(mut guard) = self.next_refresh.lock() { *guard = SystemTime::now() + ttl; }
                if let Ok(mut guard) = self.retry_delay.lock() { *guard = DEFAULT_RETRY; }
                self.failures.store(0, Ordering::Relaxed);
                self.just_logged_in.store(true, Ordering::Relaxed);
                self.last_refresh_failed.store(false, Ordering::Relaxed);
                Ok(())
            }
        }
    }

    fn refresh_session_grant_locked(&self) -> Result<()> {
        ensure!(!self.is_owned_loopback_fixture(),"WPS fixture does not renew");
        ensure!(!self.seed_only_ephemeral,"saved WPS seed-only mode does not renew or re-login");
        let current = self.cookie_header();
        let url = format!("{}/passport/secure/api/grant_token", self.account_base);
        self.enforce_owned_fixture_url(&url)?;
        let response = self
            .http
            .post(&url)
            .header(COOKIE, &current)
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, "https://365.kdocs.cn")
            .header(REFERER, "https://365.kdocs.cn/")
            .header(USER_AGENT, &self.user_agent)
            .timeout(Duration::from_secs(15))
            .body(r#"{"grant_type":"refresh_token"}"#)
            .send_io()
            .context("request WPS session renewal")?;
        let status = response.status().as_u16();
        if response.status().is_redirection(){return Err(WpsGrantRedirect(status).into())}
        let set_cookies: Vec<String> = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_owned))
            .collect();
        let bytes = response.bytes().unwrap_or_default();
        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let result = body.get("result").and_then(Value::as_str).unwrap_or_default().to_owned();
        let message = body.get("msg").and_then(Value::as_str).unwrap_or_default().to_owned();
        if !(200..300).contains(&status) || result != "ok" {
            bail!(ApiError { status, result: if result.is_empty() { "HTTP error".into() } else { result }, message });
        }
        ensure!(!set_cookies.is_empty(), "WPS renewal returned no Set-Cookie headers");
        let (merged, changed) = cookie::merge_set_cookies(&current, &set_cookies);
        self.qualify_sync_session_candidate(&merged)?;
        let ttl = advertised_ttl_secs(&merged).map(Duration::from_secs).unwrap_or(DEFAULT_RENEWAL).max(MIN_RENEWAL);
        self.set_cookie(merged.clone());
        if changed {
            self.save_session(&merged)?;
        }
        if let Ok(mut guard) = self.next_refresh.lock() {
            *guard = SystemTime::now() + ttl;
        }
        if let Ok(mut guard) = self.retry_delay.lock() {
            *guard = DEFAULT_RETRY;
        }
        self.failures.store(0, Ordering::Relaxed);
        Ok(())
    }

    // A single read-only account observation of the exact candidate cookie.
    // Never pass candidate cookies through request_json/ensure_fresh: those
    // select the active cookie and can renew recursively. This GET stays at
    // the existing configured account endpoint and never follows redirects.
    fn observe_sync_account(&self, candidate: &str) -> Result<SyncAccountIdentity> {
        ensure!(!candidate.trim().is_empty(), "WPS sync account cookie unavailable");
        let url = format!("{}/api/v3/islogin", self.account_base);
        self.enforce_owned_fixture_url(&url)?;
        let http = self.strict_control_client().map_err(|_| anyhow!("WPS sync account request unavailable"))?;
        let response = http.get(url).timeout(Duration::from_secs(15)).header(COOKIE,candidate).header(ACCEPT,"application/json")
            .header(USER_AGENT,&self.user_agent).header(ORIGIN,"https://365.kdocs.cn")
            .header(REFERER,"https://365.kdocs.cn/").send_io().map_err(|_| anyhow!("WPS sync account request failed"))?;
        ensure!(response.status()==reqwest::StatusCode::OK,"WPS sync account observation unverified");
        let headers=response.headers().get_all(CONTENT_LENGTH);
        let mut lengths=headers.iter();
        let size=lengths.next().map(|v|v.to_str().ok().and_then(|s|s.parse::<u64>().ok())
            .context("WPS sync account observation length invalid")).transpose()?;
        ensure!(lengths.next().is_none(),"WPS sync account observation length ambiguous");
        qualified_sync_account(&read_seed_only_metadata_body(response,size)?)
    }

    fn qualify_sync_session_candidate(&self, candidate:&str)->Result<()> {
        let expected=*self.sync_account.lock().map_err(|_|anyhow!("WPS sync account guard unavailable"))?;
        let Some(expected)=expected else{return Ok(())}; // legacy SDK behavior unchanged
        ensure!(!self.sync_account_unverified.load(Ordering::Acquire),"WPS sync account already unverified");
        if self.observe_sync_account(candidate).ok()!=Some(expected) {
            self.sync_account_unverified.store(true,Ordering::Release);
            bail!("WPS sync renewed account identity differs or is unavailable");
        }
        Ok(())
    }

    /// Host sync entry only: qualify the effective account before selecting
    /// roots or binding the index. No candidate renewal cookie may become
    /// active or enter the old session cache after this witness is established
    /// unless the same account has been independently observed.
    pub fn authenticate_for_bound_sync(&self)->Result<LoginInfo>{
        if self.seed_only_ephemeral||self.is_owned_loopback_fixture(){return self.authenticate()}
        // Initial sign-in may recover a stale session before any host scope is
        // bound. Verify the effective cookie under the same renewal lock.
        let info=self.login_info()?;
        {
            let _refresh=cloudsync_transfer_io::wait(self.refresh_lock.lock());
            ensure!(!self.sync_account_unverified.load(Ordering::Acquire),"WPS sync account already unverified");
            let identity=self.observe_sync_account(&self.cookie_header())?;
            ensure!(identity.matches(&info),"WPS sync account changed before workspace binding");
            let mut guard=self.sync_account.lock().map_err(|_|anyhow!("WPS sync account guard unavailable"))?;
            ensure!(guard.is_none_or(|v|v==identity),"WPS sync account changed before workspace binding");
            *guard=Some(identity);
        }
        if self.just_logged_in.swap(false,Ordering::Relaxed){return Ok(info)}
        if self.refresh_session().is_err(){
            ensure!(!self.sync_account_unverified.load(Ordering::Acquire),"WPS sync renewed account identity differs or is unavailable");
            if let Ok(mut deadline)=self.next_refresh.lock(){*deadline=SystemTime::now()+DEFAULT_RETRY;}
        }
        Ok(info)
    }

    /// Validate the cookie and proactively renew it just like the native
    /// account SDK. A failed proactive renewal is non-fatal while the cookie
    /// remains usable; an invalid cookie is an error.
    pub fn authenticate(&self) -> Result<LoginInfo> {
        let info = self.login_info()?;
        if self.seed_only_ephemeral||self.is_owned_loopback_fixture(){return Ok(info)}
        if self.just_logged_in.swap(false, Ordering::Relaxed) {
            return Ok(info);
        }
        match self.refresh_session() {
            Ok(()) => {}
            Err(error) => {
                eprintln!("WPS proactive session renewal failed; continuing with the existing cookie: {error:#}");
                if let Ok(mut guard) = self.next_refresh.lock() {
                    *guard = SystemTime::now() + DEFAULT_RETRY;
                }
            }
        }
        Ok(info)
    }

    pub fn login_info(&self) -> Result<LoginInfo> {
        let value = self.request_json_exact_control(Method::GET, &format!("{}/api/v3/islogin", self.account_base), &[], None)?;
        if self.seed_only_ephemeral{
            let user=value.get("userid").and_then(json_i64).context("saved-seed authenticated user identity unavailable")?;
            let company=value.get("companyid").and_then(json_i64).context("saved-seed authenticated company identity unavailable")?;
            let is_company=value.get("is_company_account").and_then(Value::as_bool).context("saved-seed account class unavailable")?;
            ensure!(user>0&&if is_company{company>0}else{company>=0},"saved-seed authenticated account identity invalid");
        }
        let info: LoginInfo = serde_json::from_value(value).context("decode WPS login info")?;
        ensure!(info.result == "ok", "WPS login check did not return ok");
        Ok(info)
    }

    fn send_json(&self, method: Method, url: &str, query: &[(String, String)], body: Option<&Value>) -> Result<Value> {
        self.send_json_mode(method, url, query, body, false, true)
    }

    fn send_json_strict(&self, method: Method, url: &str, query: &[(String, String)], body: Option<&Value>) -> Result<Value> {
        self.send_json_mode(method, url, query, body, true, true)
    }

    fn send_json_mode(&self, method: Method, url: &str, query: &[(String, String)], body: Option<&Value>, strict_unique_keys: bool, allow_generic_redirects: bool) -> Result<Value> {
        self.enforce_owned_fixture_url(url)?;
        self.ensure_fresh()?;
        let mut auth_retried = false;
        let mut transient_retries = 0u32;
        loop {
            // A failed account qualification during an auth refresh must
            // not fall through into the legacy transient-retry branch.
            self.check_bound_sync_session()?;
            let cookie = self.cookie_header();
            let mut request = self
                .http
                .request(method.clone(), url)
                .header(COOKIE, cookie)
                .header(ACCEPT, "application/json")
                .header(USER_AGENT, &self.user_agent);
            if !query.is_empty() {
                request = request.query(query);
            }
            if let Some(body) = body {
                request = request
                    .header(CONTENT_TYPE, "application/json")
                    .header(ORIGIN, "https://365.kdocs.cn")
                    .header(REFERER, "https://365.kdocs.cn/")
                    .json(body);
            }
            let (response, redirect_observed) = if self.seed_only_ephemeral{
                (request.send_io().map_err(seed_only_safe_transport_error)?, false)
            }else if self.is_owned_loopback_fixture()||!allow_generic_redirects{
                (request.send_io().with_context(|| format!("WPS exact control request {method} {url}"))?, false)
            }else{
                // Cookie is sent only on the initial request. The public helper
                // rebuilds each permitted bodyless read hop from current headers,
                // not this session's saved cookie; mutations are never replayed.
                let request=request.build().context("build WPS ordinary request")?;
                let (response, observed)=cloudsync_transfer_io::wait(send_read12_with_redirect_observation(
                    &self.http, request, self.connection_security, &[]))
                    .map_err(|error|error.without_url()).context("WPS ordinary request failed")?;
                (cloudsync_transfer_io::http::Response::from(response),observed)
            };
            let status = response.status().as_u16();
            // Reject stopped/unsafe hops without parsing provider error or
            // allowing legacy auth/transient retry to restart with Cookie.
            if response.status().is_redirection(){
                if self.seed_only_ephemeral{return Err(seed_only_safe_api_error(status,"").into())}
                bail!("WPS redirect not permitted for this connection or exact request (HTTP {status})");
            }
            let content_type = response.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
            let value: Value = if self.seed_only_ephemeral{
                let bounded:Result<Vec<u8>>=(||{
                    let advertised={
                        let all=response.headers().get_all(CONTENT_LENGTH);
                        let mut lengths=all.iter();
                        let advertised=match lengths.next(){
                            Some(raw)=>Some(raw.to_str().ok().and_then(|v|v.parse::<u64>().ok())
                                .context("saved-seed metadata response length invalid")?),
                            None=>None,
                        };
                        ensure!(lengths.next().is_none(),"saved-seed metadata response length ambiguous");
                        advertised
                    };
                    read_seed_only_metadata_body(response,advertised)
                })();
                let bytes=match bounded{
                    Ok(bytes)=>bytes,
                    // Preserve the known HTTP error class without exposing
                    // unread/untrusted response, URL or error chain. An
                    // unqualified body is terminal in this explicit mode.
                    Err(_) if !(200..300).contains(&status)=>return Err(ApiError{
                        status,result:format!("HTTP {status}"),message:String::new()
                    }.into()),
                    Err(error)=>return Err(error),
                };
                if strict_unique_keys {
                    parse_strict_unique_json(&bytes).unwrap_or(Value::Null)
                } else {
                    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
                }
            } else if strict_unique_keys {
                let advertised = Self::parse_single_content_length(response.headers(), "WPS control response")?;
                let bytes = read_seed_only_metadata_body(response, advertised)?;
                parse_strict_unique_json(&bytes).unwrap_or(Value::Null)
            } else {
                let bytes = response.bytes().unwrap_or_default();
                serde_json::from_slice(&bytes).unwrap_or(Value::Null)
            };
            let result = value.get("result").and_then(Value::as_str).unwrap_or_default().to_owned();
            let message = value.get("msg").and_then(Value::as_str).unwrap_or_default().to_owned();
            let success_status = (200..300).contains(&status);
            let ok_result = result.is_empty() || result == "ok";
            if success_status && ok_result {
                if self.seed_only_ephemeral{ensure!(!value.is_null(),"saved-seed metadata returned non-JSON response");}
                else{ensure!(!value.is_null(), "WPS returned a non-JSON response from {url}");}
                return Ok(value);
            }
            let error = if self.seed_only_ephemeral{
                seed_only_safe_api_error(status,&result)
            }else{
                ApiError {
                    status,
                    result: if result.is_empty() {
                        if success_status { format!("unexpected response ({content_type})") } else { format!("HTTP {status}") }
                    } else {
                        result
                    },
                    message,
                }
            };
            if !redirect_observed && !self.is_owned_loopback_fixture() && !self.seed_only_ephemeral && !auth_retried && is_auth_error(&anyhow::Error::new(ApiError { ..error.clone() })) {
                auth_retried = true;
                // If ensure_fresh already failed a full credential re-login
                // just before this request, do not immediately start another
                // TOTP/helper login.
                let skip = (self.wps_email.is_some() || self.nwafu.is_some()) && self.last_refresh_failed.swap(false, Ordering::Relaxed);
                if !skip {
                    let refreshed = self.refresh_session();
                    if refreshed.is_ok() {
                        continue;
                    }
                }
            }
            let transient = matches!(error.result.as_str(), "fileTaskDuplicated" | "apiRateLimitExceede" | "serviceUnavailable" | "tryLate") || error.status == 429;
            if !redirect_observed && !self.is_owned_loopback_fixture() && transient && transient_retries < 8 && (!self.seed_only_ephemeral||method==Method::GET&&!self.seed_only_provider_signed_storage) {
                transient_retries += 1;
                let delay = 400u64.saturating_mul(1u64 << transient_retries.min(5));
                cloudsync_transfer_io::sleep(Duration::from_millis(delay.min(10_000)));
                continue;
            }
            return Err(error.into());
        }
    }

    pub(crate) fn request_json(&self, method: Method, url: &str, query: &[(String, String)], body: Option<&Value>) -> Result<Value> {
        self.send_json(method, url, query, body)
    }

    // Login identity and signed-URL issuance are provider protocol evidence,
    // not arbitrary ordinary read redirects. Keep the original route exact.
    pub(crate) fn request_json_exact_control(&self, method: Method, url: &str, query: &[(String, String)], body: Option<&Value>) -> Result<Value> {
        self.send_json_mode(method, url, query, body, false, false)
    }

    fn drive(&self, path: &str) -> String {
        format!("{}{}", self.drive_base, path)
    }

    /// Enumerate the authenticated account's top-level spaces.
    pub fn list_spaces(&self) -> Result<Vec<WpsSpace>> {
        let info = self.login_info()?;
        self.list_spaces_for(&info)
    }

    /// Native cloudpush connector discovery. Requires the same Cookie session
    /// and WPS client headers as the desktop client; no secrets are logged.
    pub fn cloudpush_connector(&self, protocol: &str) -> Result<Value> {
        ensure!(!self.is_owned_loopback_fixture(),"WPS fixture cloudpush unavailable");
        ensure!(matches!(protocol, "tcp" | "udp"), "cloudpush protocol must be tcp or udp");
        self.ensure_fresh()?;
        let response = self.http.get("https://login.psvr.wps.cn/api/v1/connectors")
            // Native requests ask for encrypted channel keys; without this flag
            // the service returns Token/Connectors only.
            .query(&[("protocol", protocol), ("use_encrypt", "1")])
            .header(COOKIE, self.cookie_header())
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, &self.user_agent)
            .header("client-type", "wps-pc")
            .header("client-chan", "wps-pc")
            .header("client-ver", "12.1.0.20784")
            .timeout(Duration::from_secs(30)).send_io().context("request WPS cloudpush connectors")?;
        let status = response.status().as_u16();
        let value: Value = response.json().unwrap_or(Value::Null);
        ensure!((200..300).contains(&status) && value.get("Token").and_then(Value::as_str).is_some_and(|t| !t.is_empty()),
            "WPS cloudpush connector failed (HTTP {status})");
        Ok(value)
    }

    fn list_spaces_for(&self, info: &LoginInfo) -> Result<Vec<WpsSpace>> {
        let mut out = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        if info.is_company_account && info.companyid != 0 {
            let private_url = format!(
                "{}/3rd/plus/groups/v1/companies/{}/users/self/groups/private",
                self.plus_base, info.companyid
            );
            let private = self.request_json(Method::GET, &private_url, &[], None)?;
            if let Some(groups) = private.get("groups").and_then(Value::as_array) {
                for group in groups {
                    let id = group.get("group_id").and_then(json_i64).unwrap_or(0);
                    if id == 0 || !seen.insert(id) {
                        continue;
                    }
                    out.push(WpsSpace {
                        kind: "private".into(),
                        group_id: id,
                        company_id: group.get("company_id").and_then(json_i64).unwrap_or(info.companyid),
                        name: group.get("name").map(json_string).unwrap_or_else(|| format!("Company space {id}")),
                        root_folder_id: 0,
                    });
                }
            }
            let mut offset = 0i64;
            for _ in 0..100 {
                let query = vec![
                    ("companyid".into(), info.companyid.to_string()),
                    ("with_external_type".into(), "true".into()),
                    ("offset".into(), offset.to_string()),
                    ("count".into(), "100".into()),
                ];
                let page = self.request_json(Method::GET, &self.drive("/api/v5/groups"), &query, None)?;
                let groups = page.get("groups").and_then(Value::as_array).cloned().unwrap_or_default();
                if groups.is_empty() {
                    break;
                }
                let count = groups.len() as i64;
                for group in groups {
                    let id = group.get("id").and_then(json_i64).or_else(|| group.get("group_id").and_then(json_i64)).unwrap_or(0);
                    if id == 0 || !seen.insert(id) {
                        continue;
                    }
                    out.push(WpsSpace {
                        kind: "team".into(),
                        group_id: id,
                        company_id: group.get("corpid").and_then(json_i64).or_else(|| group.get("company_id").and_then(json_i64)).unwrap_or(info.companyid),
                        name: group.get("name").map(json_string).unwrap_or_else(|| format!("Team {id}")),
                        root_folder_id: 0,
                    });
                }
                offset += count;
            }
        } else {
            let page = self.request_json(Method::GET, &self.drive("/api/v3/groups"), &[], None)?;
            for group in page.get("groups").and_then(Value::as_array).cloned().unwrap_or_default() {
                let id = group.get("id").and_then(json_i64).or_else(|| group.get("group_id").and_then(json_i64)).unwrap_or(0);
                if id == 0 || !seen.insert(id) {
                    continue;
                }
                out.push(WpsSpace {
                    kind: "personal".into(),
                    group_id: id,
                    company_id: 0,
                    name: group.get("name").map(json_string).unwrap_or_else(|| format!("Personal space {id}")),
                    root_folder_id: 0,
                });
            }
        }
        Ok(out)
    }

    /// List all children of a group folder. `parent_id == 0` means group root.
    ///
    /// A listing is only complete after a page with `next_offset < 0`. Empty
    /// non-terminal pages, repeated/stalled offsets, a missing terminal marker
    /// and exhausting the page budget all fail closed so a partial listing can
    /// never be mistaken for remote deletions. Duplicate file ids are returned
    /// once.
    /// Exact positive selected folder and one terminal strict listing page,
    /// only under the explicit no-renewal saved seed policy. No parent walk,
    /// recursive listing, or data access is involved.
    pub fn seed_only_test_folder(&self,group_id:i64,folder_id:i64)->Result<(WpsSpace,Vec<WpsFile>)>{
        ensure!(self.seed_only_ephemeral&&group_id>0&&folder_id>0,"saved-seed scope unavailable");
        let (folder,_)=self.metadata_with_parent_evidence(folder_id)?;
        let folder=folder_from_metadata(folder,group_id,folder_id,None)?;
        ensure!(folder.group_id==group_id&&folder.root_folder_id==folder_id,"saved-seed folder identity mismatch");
        let mut collector=StrictDirectoryCollector::new(group_id,folder_id)?;
        let query=vec![("parentid".into(),folder_id.to_string()),("offset".into(),"0".into()),("count".into(),"200".into())];
        let raw=self.request_json(Method::GET,&self.drive(&format!("/api/v5/groups/{group_id}/files")),&query,None)?;
        ensure!(raw.get("files").and_then(Value::as_array).is_some_and(|files|files.len()<=1),"saved-seed test folder has unexpected entries");
        ensure!(collector.ingest(0,&raw)?.is_none(),"saved-seed test folder listing is not a single terminal page");
        let result=collector.finish()?;
        Ok((folder,result.files))
    }
    /// Strict observation of exactly one already-selected directory, using
    /// the existing normal authenticated listing transport. No callers yet:
    /// a terminal result must never authorize deletion or restore.
    pub(crate) fn observe_directory_readonly(&self,group_id:i64,parent_id:i64)->Result<StrictDirectoryObservation>{
        let mut collector=StrictDirectoryCollector::new(group_id,parent_id)?;
        let mut offset=0;
        loop {
            let query=vec![
                ("parentid".into(),parent_id.to_string()),
                ("offset".into(),offset.to_string()),
                ("count".into(),"200".into()),
            ];
            let raw=self.request_json(Method::GET,&self.drive(&format!("/api/v5/groups/{group_id}/files")),&query,None)
                .context("observe selected WPS directory")?;
            match collector.ingest(offset,&raw)? {
                Some(next)=>offset=next,
                None=>return collector.finish(),
            }
        }
    }

    pub fn list_children(&self, group_id: i64, parent_id: i64) -> Result<Vec<WpsFile>> {
        require_group_parent(group_id,parent_id)?;
        const MAX_LIST_PAGES: usize = 500;
        let mut out: Vec<WpsFile> = Vec::new();
        let mut seen_ids: BTreeSet<i64> = BTreeSet::new();
        let mut seen_offsets: BTreeSet<i64> = BTreeSet::new();
        let mut offset = 0i64;
        for page in 0..MAX_LIST_PAGES {
            ensure!(offset >= 0, "WPS listing returned a negative pagination offset");
            ensure!(!seen_offsets.is_empty() || offset == 0, "WPS listing did not start at offset 0");
            ensure!(seen_offsets.insert(offset), "WPS listing repeated pagination offset {offset} under parent {parent_id}; refusing a partial snapshot");
            let query = vec![
                ("parentid".into(), parent_id.to_string()),
                ("offset".into(), offset.to_string()),
                ("count".into(), "200".into()),
            ];
            let value = self
                .request_json(Method::GET, &self.drive(&format!("/api/v5/groups/{group_id}/files")), &query, None)
                .with_context(|| format!("list WPS folder {group_id}/{parent_id} page {page} at offset {offset}"))?;
            let next = value
                .get("next_offset")
                .and_then(json_i64)
                .with_context(|| format!("WPS listing page {page} for parent {parent_id} omitted next_offset; refusing a partial snapshot"))?;
            let files = value.get("files").cloned().map(decode_provider_files).transpose()?.unwrap_or_default();
            if files.is_empty() {
                ensure!(next < 0, "WPS listing returned an empty non-terminal page at offset {offset} (next_offset={next}); refusing a partial snapshot");
                break;
            }
            for mut f in files.into_iter().filter(|f| !f.deleted && f.id != 0) {
                if f.groupid == 0 {
                    f.groupid = group_id;
                }
                if f.parentid == 0 {
                    f.parentid = parent_id;
                }
                if seen_ids.insert(f.id) {
                    out.push(f);
                }
            }
            if next < 0 {
                break;
            }
            ensure!(!seen_offsets.contains(&next), "WPS listing repeated pagination offset {next} under parent {parent_id}; refusing a partial snapshot");
            ensure!(next > offset, "WPS listing did not advance at offset {offset} (next_offset={next}); refusing a partial snapshot");
            ensure!(page + 1 < MAX_LIST_PAGES, "WPS listing exceeded {MAX_LIST_PAGES} pages under parent {parent_id}; refusing a partial snapshot");
            offset = next;
        }
        Ok(out)
    }

    fn metadata_with_parent_evidence(&self, file_id: i64) -> Result<(WpsFile, bool)> {
        if file_id<=0{return Err(FolderResolutionError::InvalidIdentity.into())}
        let value = self.request_json(Method::GET, &self.drive(&format!("/api/v5/files/{file_id}/metadata")), &[("include".into(), "group".into())], None)?;
        decode_wps_metadata(value, file_id).map_err(|error|if error.downcast_ref::<FolderResolutionError>().is_some(){error}else{error.context(FolderResolutionError::InvalidMetadata)})
    }

    pub fn metadata(&self, file_id: i64) -> Result<WpsFile> {
        Ok(self.metadata_with_parent_evidence(file_id)?.0)
    }
    // Explicit ordinary direct-commit readback only. The host must prove
    // current selected scope and retain the private work directory. Do not
    // refresh/re-login, use configured alternate endpoints, or forward the
    // session to a storage address.
    pub fn ordinary_commit_metadata_supported(&self)->bool{
        self.exact_download_supported()&&!self.transform_active()
    }
    /// Whether an exact version can be downloaded. Unlike a comparison with
    /// plain bytes, the download decodes, so transform rules do not matter.
    pub fn exact_download_supported(&self)->bool{
        !self.seed_only_ephemeral&&self.ordinary_control_origin().is_ok()
    }
    fn require_ordinary_commit_metadata(&self)->Result<()>{
        ensure!(self.ordinary_commit_metadata_supported(),"WPS ordinary direct readback policy unavailable");Ok(())
    }
    // Callers that compare stored bytes with plain ones check the transform
    // rules themselves: `require_ordinary_commit_metadata`.
    fn commit_readonly_json(&self,path:&str,query:&[(String,String)],timeout:Duration)->Result<Value>{
        ensure!(self.exact_download_supported(),"WPS ordinary direct readback policy unavailable");
        let client=self.strict_control_client().map_err(|_|anyhow!("WPS readback metadata client unavailable"))?;
        self.read_bound_control_json(client,self.ordinary_control_origin()?,path,query,timeout,false)
    }
    // The caller supplies an already qualified exact configured authority.
    // No refresh, generic redirects, signed-storage credentials, or replay.
    fn read_bound_control_json(&self,client:&Client,origin:&str,path:&str,query:&[(String,String)],timeout:Duration,unique_keys:bool)->Result<Value>{
        self.check_bound_sync_session()?;
        let response=client.get(format!("{origin}{path}")).query(query).timeout(timeout)
            .header(COOKIE,self.cookie_header()).header(ACCEPT,"application/json").header(USER_AGENT,&self.user_agent)
            .send_io().map_err(seed_only_dynamic_transport_error)?;
        ensure!(response.status()==reqwest::StatusCode::OK,"WPS readback metadata request unverified");
        let all_lengths=response.headers().get_all(CONTENT_LENGTH);
        let mut lengths=all_lengths.iter();
        let advertised=lengths.next().map(|v|v.to_str().ok().and_then(|s|s.parse::<u64>().ok()).context("WPS metadata length invalid")).transpose()?;
        ensure!(lengths.next().is_none(),"WPS metadata length ambiguous");
        let bytes=read_seed_only_metadata_body(response,advertised)?;
        let value:Value=if unique_keys{
            parse_strict_unique_json(&bytes).map_err(|_|anyhow!("WPS readback metadata JSON invalid or ambiguous"))?
        }else{
            serde_json::from_slice(&bytes).map_err(|_|anyhow!("WPS readback metadata JSON invalid"))?
        };
        ensure!(value.is_object()&&value.get("result").is_none_or(|v|v.as_str()==Some("ok")),"WPS readback metadata result unverified");
        Ok(value)
    }
    fn observe_commit_metadata_with_timeout(&self,group_id:i64,file_id:i64,scope_parent:Option<i64>,timeout:Duration)->Result<CommitMetadataObservation>{
        self.observe_commit_metadata_and_listing(group_id,file_id,scope_parent,timeout,false,None).map(|(meta,_)|meta)
    }
    fn observe_commit_metadata_and_listing(&self,group_id:i64,file_id:i64,scope_parent:Option<i64>,timeout:Duration,require_listing:bool,expected_version:Option<i64>)->Result<(CommitMetadataObservation,Option<String>)>{
        self.observe_metadata_and_listing_with(group_id,file_id,scope_parent,timeout,require_listing,expected_version,
            |path,query,remaining|self.commit_readonly_json(path,query,remaining))
    }
    fn observe_metadata_and_listing_with(&self,group_id:i64,file_id:i64,scope_parent:Option<i64>,timeout:Duration,require_listing:bool,expected_version:Option<i64>,
        mut read:impl FnMut(&str,&[(String,String)],Duration)->Result<Value>)->Result<(CommitMetadataObservation,Option<String>)>{
        ensure!(group_id>0&&file_id>0&&scope_parent.is_none_or(|p|p>=0)&&!timeout.is_zero(),"WPS stable identity unavailable");
        let deadline=Instant::now().checked_add(timeout).context("WPS metadata deadline unavailable")?;
        let raw=read(&format!("/api/v5/files/{file_id}/metadata"),&[("include".into(),"group".into())],timeout)?;
        let mut meta=decode_commit_metadata_exact(&raw,group_id,file_id)?;
        // A positive metadata version contradicting the receipt cannot be
        // rescued by listing evidence. Preserve the typed contradiction and
        // avoid requesting a directory listing for an already wrong revision.
        if expected_version.is_some_and(|version|meta.version!=version){
            return Err(CommitMetadataVersionMismatch.into());
        }
        let mut listing_sha=None;
        if require_listing || needs_commit_listing(&meta) {
            // The requested parent selects a GET only. A missing parent must
            // be proved by the listing itself, including for a team root (0).
            let parent=scope_parent.or(meta.parent_id).context("WPS commit parent unavailable")?;
            ensure!(meta.parent_id.is_none_or(|p|p==parent),"WPS committed item live listing differs");
            let mut collector=StrictDirectoryCollector::new(group_id,parent)?;
            let mut offset=0;
            loop {
                let page=read(&format!("/api/v5/groups/{group_id}/files"),
                    &[("parentid".into(),parent.to_string()),("offset".into(),offset.to_string()),("count".into(),"200".into())],
                    commit_readback_remaining(deadline)?)?;
                match collector.ingest(offset,&page)? {
                    Some(next)=>offset=next,
                    None=>break,
                }
            }
            let listing=collector.finish()?;
            if needs_commit_listing(&meta){corroborate_commit_live(&mut meta,&listing)?;}
            if require_listing{
                // This is the actual terminal parent listing, not a value
                // filled by metadata. An absent SHA mandates independent
                // upload readback even when the metadata itself has one.
                let row=listing.files.iter().find(|r|r.id==meta.file_id)
                    .context("WPS committed item missing from live listing")?;
                ensure!(listing.group_id==meta.group_id&&Some(listing.parent_id)==meta.parent_id
                    &&listing.files.iter().filter(|r|r.id==meta.file_id||r.fname==row.fname).count()==1
                    &&row.id==meta.file_id&&row.groupid==meta.group_id&&Some(row.parentid)==meta.parent_id
                    &&row.fver==meta.version&&meta.name.as_deref()==Some(row.fname.as_str())
                    &&row.ftype=="file"&&meta.kind.as_deref()==Some("file")&&!row.deleted&&meta.deleted==Some(false)
                    &&u64::try_from(row.fsize).ok()==meta.size&&row.mtime>0&&Some(row.mtime)==meta.mtime,
                    "WPS committed item exact listing differs");
                let valid_sha=|sha:&str|sha.len()==40&&sha.bytes().all(|c|c.is_ascii_hexdigit());
                ensure!(row.fsha.is_empty()||(valid_sha(&row.fsha)
                    &&meta.sha1.as_deref().is_none_or(|s|s.is_empty()||s.eq_ignore_ascii_case(&row.fsha))),
                    "WPS committed item listing checksum contradicts metadata");
                listing_sha=(!row.fsha.is_empty()).then(||row.fsha.clone());
            }
        }
        Ok((meta,listing_sha))
    }
    pub fn observe_commit_metadata_exact(&self,group_id:i64,file_id:i64)->Result<CommitMetadataObservation>{
        self.require_ordinary_commit_metadata()?;
        self.observe_commit_metadata_with_timeout(group_id,file_id,None,Duration::from_secs(90))
    }
    /// The stored version that an exact, decoding download is bound to.
    pub fn observe_download_metadata_exact(&self,group_id:i64,file_id:i64)->Result<CommitMetadataObservation>{
        self.observe_commit_metadata_with_timeout(group_id,file_id,None,Duration::from_secs(90))
    }
    /// Corroborate a custom configured WPS origin for a read-only download.
    /// This does not extend official commit/readback support or qualify a
    /// signed-provider storage ticket. The actual metadata and complete
    /// exact-parent listing must agree and the listing must supply a valid
    /// protocol checksum. The generic owned download checks that checksum on
    /// its live body; the caller brackets it with this observation again.
    pub fn observe_configured_download_metadata(&self,group_id:i64,parent_id:i64,file_id:i64)->Result<CommitMetadataObservation>{
        ensure!(!self.seed_only_ephemeral&&!self.exact_download_supported(),"configured WPS download observation unavailable");
        self.check_bound_sync_session()?;
        let url=reqwest::Url::parse(&self.drive_base).map_err(|_|anyhow!("configured WPS control origin invalid"))?;
        ensure!(matches!(url.scheme(),"https"|"http")&&url.has_host()&&url.username().is_empty()
            &&url.password().is_none()&&url.query().is_none()&&url.fragment().is_none(),
            "configured WPS control origin invalid");
        // The configured ordinary client already has automatic redirects and
        // retries disabled; retain its per-connection proxy/TLS setting but
        // use this direct exact control request, not the generic hop executor.
        let (mut meta,listing_sha)=self.observe_metadata_and_listing_with(group_id,file_id,Some(parent_id),
            Duration::from_secs(90),true,None,
            |path,query,remaining|self.read_bound_control_json(&self.http,&self.drive_base,path,query,remaining,true))?;
        let sha=listing_sha.context("configured WPS replacement requires an authoritative listing SHA-1; original retained")?;
        ensure!(sha.len()==40&&sha.bytes().all(|b|b.is_ascii_hexdigit()),"configured WPS replacement listing checksum invalid");
        meta.sha1=Some(sha.to_ascii_lowercase());
        Ok(meta)
    }

    /// Read a positive upload identity inside a known parent with one budget
    /// for the metadata request and all corroborating directory pages.
    pub fn observe_upload_metadata_exact(&self,group_id:i64,parent_id:i64,file_id:i64,timeout:Duration)->Result<CommitMetadataObservation>{
        self.require_ordinary_commit_metadata()?;
        self.observe_commit_metadata_with_timeout(group_id,file_id,Some(parent_id),timeout)
    }
    /// Qualify a new positive upload using its exact metadata and the actual
    /// terminal selected parent listing in the same deadline. The returned
    /// optional SHA is solely the listing's evidence, never metadata fill-in.
    pub fn observe_upload_metadata_with_parent_checksum_exact(&self,group_id:i64,parent_id:i64,file_id:i64,timeout:Duration)->Result<(CommitMetadataObservation,Option<String>)>{
        self.require_ordinary_commit_metadata()?;
        self.observe_commit_metadata_and_listing(group_id,file_id,Some(parent_id),timeout,true,None)
    }
    /// Same terminal-listing proof, but bind an already positive commit
    /// receipt version before issuing the corroborating listing requests.
    pub fn observe_upload_metadata_at_version_with_parent_checksum_exact(&self,group_id:i64,parent_id:i64,file_id:i64,version:i64,timeout:Duration)->Result<(CommitMetadataObservation,Option<String>)>{
        ensure!(version>0,"WPS positive upload receipt version unavailable");
        self.require_ordinary_commit_metadata()?;
        self.observe_commit_metadata_and_listing(group_id,file_id,Some(parent_id),timeout,true,Some(version))
    }
    /// Verify WPS SHA-1 and the local BLAKE3 identity during the same bounded read.
    pub fn readback_commit_exact(&self,expected:&CommitMetadataObservation,work:&Path,expected_sha1:&str,expected_blake3:&str,budget:CommitReadbackBudget)->Result<CommitReadback>{
        self.require_ordinary_commit_metadata()?;
        let size=commit_metadata_readback_size(expected)?;
        let deadline=budget.deadline(size)?;
        ensure!(expected_sha1.len()==40&&expected_sha1.bytes().all(|b|b.is_ascii_hexdigit())&&
            expected_blake3.len()==64&&expected_blake3.bytes().all(|b|b.is_ascii_hexdigit())&&
            commit_metadata_sha1_compatible(expected.sha1.as_deref(),expected_sha1),
            "WPS readback expected local digest unavailable or differs from provider metadata");
        let response=self.open_version_readback(expected,size,deadline)?;
        let mut temporary=tempfile::NamedTempFile::new_in(work)?;
        let (hash,sha1)=read_commit_exact_bytes(response,payload::Writer::new(temporary.as_file(),0)?,size,expected_sha1,expected_blake3,deadline)?;
        commit_readback_remaining(deadline)?;temporary.flush()?;temporary.as_file().sync_all()?;
        let metadata=self.finish_version_readback(expected,deadline)?;
        Ok(CommitReadback{metadata,download:Download{file:temporary,size,hash,sha1:sha1.clone(),stored_size:size,stored_sha1:sha1}})
    }

    /// Compare current bytes before requesting another upload ticket. This
    /// bounded comparison cannot establish a previous commit response.
    pub fn current_version_matches_bytes(&self,expected:&CommitMetadataObservation,size:u64,blake3:&str,sha1:&str)->Result<bool>{
        self.require_ordinary_commit_metadata()?;
        ensure!(commit_metadata_readback_size(expected)?==size && blake3.len()==64 && sha1.len()==40 &&
            blake3.bytes().chain(sha1.bytes()).all(|b|b.is_ascii_hexdigit()),"WPS comparison identity unavailable");
        let timeout=Duration::from_secs(90u64.saturating_add(size.div_ceil(256*1024)).min(86400));
        let deadline=Instant::now().checked_add(timeout).context("WPS comparison deadline unavailable")?;
        let response=self.open_version_readback(expected,size,deadline)?;
        let (hash,stored)=hash_exact_version_bytes(response,std::io::sink(),size,deadline)?;
        self.finish_version_readback(expected,deadline)?;
        ensure!(commit_metadata_sha1_compatible(expected.sha1.as_deref(),&stored),"WPS comparison metadata checksum differs");
        Ok(hash.eq_ignore_ascii_case(blake3)&&stored.eq_ignore_ascii_case(sha1))
    }

    /// Content equality for an existing exact raw version when the actual
    /// provider metadata supplies no SHA1. This is not commit reconciliation
    /// and never qualifies a positive upload receipt. Keep the same WPS
    /// ticket query, status, length, deadline, EOF and before/after identity.
    #[doc(hidden)]
    pub fn current_version_matches_b3_without_provider_checksum(&self,expected:&CommitMetadataObservation,identity:LogicalUploadIdentity)->Result<bool>{
        self.require_ordinary_commit_metadata()?;
        let size=identity.bytes();
        ensure!(commit_metadata_readback_size(expected)?==size&&expected.sha1.as_deref().is_none_or(str::is_empty),
            "WPS checksumless comparison requires exact metadata without provider checksum");
        let timeout=Duration::from_secs(90u64.saturating_add(size.div_ceil(256*1024)).min(86400));
        let deadline=Instant::now().checked_add(timeout).context("WPS comparison deadline unavailable")?;
        let response=self.open_version_readback(expected,size,deadline)?;
        let hash=hash_exact_version_b3_observed(response,std::io::sink(),size,deadline,|_|{})?;
        self.finish_version_readback(expected,deadline)?;
        Ok(hash==identity.blake3())
    }

    fn open_version_readback(&self,expected:&CommitMetadataObservation,size:u64,deadline:Instant)->Result<cloudsync_transfer_io::http::Response>{
        ensure!(self.observe_commit_metadata_with_timeout(expected.group_id,expected.file_id,expected.parent_id,commit_readback_remaining(deadline)?)?==*expected,"WPS readback metadata changed");
        let ticket=self.commit_readonly_json(&format!("/api/v5/groups/{}/files/{}/download",expected.group_id,expected.file_id),
            &[("support_checksums".into(),"sha1".into())],commit_readback_remaining(deadline)?)?;
        for (field,expected_value) in [("fver",expected.version),("fsize",i64::try_from(size)?)]{
            if let Some(value)=ticket.get(field){ensure!(wps_identity_decimal(value)==Some(expected_value),"WPS readback ticket identity differs");}
        }
        let raw=ticket.get("url").and_then(Value::as_str).context("WPS readback signed address unavailable")?;
        commit_readback_remaining(deadline)?;
        let storage=self.ordinary_storage_client(raw)?;
        // OS DNS resolution is synchronous; the caller's supervised deadline
        // remains necessary. Never send if that resolution exhausted the budget.
        let response=storage.get(raw).header(USER_AGENT,&self.user_agent).timeout(commit_readback_remaining(deadline)?).send_io().map_err(seed_only_dynamic_transport_error)?;
        ensure!(response.status()==reqwest::StatusCode::OK,"WPS readback storage status unverified");
        let all_lengths=response.headers().get_all(CONTENT_LENGTH);
        let mut lengths=all_lengths.iter();
        if let Some(length)=lengths.next(){ensure!(length.to_str().ok().and_then(|s|s.parse::<u64>().ok())==Some(size),"WPS readback advertised size differs");}
        ensure!(lengths.next().is_none(),"WPS readback size ambiguous");
        Ok(response)
    }

    fn finish_version_readback(&self,expected:&CommitMetadataObservation,deadline:Instant)->Result<CommitMetadataObservation>{
        let metadata=self.observe_commit_metadata_with_timeout(expected.group_id,expected.file_id,expected.parent_id,commit_readback_remaining(deadline)?)?;
        commit_readback_remaining(deadline)?;
        ensure!(metadata==*expected,"WPS readback final metadata changed");
        Ok(metadata)
    }

    /// Query WPS's native change-status cursor: the newest event id per group.
    ///
    /// This is only a wake-up hint for the synchronization loop. It is not an
    /// authoritative change list: the full paginated v5 listing plus the
    /// `fver`/`mtime`/`fsize`/`fsha` comparison still decides every action.
    /// A non-`ok` API result is returned as an error by `request_json`; a
    /// response without event groups yields an empty map (the caller falls
    /// back to its normal polling interval).
    pub fn latest_group_events(&self) -> Result<BTreeMap<i64, i64>> {
        let value = self.request_json(Method::GET, &self.drive("/api/v3/events/status_info"), &[], None).context("query WPS native event status")?;
        let mut out = BTreeMap::new();
        for group in value.get("groups").and_then(Value::as_array).into_iter().flatten() {
            let Some(id) = group.get("id").and_then(json_i64).or_else(|| group.get("group_id").and_then(json_i64)) else { continue };
            if id == 0 {
                continue;
            }
            let last = group.get("last_event");
            let Some(event) = last.and_then(json_i64).or_else(|| last.and_then(|value| value.get("id")).and_then(json_i64)) else { continue };
            out.insert(id, event);
        }
        Ok(out)
    }

    /// Resolve selected folder ids to displayable roots, including the group
    /// name returned by metadata.
    pub fn resolve_folder(&self, group_id: i64, file_id: i64) -> Result<WpsSpace> {
        if group_id<0{return Err(FolderResolutionError::DifferentGroup.into())}
        let (file, parent_known) = self.metadata_with_parent_evidence(file_id)?;
        let actual_group = folder_metadata_group(&file, group_id, file_id)?;
        let listed = if let Some(category) = needs_parent_folder_confirmation(&file.ftype) {
            // Missing or sharefolder metadata type is not standalone proof of an
            // ordinary directory. Consult only the explicitly identified parent
            // in the same group and require its listing to corroborate `folder`.
            if !parent_known||file.parentid<0{return Err(anyhow::Error::new(FolderResolutionError::ParentMissing).context(category))}
            self.list_children(actual_group, file.parentid)?.into_iter().find(|f| f.id == file_id)
        } else {
            None
        };
        folder_from_metadata(file, group_id, file_id, listed)
    }

    fn get_download_url(&self, group_id: i64, file_id: i64) -> Result<String> {
        require_group_file(group_id,file_id)?;
        let path = format!("/api/v5/groups/{group_id}/files/{file_id}/download");
        let value = self.request_json_exact_control(Method::GET, &self.drive(&path), &[("support_checksums".into(), "sha1".into())], None)?;
        let url = value.get("url").and_then(Value::as_str).unwrap_or_default().to_owned();
        ensure!(!url.is_empty(), "WPS returned an empty download URL for file {file_id}");
        Ok(url)
    }

    /// Download and decode a file to a temporary file under `work`, computing
    /// CloudSync's BLAKE3 content hash and SHA-1 of the logical plaintext.
    ///
    /// When the transparent transform pipeline is enabled, the stored object
    /// is decrypted and then decompressed; `stored_size`/`stored_sha1` keep
    /// the WPS listing values (ciphertext) for remote-version verification,
    /// while `size`/`hash`/`sha1` describe the plaintext written to `file`.
    pub fn download_to(&self, group_id: i64, file_id: i64, work: &Path) -> Result<Download> {
        self.download_to_with_progress(group_id,file_id,work,None)
    }
    pub fn download_to_for_path(&self, group_id: i64, file_id: i64, relative_path: &str, work: &Path) -> Result<Download> {
        self.download_to_for_path_with_progress(group_id, file_id, relative_path, work, None)
    }
    pub fn download_to_with_progress(&self, group_id:i64,file_id:i64,work:&Path,progress:Option<&TransferProgress>)->Result<Download>{
        Ok(self.download_to_inner(group_id, file_id, None, None, work, progress)?.0)
    }
    pub fn download_to_for_path_with_progress(&self, group_id:i64,file_id:i64,relative_path:&str,work:&Path,progress:Option<&TransferProgress>)->Result<Download>{
        Ok(self.download_to_inner(group_id, file_id, Some(relative_path), None, work, progress)?.0)
    }
    pub fn download_to_for_path_with_codec(&self, group_id:i64,file_id:i64,relative_path:&str,recorded_codec:Option<&str>,work:&Path,progress:Option<&TransferProgress>)->Result<Download>{
        Ok(self.download_to_inner(group_id, file_id, Some(relative_path), recorded_codec, work, progress)?.0)
    }
    pub fn download_to_for_path_with_codec_report(&self, group_id:i64,file_id:i64,relative_path:&str,recorded_codec:Option<&str>,work:&Path,progress:Option<&TransferProgress>)->Result<(Download, &'static str)>{
        self.download_to_inner(group_id, file_id, Some(relative_path), recorded_codec, work, progress)
    }
    /// Exact same codec/extent/physical BLAKE3 readback, without an old
    /// logical SHA1 on either decoded writing or independent readback.
    pub fn download_b3_to_for_path_with_codec_report(&self,group_id:i64,file_id:i64,relative_path:&str,recorded_codec:Option<&str>,work:&Path,progress:Option<&TransferProgress>)->Result<(B3Download,&'static str)>{
        let (tmp,receipt)=self.download_to_mode(group_id,file_id,Some(relative_path),recorded_codec,work,progress,false)?;
        let r=receipt.into_b3()?;
        Ok((B3Download{file:tmp,size:r.size,hash:r.hash,stored_size:r.stored_size,stored_sha1:r.stored_sha1},r.codec))
    }
    /// Decode the actual complete response into one caller-owned protected
    /// final stage. The SDK never chooses a scratch file or publishes a path.
    /// A known listing extent and digest are checked before releasing the
    /// stage, while the caller independently retains/rechecks remote revision
    /// and local replacement authority. Transport retry is allowed only once
    /// the partial exact stage was safely discarded by the owner.
    pub fn download_owned_for_path<S:OwnedFinalDownloadStage>(
        &self,group_id:i64,file_id:i64,relative_path:&str,recorded_codec:Option<&str>,
        known_stored_size:Option<u64>,known_stored_sha1:Option<&str>,
        create:impl FnMut(Option<u64>)->Result<S>,progress:Option<&TransferProgress>,
    )->Result<OwnedFinalDownload<S>>{
        self.download_owned_for_path_mode(group_id,file_id,relative_path,recorded_codec,known_stored_size,known_stored_sha1,create,progress,true)?.into_legacy()
    }
    pub fn download_owned_b3_for_path<S:OwnedFinalDownloadStage>(
        &self,group_id:i64,file_id:i64,relative_path:&str,recorded_codec:Option<&str>,
        known_stored_size:Option<u64>,known_stored_sha1:Option<&str>,
        create:impl FnMut(Option<u64>)->Result<S>,progress:Option<&TransferProgress>,
    )->Result<OwnedB3FinalDownload<S>>{
        self.download_owned_for_path_mode(group_id,file_id,relative_path,recorded_codec,known_stored_size,known_stored_sha1,create,progress,false)?.into_b3()
    }
    fn download_owned_for_path_mode<S:OwnedFinalDownloadStage>(
        &self,group_id:i64,file_id:i64,relative_path:&str,recorded_codec:Option<&str>,
        known_stored_size:Option<u64>,known_stored_sha1:Option<&str>,
        mut create:impl FnMut(Option<u64>)->Result<S>,progress:Option<&TransferProgress>,legacy_logical_sha1:bool,
    )->Result<OwnedDecodedDownload<S>>{
        ensure!(!self.seed_only_ephemeral,"ordinary owned download unavailable for saved-seed scope");
        ensure!(known_stored_sha1.is_none_or(|v|v.len()==40&&v.bytes().all(|b|b.is_ascii_hexdigit())),"invalid expected stored SHA-1");
        let (legacy_opt,policy_opt)=self.snapshot_transforms();
        let relative_path=Some(relative_path);
        let legacy_transform=select_path_transform(legacy_opt.as_ref(),policy_opt.as_ref(),relative_path)?.cloned();
        self.download_complete_with_consumer(group_id,file_id,None,known_stored_size,|response,advertised,display_total|{
            use CompleteDownloadAttemptError::Terminal;
            if advertised.zip(known_stored_size).is_some_and(|(a,b)|a!=b){
                return Err(Terminal(anyhow!("owned download advertised extent differs from listing")))
            }
            let len=known_stored_size.or(advertised);
            let owned=create(len).map_err(Terminal)?;
            consume_complete_download_to_owner_mode(response,len,display_total,known_stored_sha1,progress,owned,legacy_logical_sha1,|reader,writer|{
                decode_complete_download(reader,len,writer,relative_path,recorded_codec,legacy_transform.as_ref(),policy_opt.as_ref())
            })
        })
    }
    /// Stronger ordinary replacement path: bind the exact current provider
    /// revision before opening the signed body, bracket the full verified
    /// stream, and re-read wire digests independently if the provider lacks
    /// a checksum. The caller still owns local publication authority.
    pub fn download_owned_exact_for_path<S:OwnedFinalDownloadStage>(
        &self,expected:&CommitMetadataObservation,relative_path:&str,recorded_codec:Option<&str>,
        timeout:Duration,create:impl FnOnce(u64)->Result<S>,progress:Option<&TransferProgress>,
    )->Result<OwnedFinalDownload<S>>{
        self.download_owned_exact_mode(expected,relative_path,recorded_codec,timeout,create,progress,true)?.into_legacy()
    }
    pub fn download_owned_b3_exact_for_path<S:OwnedFinalDownloadStage>(
        &self,expected:&CommitMetadataObservation,relative_path:&str,recorded_codec:Option<&str>,
        timeout:Duration,create:impl FnOnce(u64)->Result<S>,progress:Option<&TransferProgress>,
    )->Result<OwnedB3FinalDownload<S>>{
        self.download_owned_exact_mode(expected,relative_path,recorded_codec,timeout,create,progress,false)?.into_b3()
    }
    fn download_owned_exact_mode<S:OwnedFinalDownloadStage>(
        &self,expected:&CommitMetadataObservation,relative_path:&str,recorded_codec:Option<&str>,
        timeout:Duration,create:impl FnOnce(u64)->Result<S>,progress:Option<&TransferProgress>,legacy_logical_sha1:bool,
    )->Result<OwnedDecodedDownload<S>>{
        ensure!(!self.seed_only_ephemeral&&!timeout.is_zero()&&timeout<=Duration::from_secs(86400),
            "owned exact download scope or deadline invalid");
        let size=commit_metadata_readback_size(expected)?;
        let deadline=Instant::now().checked_add(timeout).context("owned exact download deadline unavailable")?;
        let expected_sha=expected.sha1.as_deref().filter(|s|!s.is_empty());
        let (legacy_opt,policy_opt)=self.snapshot_transforms();
        let relative_path=Some(relative_path);
        let legacy_transform=select_path_transform(legacy_opt.as_ref(),policy_opt.as_ref(),relative_path)?.cloned();
        let response=self.open_version_readback(expected,size,deadline)?;
        let stage=create(size)?;
        let owned=consume_complete_download_to_owner_mode(response,Some(size),Some(size),expected_sha,progress,stage,legacy_logical_sha1,|reader,writer|{
            decode_complete_download(reader,Some(size),writer,relative_path,recorded_codec,legacy_transform.as_ref(),policy_opt.as_ref())
        }).map_err(download_attempt_error)?;
        let final_check=(||->Result<()>{
            self.finish_version_readback(expected,deadline)?;
            if expected_sha.is_none(){
                let second=self.open_version_readback(expected,size,deadline)?;
                let (b3,sha)=hash_exact_version_bytes(second,std::io::sink(),size,deadline)?;
                self.finish_version_readback(expected,deadline)?;
                ensure!(b3==owned.receipt.b3.stored_blake3&&sha.eq_ignore_ascii_case(&owned.receipt.b3.stored_sha1),
                    "owned exact download independent wire receipt differs");
            }
            owned.stage()?.verify_identity()?;Ok(())
        })();
        if let Err(e)=final_check{
            owned.abort().context("owned final stage cleanup uncertain; no publication")?;
            return Err(e)
        }
        Ok(owned)
    }
    fn download_to_inner(&self, group_id:i64,file_id:i64,relative_path:Option<&str>,recorded_codec:Option<&str>,work:&Path,progress:Option<&TransferProgress>)->Result<(Download, &'static str)>{
        let (file,receipt)=self.download_to_mode(group_id,file_id,relative_path,recorded_codec,work,progress,true)?;
        let r=receipt.into_legacy()?;
        Ok((Download{file,size:r.size,hash:r.hash,sha1:r.sha1,stored_size:r.stored_size,stored_sha1:r.stored_sha1},r.codec))
    }
    fn download_to_mode(&self,group_id:i64,file_id:i64,relative_path:Option<&str>,recorded_codec:Option<&str>,work:&Path,progress:Option<&TransferProgress>,legacy_logical_sha1:bool)->Result<(tempfile::NamedTempFile,DecodedDownloadReceipt)>{
        let (legacy_opt,policy_opt)=self.snapshot_transforms();
        let legacy_transform=select_path_transform(legacy_opt.as_ref(),policy_opt.as_ref(),relative_path)?.cloned();
        self.download_complete_with_consumer(group_id,file_id,None,None,|response,expected_len,display_total|{
            consume_complete_download_body_mode(response,expected_len,display_total,work,progress,legacy_logical_sha1,|reader,writer|{
                decode_complete_download(reader,expected_len,writer,relative_path,recorded_codec,legacy_transform.as_ref(),policy_opt.as_ref())
                    .with_context(||format!("decode WPS file {group_id}/{file_id}"))
            })
        })
    }

    /// Host-only display denominator for a known ordinary remote listing.
    /// It is not framing, a download limit, or successful publication evidence.
    #[doc(hidden)]
    pub fn download_ordinary_with_listing_progress(&self,group_id:i64,file_id:i64,work:&Path,listing_size:u64,progress:Option<&TransferProgress>)->Result<Download>{
        ensure!(!self.seed_only_ephemeral&&!self.transform_active(),"ordinary listing progress requires an untransformed download");
        self.download_stored(group_id,file_id,work,progress,None,Some(listing_size))
    }
    #[doc(hidden)]
    pub fn download_ordinary_b3_with_listing_progress(&self,group_id:i64,file_id:i64,work:&Path,listing_size:u64,progress:Option<&TransferProgress>)->Result<B3Download>{
        ensure!(!self.seed_only_ephemeral&&!self.transform_active(),"ordinary listing progress requires an untransformed download");
        let (file,receipt)=self.download_stored_mode(group_id,file_id,work,progress,None,Some(listing_size),false)?;
        let r=receipt.into_b3()?;
        Ok(B3Download{file,size:r.size,hash:r.hash,stored_size:r.stored_size,stored_sha1:r.stored_sha1})
    }
    /// Saved-seed dedicated scope using the same sole final-stage capability.
    /// No relaxation of its exact stored extent, credential or codec guard.
    pub fn download_seed_only_owned_exact<S:OwnedFinalDownloadStage>(
        &self,group_id:i64,file_id:i64,expected_size:u64,mut create:impl FnMut(u64)->Result<S>,
        progress:Option<&TransferProgress>,
    )->Result<OwnedFinalDownload<S>>{
        ensure!(self.seed_only_ephemeral&&!self.transform_active()&&expected_size<=SEED_ONLY_MAX_TRANSFER_BYTES,
            "saved-seed exact owned download size or policy unavailable");
        self.download_complete_with_consumer(group_id,file_id,Some(expected_size),None,|response,_,display_total|{
            let owned=create(expected_size).map_err(CompleteDownloadAttemptError::Terminal)?;
            consume_complete_download_to_owner(response,Some(expected_size),display_total,None,progress,owned,|r,w|{
                Ok((std::io::copy(r,w)?,"plain"))
            })
        })
    }
    /// Saved-seed exact raw digest-only receipt. The caller retains its
    /// existing strict selected account/group/file/version observations
    /// before and after; this adds no authority and writes no payload.
    pub fn observe_seed_only_exact(&self,group_id:i64,file_id:i64,expected_size:u64,
        progress:Option<&TransferProgress>)->Result<OwnedDownloadReceipt>{
        ensure!(self.seed_only_ephemeral&&!self.transform_active()&&expected_size<=SEED_ONLY_MAX_TRANSFER_BYTES,
            "saved-seed exact digest readback size or policy unavailable");
        self.download_complete_with_consumer(group_id,file_id,Some(expected_size),None,|response,_,display_total|{
            consume_decoded_download(response,std::io::sink(),Some(expected_size),display_total,progress,Some(expected_size),
                |reader,writer|Ok((std::io::copy(reader,writer)?,"plain")))
        })
    }
    /// Exact bounded complete ordinary download for the qualified test only.
    pub fn download_seed_only_exact(&self,group_id:i64,file_id:i64,work:&Path,expected_size:u64,progress:Option<&TransferProgress>)->Result<Download>{
        ensure!(self.seed_only_ephemeral&&!self.transform_active()&&expected_size<=SEED_ONLY_MAX_TRANSFER_BYTES,
            "saved-seed exact download size or policy unavailable");
        self.download_stored(group_id,file_id,work,progress,Some(expected_size),None)
    }
    fn parse_single_content_length(headers: &reqwest::header::HeaderMap, context: &str) -> Result<Option<u64>> {
        let mut values = headers.get_all(CONTENT_LENGTH).iter();
        let Some(first) = values.next() else {
            return Ok(None);
        };
        let len = first
            .to_str()
            .ok()
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u64>().ok())
            .with_context(|| format!("{context} has invalid Content-Length"))?;
        // Conservative policy: reject multiple field values even if equal.
        // An absent header remains legal for a correctly framed chunked body.
        ensure!(values.next().is_none(), "{context} has duplicate Content-Length headers");
        Ok(Some(len))
    }

    fn download_resolution_result<T>(result: Result<T>, attempt: usize, group_id: i64, file_id: i64) -> Result<T> {
        if attempt == 0 { result }
        else { result.with_context(|| format!("download WPS file {group_id}/{file_id}")) }
    }

    /// Download the raw stored object (ciphertext when transforms are on).
    fn download_stored(&self, group_id: i64, file_id: i64, work: &Path, progress:Option<&TransferProgress>,seed_expected:Option<u64>,listing_progress_size:Option<u64>) -> Result<Download> {
        let(file,receipt)=self.download_stored_mode(group_id,file_id,work,progress,seed_expected,listing_progress_size,true)?;
        let r=receipt.into_legacy()?;
        Ok(Download{file,size:r.size,hash:r.hash,sha1:r.sha1,stored_size:r.stored_size,stored_sha1:r.stored_sha1})
    }
    fn download_stored_mode(&self,group_id:i64,file_id:i64,work:&Path,progress:Option<&TransferProgress>,seed_expected:Option<u64>,listing_progress_size:Option<u64>,legacy_logical_sha1:bool)->Result<(tempfile::NamedTempFile,DecodedDownloadReceipt)>{
        self.download_complete_with_consumer(group_id,file_id,seed_expected,listing_progress_size,|response,expected_len,display_total|{
            consume_complete_download_body_mode(response,seed_expected.or(expected_len),display_total,work,progress,legacy_logical_sha1,|reader,writer|{
                // Retain the prior bounded download scratch throughput.
                let mut buffer=vec![0u8;download_scratch_len(seed_expected.or(expected_len))];let mut n=0u64;
                loop{let count=reader.read(&mut buffer)?;if count==0{break}writer.write_all(&buffer[..count])?;n=n.checked_add(count as u64).context("download extent overflow")?;}
                Ok((n,"plain"))
            })
        })
    }
    fn download_complete_with_consumer<T>(&self,group_id:i64,file_id:i64,seed_expected:Option<u64>,listing_progress_size:Option<u64>,
        mut consume:impl FnMut(cloudsync_transfer_io::http::Response,Option<u64>,Option<u64>)->std::result::Result<T,CompleteDownloadAttemptError>,
    )->Result<T>{
        require_group_file(group_id,file_id)?;
        self.ensure_fresh()?;
        ensure!(!self.seed_only_ephemeral||seed_expected.is_some_and(|n|n<=SEED_ONLY_MAX_TRANSFER_BYTES),"saved-seed download requires exact bounded size");
        let max_attempts = if self.seed_only_provider_signed_storage||self.is_owned_loopback_fixture(){1}else{3};
        let mut last_error = None;
        for attempt in 0..max_attempts {
            let resolved=(|| -> Result<(String,Option<Client>)> {
                let url=if self.seed_only_provider_signed_storage{
                    self.get_download_url(group_id,file_id).map_err(|e|seed_only_dynamic_api_error(e,SeedOnlyStorageFault::DownloadUrlUnverified))?
                }else{self.get_download_url(group_id,file_id)?};
                let dynamic_storage=if self.is_owned_loopback_fixture(){
                    Some(self.ordinary_storage_client(&url)?)
                }else if self.seed_only_provider_signed_storage{
                    Some(seed_only_provider_storage_client(&url,self.connection_security)?)
                }else{
                    if self.seed_only_ephemeral{seed_only_qualify_storage(&url,"download",&self.seed_only_storage_hosts)?;}
                    None
                };
                Ok((url,dynamic_storage))
            })();
            // Preserve initial resolution errors (including typed seed faults).
            // Later resolution failures now belong to the started download.
            let (url,dynamic_storage)=Self::download_resolution_result(resolved,attempt,group_id,file_id)?;
            let storage=dynamic_storage.as_ref().unwrap_or(&self.http);
            let request=storage.get(&url).header(USER_AGENT,&self.user_agent).timeout(Duration::from_secs(300));
            let request=if self.seed_only_provider_signed_storage{request}else{request.header(REFERER,"https://drive.wps.cn/")};
            let response=match request.send_io(){
                Ok(r) => r,
                Err(e) => {
                    if self.seed_only_provider_signed_storage{return Err(seed_only_dynamic_transport_error(e))}
                    last_error = Some(anyhow!(e));
                    if attempt + 1 < max_attempts {
                        cloudsync_transfer_io::sleep(Duration::from_millis(400 * (attempt as u64 + 1)));
                        continue;
                    }
                    break;
                }
            };
            if response.status().is_redirection(){
                // Signed storage URLs are not generic redirect requests.
                if self.seed_only_provider_signed_storage{return Err(SeedOnlyStorageFault::HttpRejected.into())}
                bail!("WPS signed storage redirect is not permitted (HTTP {})",response.status());
            }
            if response.status() != reqwest::StatusCode::OK {
                if self.seed_only_provider_signed_storage{return Err(SeedOnlyStorageFault::HttpRejected.into())}
                last_error = Some(anyhow!("WPS download HTTP {} (expected a complete 200 response)", response.status()));
                if attempt + 1 < max_attempts {
                    cloudsync_transfer_io::sleep(Duration::from_millis(400 * (attempt as u64 + 1)));
                    continue;
                }
                break;
            }
            let expected_len = match Self::parse_single_content_length(response.headers(), "WPS download") {
                Ok(len) => len,
                Err(err) => {
                    if self.seed_only_provider_signed_storage{return Err(SeedOnlyStorageFault::BytesUnverified.into())}
                    if self.seed_only_ephemeral{return Err(anyhow!("saved-seed download advertised length mismatch"))}
                    last_error = Some(err);
                    if attempt + 1 < max_attempts {
                        cloudsync_transfer_io::sleep(Duration::from_millis(400 * (attempt as u64 + 1)));
                        continue;
                    }
                    break;
                }
            };
            if let Some(expected)=seed_expected{
                if self.seed_only_provider_signed_storage{
                    seed_only_dynamic_check(!response.headers().contains_key(CONTENT_LENGTH)||expected_len==Some(expected),SeedOnlyStorageFault::BytesUnverified)?;
                }else{ensure!(!response.headers().contains_key(CONTENT_LENGTH)||expected_len==Some(expected),"saved-seed download advertised length mismatch");}
            }
            // Only if framing omits Content-Length may the ordinary host
            // supply its listing size for presentation. A present malformed
            // header is already rejected above.
            let display_total=expected_len.or_else(||if response.headers().contains_key(CONTENT_LENGTH){None}else{listing_progress_size});
            match consume(response,expected_len,display_total){
                Ok(value)=>return Ok(value),
                Err(CompleteDownloadAttemptError::Retry(error))=>{
                    if self.seed_only_provider_signed_storage{return Err(SeedOnlyStorageFault::BytesUnverified.into())}
                    if self.seed_only_ephemeral{return Err(anyhow!("saved-seed exact download failed before publication"))}
                    last_error=Some(error);
                    continue;
                }
                Err(CompleteDownloadAttemptError::Terminal(error))=>{
                    if self.seed_only_provider_signed_storage{return Err(SeedOnlyStorageFault::BytesUnverified.into())}
                    if self.seed_only_ephemeral{return Err(anyhow!("saved-seed exact download failed before publication"))}
                    last_error=Some(error);break;
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("WPS download failed"))).with_context(|| format!("download WPS file {group_id}/{file_id}"))
    }

    /// Read one byte range of a WPS file for Cloud Filter hydration.
    ///
    /// A fresh signed download URL is requested for every call. The storage
    /// request carries only the user agent, referer and `Range`; it never
    /// receives the WPS Cookie header. Storage servers answering `206 Partial
    /// Content` are validated against `Content-Range`; a `200 OK` response
    /// (server ignored `Range`) is sliced locally, which also handles servers
    /// that only support whole-object downloads.
    pub fn read_range(&self, group_id: i64, file_id: i64, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.read_range_with_size(group_id, file_id, offset, len, None)
    }

    /// Like `read_range`, with the expected complete object size when known
    /// (Cloud Filter's callback knows it from the placeholder identity). Then a
    /// 206 `Content-Range` must carry that exact total and a 200 whole-object
    /// fallback must have exactly that length; a truncated or unexpected object
    /// is never copied into the placeholder cache.
    pub fn read_range_with_size(&self, group_id: i64, file_id: i64, offset: u64, len: usize, expected_size: Option<u64>) -> Result<Vec<u8>> {
        self.read_range_observed(group_id,file_id,offset,len,expected_size,|_|{})
    }

    /// Cumulative bytes received within the requested interval, excluding
    /// skipped and drained bytes of an HTTP 200 fallback. A retry cannot
    /// advance the watermark twice. Only the returned result confirms success.
    pub fn read_range_observed(&self, group_id:i64, file_id:i64, offset:u64, len:usize,
        expected_size:Option<u64>, report:impl FnMut(usize)) -> Result<Vec<u8>> {
        self.read_range_observed_inner(group_id, file_id, None, offset, len, expected_size, report)
    }

    /// Per-path variant of [`Self::read_range_observed`] for workspaces with
    /// selective `transform_rules`. Plain files outside any transformed rule
    /// use direct HTTP Range requests; transformed files decode and slice.
    pub fn read_range_observed_for_path(&self, group_id:i64, file_id:i64, relative_path:&str,
        offset:u64, len:usize, expected_size:Option<u64>, report:impl FnMut(usize)) -> Result<Vec<u8>> {
        self.read_range_observed_inner(group_id, file_id, Some(relative_path), offset, len, expected_size, report)
    }

    fn read_range_observed_inner(&self, group_id:i64, file_id:i64, relative_path:Option<&str>,
        offset:u64, len:usize, expected_size:Option<u64>, mut report:impl FnMut(usize)) -> Result<Vec<u8>> {
        let (legacy,policy)=self.snapshot_transforms();
        let transform=select_path_transform(legacy.as_ref(),policy.as_ref(),relative_path)?;
        ensure!(len <= 4 * 1024 * 1024, "WPS range read exceeds 4 MiB");
        let end = offset.checked_add(len as u64).ok_or_else(|| anyhow!("WPS range overflow"))?;
        if len == 0 {
            return Ok(Vec::new());
        }
        require_group_file(group_id,file_id)?;
        if let Some(transform)=transform {
            let bytes=self.read_transformed_range_verified(group_id,file_id,relative_path,offset,len,expected_size,
                transform,policy.as_ref())?;
            // A decoded private slice becomes observable only after all wire,
            // extent and revision proofs pass. No duplicate progress on retry.
            report(bytes.len());
            return Ok(bytes);
        }
        if let Some(total) = expected_size {
            ensure!(end <= total, "WPS range {offset}..{end} exceeds the expected file size {total}");
        }
        let mut last_error = None;
        let mut high=0;
        let mut observe=|n|if n>high { high=n; report(n); };
        for attempt in 0..3u64 {
            match self.read_range_once(group_id, file_id, offset, end, expected_size, false,&mut observe) {
                Ok(bytes) => return Ok(bytes),
                Err(error) => {
                    last_error = Some(error);
                    if attempt < 2 {
                        cloudsync_transfer_io::sleep(Duration::from_millis(250 * (attempt + 1)));
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow!("WPS range read failed")))
            .with_context(|| format!("read WPS file {group_id}/{file_id} range {offset}..{end}"))
    }

    /// Probe the first 32 bytes of a remote WPS file via a single HTTP Range
    /// request to detect `CSCOMP\0\x01` or `RCLONE\0\0` headers before creating
    /// an online-only placeholder.
    #[doc(hidden)]
    pub fn probe_object_header(&self, group_id: i64, file_id: i64, file_size: u64) -> Result<crate::transform::SelfDescribingKind> {
        if file_size < crate::transform::CS_COMP_HEADER_SIZE as u64 {
            return Ok(crate::transform::SelfDescribingKind::Plain);
        }
        let end = file_size.min(crate::transform::CRYPT_HEADER_SIZE as u64);
        let bytes = self.read_range_once(group_id, file_id, 0, end, Some(file_size), false, &mut |_| {})?;
        Ok(crate::transform::probe_self_describing_header(&bytes))
    }

    pub fn read_strict_range(&self, group_id:i64, file_id:i64, offset:u64, len:usize, size:u64) -> Result<Vec<u8>> {
        require_group_file(group_id, file_id)?;
        ensure!(!self.seed_only_ephemeral && !self.transform_active() && (1..=4*1024*1024).contains(&len),
            "invalid ordinary WPS range");
        let end=offset.checked_add(len as u64).filter(|&n|n<=size).context("WPS range outside expected object")?;
        self.read_range_once(group_id, file_id, offset, end, Some(size), true,&mut |_|{})
    }

    fn read_range_once(&self, group_id: i64, file_id: i64, offset: u64, end: u64, expected_size: Option<u64>, strict: bool,observe:&mut dyn FnMut(usize)) -> Result<Vec<u8>> {
        let len = usize::try_from(end - offset).context("WPS range length is too large")?;
        let url = self.get_download_url(group_id, file_id)?;
        self.enforce_owned_fixture_url(&url)?;
        let mut response = self
            .http
            .get(&url)
            .header(USER_AGENT, &self.user_agent)
            .header(REFERER, "https://drive.wps.cn/")
            .header(ACCEPT, "application/octet-stream")
            .header(RANGE, format!("bytes={offset}-{}", end - 1))
            .timeout(Duration::from_secs(120))
            .send_io()
            .context("request WPS storage range")?;
        let status = response.status();
        if status == reqwest::StatusCode::PARTIAL_CONTENT {
            let value = response
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .context("WPS 206 range response is missing Content-Range")?;
            let (start, stop, total) = parse_content_range(value).with_context(|| format!("invalid WPS Content-Range: {value}"))?;
            ensure!(start == offset && stop.checked_add(1) == Some(end) &&
                response.headers().get_all(CONTENT_RANGE).iter().count()==1, "WPS returned a different range: {value}");
            let total = total.context("WPS 206 Content-Range is missing the complete object size")?;
            ensure!(end <= total, "WPS range ends beyond the file size");
            if let Some(expected) = expected_size {
                ensure!(total == expected, "WPS Content-Range total {total} differs from expected file size {expected}");
            }
            if let Some(length) = Self::parse_single_content_length(response.headers(), "WPS 206 range response")? {
                ensure!(length == len as u64, "WPS range Content-Length mismatch: expected {len}, got {length}");
            }
            let mut body = vec![0u8; len];
            read_response_exact(&mut response, &mut body,observe)?;
            return Ok(body);
        }
        if status == reqwest::StatusCode::OK {
            if strict { return Err(RangeIgnored.into()); }
            // Storage ignored Range and sent the complete object. Skip to the
            // requested offset without buffering the prefix.
            if let Some(length) = Self::parse_single_content_length(response.headers(), "WPS 200 range fallback response")? {
                ensure!(length >= end, "WPS storage ignored Range but returned only {length} bytes for range {offset}..{end}");
                if let Some(expected) = expected_size {
                    ensure!(length == expected, "WPS storage returned {length} bytes for a 200 fallback, expected complete file size {expected}");
                }
            }
            let mut body = vec![0u8; len];
            read_response_at(response, offset, &mut body, expected_size,observe)?;
            return Ok(body);
        }
        if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
            bail!("WPS storage rejected range {offset}..{end}: HTTP 416");
        }
        bail!("WPS storage range request failed with HTTP {status}");
    }

    // Debug retained owned-loopback fixture only; no generic request retry.
    #[cfg(feature="owned-wps-loopback-fixture")]
    fn owned_fresh_scope_raw_request(&self,method:Method,path:&str,query:&[(String,String)],body:Option<&Value>)->Result<Value>{
        ensure!(self.is_owned_loopback_fixture(),"WPS fresh scope production authority unavailable");
        let url=self.drive(path);self.enforce_owned_fixture_url(&url)?;
        let mut request=self.http.request(method,&url).header(COOKIE,self.cookie_header()).header(ACCEPT,"application/json").query(query);
        if let Some(v)=body{request=request.json(v);}
        let response=request.send_io().map_err(|_|anyhow!("WPS fresh scope fixture request outcome unverified"))?;
        ensure!(response.status()==reqwest::StatusCode::OK,"WPS fresh scope fixture response unverified");
        let bounds=response.headers().get_all(CONTENT_LENGTH);let mut lens=bounds.iter();
        let size=lens.next().map(|v|v.to_str().ok().and_then(|v|v.parse::<u64>().ok()).context("WPS fresh scope fixture length invalid")).transpose()?;
        ensure!(lens.next().is_none(),"WPS fresh scope fixture length ambiguous");
        let bytes=read_seed_only_metadata_body(response,size)?;
        serde_json::from_slice(&bytes).map_err(|_|anyhow!("WPS fresh scope fixture JSON invalid"))
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[doc(hidden)]
    pub fn owned_fresh_scope_metadata_raw(&self,id:i64)->Result<Value>{
        ensure!(id>0,"WPS fresh scope fixture identity invalid");
        self.owned_fresh_scope_raw_request(Method::GET,&format!("/api/v5/files/{id}/metadata"),&[("include".into(),"group".into())],None)
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[doc(hidden)]
    pub fn owned_fresh_scope_listing_raw(&self,group:i64,parent:i64)->Result<Value>{
        ensure!(group>0&&parent>0,"WPS fresh scope fixture parent invalid");
        self.owned_fresh_scope_raw_request(Method::GET,&format!("/api/v5/groups/{group}/files"),&[("parentid".into(),parent.to_string()),("offset".into(),"0".into()),("count".into(),"200".into())],None)
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[doc(hidden)]
    pub fn owned_fresh_scope_create_raw_once(&self,group:i64,parent:i64,name:&str)->Result<Value>{
        let suffix=name.strip_prefix("CloudSync-Test-").context("WPS fresh scope fixture name invalid")?;
        ensure!(group>0&&parent>0&&suffix.len()==32&&suffix.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')),"WPS fresh scope fixture identity invalid");
        // Documented three keys only; caller must durably arm first.
        let body=json!({"groupid":group,"parentid":parent,"name":name});
        self.owned_fresh_scope_raw_request(Method::POST,"/api/v5/files/folder",&[],Some(&body))
    }
    pub fn create_folder(&self, group_id: i64, parent_id: i64, name: &str) -> Result<WpsFile> {
        require_group_parent(group_id,parent_id)?;
        let body = json!({"groupid": group_id, "parentid": parent_id, "name": name, "retrieve_existent": true});
        let value = self.request_json(Method::POST, &self.drive("/api/v5/files/folder"), &[], Some(&body))?;
        let file = value.get("fileinfo").cloned().or_else(|| value.get("data").filter(|v| v.get("id").is_some()).cloned()).unwrap_or(value);
        match decode_provider_file(file) {
            Ok(mut parsed) if parsed.id != 0 => {
                parsed.groupid = group_id;
                parsed.parentid = parent_id;
                parsed.ftype = "folder".into();
                Ok(parsed)
            }
            _ => {
                // Some versions return only the id or an empty result. Resolve
                // the created directory from its parent listing.
                self.list_children(group_id, parent_id)?
                    .into_iter()
                    .find(|item| item.is_folder() && item.fname == name)
                    .with_context(|| format!("WPS created folder {name} but it was not listed"))
            }
        }
    }

    /// Read one v5 recycle page. Omit corp_id for the default scope.
    /// Retains expire and the original entry fields; a listing does not
    /// establish an exact recovery identity or authorize a restore.
    pub fn list_recycles_page(&self, corp_id: Option<i64>, offset: u32, count: u32) -> Result<Value> {
        ensure!(!self.seed_only_ephemeral,
            "WPS recycle listing requires an ordinary session");
        ensure!(count > 0, "WPS recycle count must be positive");
        let mut query = Vec::new();
        if let Some(id) = corp_id {
            ensure!(id > 0, "WPS recycle company id must be positive");
            query.push(("corpid".to_owned(), id.to_string()));
        }
        query.push(("offset".to_owned(), offset.to_string()));
        query.push(("count".to_owned(), count.to_string()));
        query.push(("withgroup".to_owned(), "true".to_owned()));
        let page = self.send_json_strict(Method::GET, &self.drive("/api/v5/recycles"), &query, None)?;
        Self::validate_top_level_control_envelope(&page, "recycle_list")?;
        if let Some(raw_expire) = page.get("expire").filter(|v| !v.is_null()) {
            let expire = strict_json_i64(raw_expire)
                .context("WPS recycle listing has non-integral expire field")?;
            ensure!(expire >= 0, "WPS recycle listing has negative expire field: {expire}");
        }
        let entries = page.get("recycles").and_then(Value::as_array)
            .context("WPS recycle listing missing recycles array")?;
        ensure!(entries.len() <= count as usize, "WPS recycle listing returned {} entries exceeding requested count {count}", entries.len());
        ensure!(entries.iter().all(Value::is_object), "invalid WPS recycle entry");
        Ok(page)
    }

    /// Paginate `GET /api/v5/recycles` to terminal exhaustion (`entries.len() < page_size`),
    /// retaining every raw page and entry, classifying expired entries, and
    /// flagging cross-page duplicate identities (`(group_id, file_id)` or `record_id`).
    pub fn scan_recycles(
        &self,
        corp_id: Option<i64>,
        page_size: u32,
        max_pages: usize,
        observed_at_unix_secs: Option<i64>,
    ) -> Result<WpsRecycleScan> {
        if let Some(id) = corp_id {
            ensure!(id > 0, "WPS recycle company id must be positive");
        }
        ensure!((1..=1000).contains(&page_size), "WPS recycle page_size must be in 1..=1000");
        ensure!((1..=10_000).contains(&max_pages), "WPS recycle max_pages must be in 1..=10000");
        if let Some(ts) = observed_at_unix_secs {
            ensure!(ts >= 0, "WPS recycle observed_at_unix_secs must be >= 0");
        }
        let mut pages = Vec::new();
        let mut raw_parsed = Vec::new();
        let mut observed_expire: Option<i64> = None;
        let mut offset = 0u32;
        let mut terminal = false;

        for page_idx in 0..max_pages {
            let page = self.list_recycles_page(corp_id, offset, page_size)?;
            if let Some(exp_val) = page.get("expire").filter(|v| !v.is_null()) {
                let page_exp = strict_json_i64(exp_val)
                    .context("WPS recycle listing has invalid expire field")?;
                if let Some(prev) = observed_expire {
                    ensure!(prev == page_exp, "inconsistent WPS recycle expire value across pages: {prev} vs {page_exp}");
                }
                observed_expire = Some(page_exp);
            }
            let items = page
                .get("recycles")
                .and_then(Value::as_array)
                .context("WPS recycle listing missing recycles array")?;
            let has_more = Self::parse_optional_bool_field(&page, &["has_more", "hasMore"])?;
            let next_offset = Self::parse_optional_signed_field(&page, &["next_offset", "nextOffset"])?;
            if has_more == Some(true) && items.len() < page_size as usize {
                bail!("ambiguous non-terminal short WPS recycle page at offset {offset}");
            }
            if let Some(next) = next_offset.filter(|&n| n >= 0) {
                ensure!(
                    next > i64::from(offset) && items.len() == page_size as usize,
                    "stalled or contradictory WPS recycle next_offset {next} at offset {offset}"
                );
            }
            for (entry_idx, item) in items.iter().enumerate() {
                raw_parsed.push(Self::parse_recycle_entry(
                    page_idx,
                    entry_idx,
                    item,
                    observed_expire,
                    observed_at_unix_secs,
                )?);
            }
            let item_len = items.len();
            pages.push(page);
            if item_len < page_size as usize && has_more != Some(true) && next_offset.is_none_or(|n| n < 0) {
                terminal = true;
                break;
            }
            offset = match next_offset.filter(|&n| n > i64::from(offset)) {
                Some(next) => u32::try_from(next).context("WPS recycle pagination next_offset overflow")?,
                None => offset.checked_add(page_size).context("WPS recycle pagination offset overflow")?,
            };
        }
        ensure!(
            terminal,
            "WPS recycle listing exceeded max_pages ({max_pages}) without reaching a terminal page"
        );

        let mut object_counts: BTreeMap<(i64, i64), usize> = BTreeMap::new();
        let mut record_counts: BTreeMap<String, usize> = BTreeMap::new();
        for entry in &raw_parsed {
            if let (Some(g), Some(f)) = (entry.group_id, entry.file_id) {
                if g > 0 && f > 0 {
                    *object_counts.entry((g, f)).or_insert(0) += 1;
                }
            }
            if let Some(rec) = entry.record_id.as_ref().filter(|s| !s.is_empty()) {
                *record_counts.entry(rec.clone()).or_insert(0) += 1;
            }
        }
        let mut entries = Vec::with_capacity(raw_parsed.len());
        let mut active_entries = Vec::new();
        let mut expired_entries = Vec::new();
        let mut duplicate_entries = Vec::new();
        for mut entry in raw_parsed {
            let dup_obj = match (entry.group_id, entry.file_id) {
                (Some(g), Some(f)) if g > 0 && f > 0 => object_counts.get(&(g, f)).copied().unwrap_or(0) > 1,
                _ => false,
            };
            let dup_rec = entry
                .record_id
                .as_ref()
                .filter(|s| !s.is_empty())
                .is_some_and(|r| record_counts.get(r).copied().unwrap_or(0) > 1);
            entry.duplicate = dup_obj || dup_rec;
            if entry.expired {
                expired_entries.push(entry.clone());
            }
            if entry.duplicate {
                duplicate_entries.push(entry.clone());
            }
            if !entry.expired && !entry.duplicate && entry.has_object_identity() {
                active_entries.push(entry.clone());
            }
            entries.push(entry);
        }

        Ok(WpsRecycleScan {
            corp_id,
            page_size,
            expire: observed_expire,
            terminal: true,
            pages,
            entries,
            active_entries,
            expired_entries,
            duplicate_entries,
        })
    }

    /// Submit at most one non-replaying original-object restore request to
    /// `POST /api/v3/recycles/batch/recover` for a pre-qualified recycle entry.
    ///
    /// Returns the full raw JSON response object. Because the native endpoint
    /// carries no server-side `fver`/`fsha`/`parentid` CAS guard, an HTTP 200
    /// `result:"ok"` acknowledgement is NOT proof that the expected original
    /// revision now occupies the target path; callers must independently read
    /// back live metadata and parent directory state afterwards.
    pub fn recover_recycle_entry_once(&self, entry: &WpsRecycleEntry) -> Result<Value> {
        ensure!(!entry.expired, "cannot recover an expired WPS recycle entry");
        ensure!(!entry.duplicate, "cannot recover an ambiguous duplicate WPS recycle entry");
        let group_id = entry.group_id.filter(|&g| g > 0).context("WPS recycle entry missing positive group_id")?;
        let file_id = entry.file_id.filter(|&f| f > 0).context("WPS recycle entry missing positive file_id")?;
        self.recover_recycle_entries_once(&[(group_id, file_id)])
    }

    /// Submit at most one non-replaying file/folder restore request to
    /// `POST /api/v3/recycles/batch/recover` with distinct 64-bit `fileids`
    /// and an empty `groupids` array (reserved for deleted groups/teams).
    /// The supplied group remains part of caller-side identity validation;
    /// duplicate numeric file IDs across groups are refused before submission.
    /// Never retries on transport errors, 5xx, 429, auth refresh, or
    /// `fileTaskDuplicated`.
    pub fn recover_recycle_entries_once(&self, items: &[(i64, i64)]) -> Result<Value> {
        ensure!(!self.seed_only_ephemeral, "WPS recycle recovery requires an ordinary session");
        let (file_ids, allowed_file_ids) = recycle_request_file_ids(items)?;
        let url = self.drive("/api/v3/recycles/batch/recover");
        self.enforce_owned_fixture_url(&url)?;
        let parsed = reqwest::Url::parse(&url).context("invalid WPS recycle recovery endpoint URL")?;
        ensure!(
            parsed.scheme() == "https" || matches!(parsed.host_str(), Some("127.0.0.1" | "localhost")),
            "WPS recycle recovery requires an HTTPS or loopback control origin"
        );
        self.ensure_fresh()?;
        self.check_bound_sync_session()?;
        let cookie = self.cookie_header();
        ensure!(!cookie.trim().is_empty(), "WPS recycle recovery session unavailable");
        let client = self
            .strict_control_client()
            .context("build single-shot WPS recycle recovery client")?;
        // Live WPS 365 `/api/v3/recycles/batch/recover` reserves `groupids` for
        // deleted groups/teams (`delGroup`); passing an active parent space
        // `group_id` causes `drive.wps.cn` to ignore `fileids` with a silent
        // HTTP 200 `{"result":"ok"}` no-op. File and folder (`delfile` /
        // `delfolder`) recovery must send `"groupids": []`.
        let body = json!({
            "fileids": file_ids,
            "groupids": [],
        });
        let response = client
            .post(&url)
            .timeout(Duration::from_secs(90))
            .header(COOKIE, cookie)
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, &self.user_agent)
            .header(ORIGIN, "https://365.kdocs.cn")
            .header(REFERER, "https://365.kdocs.cn/")
            .json(&body)
            .send_io()
            .map_err(|e| anyhow!("WPS recycle recovery submission outcome unverified: {e}"))?;
        let status = response.status();
        let advertised = Self::parse_single_content_length(response.headers(), "WPS recycle recovery acknowledgement")?;
        let bytes = read_seed_only_metadata_body(response, advertised)
            .context("WPS recycle recovery acknowledgement body unverified")?;
        if status != reqwest::StatusCode::OK {
            if let Ok(err_json) = parse_strict_unique_json(&bytes) {
                let res_code = err_json.get("result").and_then(Value::as_str).unwrap_or_default();
                let msg = err_json.get("msg").or_else(|| err_json.get("message")).and_then(Value::as_str).unwrap_or_default();
                if !res_code.is_empty() {
                    return Err(ApiError {
                        status: status.as_u16(),
                        result: res_code.to_owned(),
                        message: msg.to_owned(),
                    }
                    .into());
                }
            }
            bail!("WPS recycle recovery acknowledgement unverified (HTTP {})", status.as_u16());
        }
        let value = parse_strict_unique_json(&bytes)
            .context("WPS recycle recovery acknowledgement invalid or contains duplicate JSON keys")?;
        Self::validate_top_level_control_envelope(&value, "recover")?;
        Self::validate_batch_ack(&value, "recover", items[0].1)?;
        Self::validate_batch_recovered_items(&value, &allowed_file_ids, items.len())?;
        Ok(value)
    }

    fn validate_top_level_control_envelope(value: &Value, action: &str) -> Result<()> {
        ensure!(value.is_object(), "WPS {action} response is not a JSON object");
        ensure!(
            value.get("result").and_then(Value::as_str) == Some("ok"),
            "WPS {action} missing exact result=\"ok\" acknowledgement"
        );
        if let Some(v) = value.get("success").filter(|v| !v.is_null()) {
            ensure!(v.as_bool() == Some(true), "WPS {action} reported top-level failure");
        }
        if let Some(v) = value.get("code").filter(|v| !v.is_null()) {
            ensure!(strict_json_i64(v) == Some(0), "WPS {action} reported non-zero top-level code: {v}");
        }
        Self::validate_batch_ack(value, action, 0)
    }

    fn validate_batch_recovered_items(value: &Value, allowed_file_ids: &BTreeSet<i64>, max_count: usize) -> Result<()> {
        let Some(raw_info) = value.get("fileinfo").filter(|v| !v.is_null()) else {
            return Ok(());
        };
        let entries: Vec<&Value> = match raw_info {
            Value::Array(arr) => arr.iter().collect(),
            obj @ Value::Object(_) => vec![obj],
            _ => bail!("WPS recover acknowledgement has malformed fileinfo"),
        };
        ensure!(
            entries.len() <= max_count,
            "WPS recover acknowledgement returned {} fileinfo items for {} requested file(s)",
            entries.len(),
            max_count
        );
        for item in entries {
            let obj = item.as_object().context("WPS recover acknowledgement has non-object fileinfo item")?;
            for key in ["id", "fileid", "fileId", "file_id"] {
                if let Some(v) = obj.get(key).filter(|v| !v.is_null()) {
                    let parsed_id = strict_json_i64(v)
                        .context("WPS recover acknowledgement has non-integral fileinfo id")?;
                    ensure!(
                        allowed_file_ids.contains(&parsed_id),
                        "WPS recover acknowledgement returned unexpected item id {parsed_id}"
                    );
                }
            }
        }
        Ok(())
    }

    fn recycle_expire_window_secs(raw_expire: i64) -> i64 {
        if raw_expire <= 0 {
            0
        } else if raw_expire <= 3650 {
            raw_expire.saturating_mul(86_400)
        } else {
            raw_expire
        }
    }

    fn parse_optional_bool_field(obj: &Value, keys: &[&str]) -> Result<Option<bool>> {
        let mut resolved: Option<bool> = None;
        for &key in keys {
            if let Some(val) = obj.get(key).filter(|v| !v.is_null()) {
                let b = val.as_bool().with_context(|| format!("malformed boolean field {key}: {val}"))?;
                if let Some(prev) = resolved {
                    ensure!(prev == b, "contradictory boolean aliases for {key}");
                }
                resolved = Some(b);
            }
        }
        Ok(resolved)
    }

    fn parse_optional_signed_field(obj: &Value, keys: &[&str]) -> Result<Option<i64>> {
        let mut resolved: Option<i64> = None;
        for &key in keys {
            if let Some(val) = obj.get(key).filter(|v| !v.is_null()) {
                let n = strict_json_i64(val).with_context(|| format!("malformed integer field {key}: {val}"))?;
                if let Some(prev) = resolved {
                    ensure!(prev == n, "contradictory integer aliases for {key}");
                }
                resolved = Some(n);
            }
        }
        Ok(resolved)
    }

    fn parse_optional_string_field(obj: &Value, keys: &[&str]) -> Result<Option<String>> {
        let mut resolved: Option<String> = None;
        for &key in keys {
            if let Some(val) = obj.get(key).filter(|v| !v.is_null()) {
                let s = match val {
                    Value::String(s) => s.clone(),
                    Value::Number(n) if n.as_i64().is_some() || n.as_u64().is_some() => n.to_string(),
                    _ => bail!("malformed string field {key}: {val}"),
                };
                if let Some(prev) = &resolved {
                    ensure!(prev == &s, "contradictory string aliases for {key}");
                }
                resolved = Some(s);
            }
        }
        Ok(resolved)
    }

    fn parse_recycle_entry(
        page_index: usize,
        entry_index: usize,
        raw: &Value,
        page_expire: Option<i64>,
        observed_at_unix_secs: Option<i64>,
    ) -> Result<WpsRecycleEntry> {
        ensure!(raw.is_object(), "invalid non-object WPS recycle entry");
        let explicit_file_id = Self::parse_optional_signed_field(raw, &["fileid", "fileId", "FileId", "file_id"])?;
        let explicit_record_id = Self::parse_optional_string_field(raw, &["recycle_id", "recycleId"])?;
        let mut generic_id = None;
        let mut generic_record_id = None;
        if let Some(id_val) = raw.get("id").filter(|v| !v.is_null()) {
            if explicit_file_id.is_some() {
                generic_record_id = Self::parse_optional_string_field(raw, &["id"])?;
            } else if let Some(parsed_id) = strict_json_i64(id_val) {
                generic_id = Some(parsed_id);
            } else {
                bail!("malformed WPS recycle entry id: {id_val}");
            }
        }
        let file_id = explicit_file_id.or(generic_id);
        if let Some(fid) = file_id {
            ensure!(fid > 0, "WPS recycle entry file_id must be positive: {fid}");
        }
        if let (Some(a), Some(b)) = (&explicit_record_id, &generic_record_id) {
            ensure!(a == b, "contradictory WPS recycle entry record_id aliases");
        }
        let record_id = explicit_record_id.or(generic_record_id);

        let group_id = Self::parse_optional_signed_field(raw, &["groupid", "groupId", "GroupId", "group_id"])?;
        if let Some(gid) = group_id {
            ensure!(gid > 0, "WPS recycle entry group_id must be positive: {gid}");
        }
        let parent_id = Self::parse_optional_signed_field(raw, &["parentid", "parentId", "ParentId", "parent_id"])?;
        if let Some(pid) = parent_id {
            ensure!(pid >= 0, "WPS recycle entry parent_id must be >= 0: {pid}");
        }
        let name = Self::parse_optional_string_field(raw, &["fname", "name", "Name"])?;
        let ftype = Self::parse_optional_string_field(raw, &["ftype", "type", "Type"])?;
        let version = Self::parse_optional_signed_field(raw, &["fver", "version", "Version", "cloudVersion"])?;
        if let Some(ver) = version {
            ensure!(ver >= 0, "WPS recycle entry version must be >= 0: {ver}");
        }
        let size = Self::parse_optional_signed_field(raw, &["fsize", "size", "Size"])?;
        if let Some(sz) = size {
            ensure!(sz >= 0, "WPS recycle entry size must be >= 0: {sz}");
        }
        let sha1 = Self::parse_optional_string_field(raw, &["fsha", "sha1", "HexSha1", "hex_sha1"])?;
        let ctime = Self::parse_optional_signed_field(raw, &["ctime", "CTime"])?;
        let mtime = Self::parse_optional_signed_field(raw, &["mtime", "MTime"])?;
        let dtime = Self::parse_optional_signed_field(
            raw,
            &["dtime", "delete_time", "deleted_time", "deleted_at", "deleteTime"],
        )?;
        let deleted_at = dtime.or(mtime);
        let remaining_days = Self::parse_optional_signed_field(raw, &["remaining_days", "remainingDays", "left_days"])?;
        let expire_time = Self::parse_optional_signed_field(raw, &["expire_time", "expireTime", "expire_at", "expired_at"])?;
        if let Some(et) = expire_time {
            ensure!(et >= 0, "WPS recycle entry expire_time must be >= 0: {et}");
        }
        let deleted = Self::parse_optional_bool_field(raw, &["deleted", "Deleted"])?;
        let explicit_expired = Self::parse_optional_bool_field(raw, &["expired", "is_expired", "isExpired"])?;

        let mut expired = false;
        if explicit_expired == Some(true) {
            expired = true;
        } else if remaining_days.is_some_and(|d| d <= 0) {
            expired = true;
        } else if let (Some(et), Some(now)) = (expire_time.filter(|&t| t > 0), observed_at_unix_secs) {
            if now >= et {
                expired = true;
            }
        } else if let Some(exp) = page_expire {
            if exp == 0 {
                expired = true;
            } else if let (Some(now), Some(del_ts)) = (observed_at_unix_secs, deleted_at.filter(|&t| t > 0)) {
                if expire_time.is_none() && remaining_days.is_none() && explicit_expired.is_none() {
                    let deadline = del_ts.saturating_add(Self::recycle_expire_window_secs(exp));
                    if now >= deadline {
                        expired = true;
                    }
                }
            }
        }

        Ok(WpsRecycleEntry {
            page_index,
            entry_index,
            record_id,
            group_id,
            file_id,
            parent_id,
            name,
            ftype,
            version,
            size,
            sha1,
            ctime,
            mtime,
            deleted_at,
            remaining_days,
            expire_time,
            deleted,
            expired,
            duplicate: false,
            raw: raw.clone(),
        })
    }

    /// List WPS native file history. The first entry is normally the current
    /// version (history id 0); older entries have non-zero opaque history ids.
    pub fn list_histories(&self, group_id: i64, file_id: i64, offset: u32, count: u32) -> Result<Vec<WpsHistoryEntry>> {
        ensure!(file_id > 0 && group_id > 0, "WPS history requires positive group and file ids");
        let query = vec![("groupid".to_owned(), group_id.to_string()), ("offset".to_owned(), offset.to_string()), ("count".to_owned(), count.to_string())];
        let value = self.request_json(Method::GET, &self.drive(&format!("/api/v3/files/{file_id}/histories")), &query, None)?;
        let items = value.get("histories").and_then(Value::as_array).context("WPS history response has no histories array")?;
        items.iter().cloned().map(|item| serde_json::from_value::<WpsHistoryEntry>(item).context("decode WPS history entry")).collect()
    }

    /// Signed download URL for a historical revision; requires the group
    /// context on this endpoint, unlike ordinary current-file downloads.
    fn history_download_info(&self, group_id: i64, file_id: i64, history_id: i64) -> Result<Value> {
        ensure!(history_id > 0, "history id 0 refers to the current version, not a stored historical revision");
        require_group_file(group_id,file_id)?;
        let query = vec![("groupid".to_owned(), group_id.to_string())];
        let value = self.request_json_exact_control(Method::GET, &self.drive(&format!("/api/v3/files/{file_id}/histories/{history_id}/download")), &query, None)?;
        let info = value.get("fileinfo").context("WPS history download response has no fileinfo")?;
        ensure!(info.get("url").and_then(Value::as_str).is_some_and(|u| !u.is_empty()), "WPS history download response has no URL");
        Ok(info.clone())
    }

    fn history_response_attempts(seed_only: bool, owned_fixture: bool) -> usize {
        if seed_only || owned_fixture { 1 } else { 3 }
    }

    fn history_refreshable_status(status: reqwest::StatusCode) -> bool {
        // A rejected storage ticket or explicit temporary storage failure can
        // be retried before consuming a body or creating a destination stage.
        matches!(status.as_u16(),401|403|408|429|500|502|503|504)
    }

    fn history_download_response(&self,group_id:i64,file_id:i64,history_id:i64)->Result<cloudsync_transfer_io::http::Response> {
        self.history_transfer(group_id,file_id,history_id,|response,_| Ok(Some(response)))
    }

    // A buffered caller may discard an incomplete body and ask for a new
    // ticket. Status and body retries share one budget. Streaming callers
    // take the response immediately and never replay writes.
    fn history_transfer<T>(
        &self, group_id:i64, file_id:i64, history_id:i64,
        receive: impl Fn(cloudsync_transfer_io::http::Response, bool) -> Result<Option<T>>,
    ) -> Result<T> {
        let attempts=Self::history_response_attempts(self.seed_only_ephemeral||self.seed_only_provider_signed_storage,self.is_owned_loopback_fixture());
        for attempt in 0..attempts {
            // Keep the exact original group/file/history path. Resolve via the
            // existing control client and its bound-session checks every time.
            let info=self.history_download_info(group_id,file_id,history_id)?;
            let url=info.get("url").and_then(Value::as_str).context("WPS history download response has no URL")?;
            self.enforce_owned_fixture_url(url)?;
            let response=self.http.get(url).header(USER_AGENT,&self.user_agent)
                .timeout(Duration::from_secs(300)).send_io().map_err(history_signed_transport_error).context("download WPS historical revision")?;
            let status=response.status();
            let can_retry = attempt + 1 < attempts;
            if status == reqwest::StatusCode::OK {
                if let Some(value) = receive(response, can_retry)? {
                    return Ok(value);
                }
            } else {
                ensure!(can_retry && Self::history_refreshable_status(status),
                    "WPS historical revision download returned HTTP {}", status);
                drop(response);
            }
            cloudsync_transfer_io::sleep(Duration::from_millis(400*(attempt as u64+1)));
        }
        unreachable!("historical response attempts are nonzero")
    }

    /// Download a historical revision to a new local path, verifying its size
    /// and SHA-1 against the signed ticket/history metadata.
    pub fn download_history_to(&self, group_id: i64, file_id: i64, history_id: i64, output: &Path) -> Result<WpsHistoryEntry> {
        self.select_transform_for_path(None)?;
        match fs::symlink_metadata(output) {
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
            Ok(_)=>bail!("history output path already exists: {}", output.display()),
        }
        let histories = self.list_histories(group_id, file_id, 0, 50)?;
        let entry = histories.iter().find(|h| h.id == history_id).context("WPS historical revision was not found in the first 50 history entries")?.clone();
        let bytes = self.history_transfer(group_id, file_id, history_id, |response, can_retry| {
            let declared = Self::parse_single_content_length(response.headers(), "WPS historical revision download")?;
            let expected = u64::try_from(entry.fsize).context("invalid WPS historical revision size")?;
            if let Some(cl) = declared {
                ensure!(cl == expected, "WPS historical revision size mismatch: expected {expected}, got {cl}");
            }
            let mut bytes = Vec::new();
            let read = response.take(expected + 1).read_to_end(&mut bytes);
            if can_retry && (bytes.len() as u64) < expected {
                return Ok(None);
            }
            read.context("read WPS historical revision body")?;
            if let Some(cl) = declared {
                ensure!(bytes.len() as u64 == cl, "WPS historical revision Content-Length mismatch: expected {cl}, got {}", bytes.len());
            }
            Ok(Some(bytes))
        })?;
        ensure!(bytes.len() as i64 == entry.fsize, "WPS historical revision size mismatch: expected {}, got {}", entry.fsize, bytes.len());
        let actual = hex(&protocol_digest::Sha1::digest(&bytes));
        ensure!(!entry.fsha.is_empty() && actual.eq_ignore_ascii_case(&entry.fsha), "WPS historical revision SHA-1 mismatch: expected {}, got {actual}", entry.fsha);
        if let Some(parent) = output.parent() { fs::create_dir_all(parent)?; }
        if let Some(transform) = self.select_transform_for_path(None)? {
            // History entries store the same transformed object bytes as the
            // current revision. Verify stored size/SHA-1 above, then expose the
            // historical version as plaintext just like a normal download.
            let decoded = transform.decode_bytes(&bytes).context("decode WPS historical revision through transparent transform")?;
            publish_history_copy(output,&decoded)?;
        } else {
            publish_history_copy(output,&bytes)?;
        }
        Ok(entry)
    }

    /// Stream a clear historical revision to a distinct new file. The caller
    /// must supply independent stored/logical budgets and revalidate the exact
    /// approved destination parent/volume on each checkpoint. A transformed
    /// history needs separately bounded decode/spill handling and is refused
    /// here; the existing legacy SDK API remains unchanged.
    pub fn download_history_to_bounded(
        &self,group_id:i64,file_id:i64,history_id:i64,output:&Path,budget:HistoryDownloadBudget,
        validate_parent:impl Fn(&Path,u64)->Result<()>,
    )->Result<WpsHistoryEntry>{
        ensure!(!self.transform_active(),"bounded historical copy is unavailable for transformed WPS workspaces");
        ensure!(group_id>0&&file_id>0&&history_id>0,"invalid WPS historical revision identity");
        let parent=output.parent().filter(|p|!p.as_os_str().is_empty()).context("choose an existing historical-copy parent")?;
        ensure!(parent.is_absolute()&&parent.is_dir()&&parent.canonicalize()?==parent,"historical-copy destination must use an existing canonical parent");
        let name=output.file_name().context("missing historical-copy filename")?;
        ensure!(!name.is_empty(),"missing historical-copy filename");
        match fs::symlink_metadata(output){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
            Ok(_)=>bail!("history output path already exists"),
        }
        validate_parent(parent,0)?;
        let entries=self.list_histories(group_id,file_id,0,50)?;
        let mut matching=entries.into_iter().filter(|h|h.id==history_id);
        let entry=matching.next().context("WPS historical revision was not found in the first 50 history entries")?;
        ensure!(matching.next().is_none()&&(entry.fileid==0||entry.fileid==file_id)&&
            (entry.groupid==0||entry.groupid==group_id),"WPS historical revision identity mismatch");
        let length=budget.clear_len(entry.fsize,&entry.fsha)?;
        validate_parent(parent,length)?;
        let response=self.history_download_response(group_id,file_id,history_id)?;
        let declared_cl=Self::parse_single_content_length(response.headers(),"WPS historical revision download")?;
        ensure!(declared_cl.is_none_or(|n|n==length),"WPS historical revision response length mismatch");
        validate_parent(parent,length)?;
        let staged=tempfile::NamedTempFile::new_in(parent).context("create bounded historical-copy stage")?;
        copy_history_stored(response,payload::Writer::new(staged.as_file(),0)?,length,&entry.fsha,budget)?;
        staged.as_file().sync_all()?;
        validate_parent(parent,0)?;
        staged.persist_noclobber(output).map_err(|e|e.error).context("save a new verified historical copy without replacing an existing file")?;
        Ok(entry)
    }

    /// Actual same-volume private staging for clear or transformed history.
    /// Stored SHA-1 is verified before decoding (including a readback from the
    /// staged handle). No output is published until complete successful decode.
    /// Existing legacy public history API remains unchanged.
    pub fn download_history_to_bounded_owned<S:HistoryPrivateStage>(
        &self,group_id:i64,file_id:i64,history_id:i64,output:&Path,budget:HistoryDownloadBudget,stage:&S,
    )->Result<WpsHistoryEntry>{
        self.download_history_owned_inner(group_id,file_id,history_id,None,output,budget,stage)
    }

    /// Resolve the codec against the verified workspace path, never the
    /// historical name or the caller's unrelated destination filename.
    pub fn download_history_to_bounded_owned_for_path<S:HistoryPrivateStage>(
        &self,group_id:i64,file_id:i64,history_id:i64,relative_path:&str,
        output:&Path,budget:HistoryDownloadBudget,stage:&S,
    )->Result<WpsHistoryEntry>{
        ensure!(valid_path(relative_path),"invalid WPS historical workspace path");
        self.download_history_owned_inner(group_id,file_id,history_id,Some(relative_path),output,budget,stage)
    }

    fn download_history_owned_inner<S:HistoryPrivateStage>(
        &self,group_id:i64,file_id:i64,history_id:i64,relative_path:Option<&str>,
        output:&Path,budget:HistoryDownloadBudget,stage:&S,
    )->Result<WpsHistoryEntry>{
        ensure!(group_id>0&&file_id>0&&history_id>0,"invalid WPS historical revision identity");
        let transform=self.select_transform_for_path(relative_path)?;
        stage.checkpoint(output,0)?;
        match fs::symlink_metadata(output){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),Ok(_)=>bail!("history output path already exists"),
        }
        let mut matching=self.list_histories(group_id,file_id,0,50)?.into_iter().filter(|h|h.id==history_id);
        let entry=matching.next().context("WPS historical revision was not found in the first 50 history entries")?;
        ensure!(matching.next().is_none()&&(entry.fileid==0||entry.fileid==file_id)&&
            (entry.groupid==0||entry.groupid==group_id),"WPS historical revision identity mismatch");
        let length=if transform.is_some(){budget.stored_len(entry.fsize,&entry.fsha)?}
            else{budget.clear_len(entry.fsize,&entry.fsha)?};
        if transform.is_some(){ensure!((10..=27).contains(&budget.max_zstd_window_log),"invalid bounded zstd window");}
        // A transformed history response is streamed into one logical final
        // stage; the wire length is not reserved as an additional disk file.
        stage.checkpoint(output,if transform.is_some(){0}else{length})?;
        let response=self.history_download_response(group_id,file_id,history_id)?;
        let declared_cl=Self::parse_single_content_length(response.headers(),"WPS historical revision download")?;
        ensure!(declared_cl.is_none_or(|n|n==length),"WPS historical revision response length mismatch");
        publish_history_copy_from_declared_stream_v2(response,entry.fsize,&entry.fsha,transform.as_ref(),output,budget,stage)?;
        Ok(entry)
    }

    /// Restore a historical revision. WPS creates a new current fver (fver+1)
    /// with the old content; it is not a destructive rollback in place.
    pub fn recover_history(&self, group_id: i64, file_id: i64, history_id: i64) -> Result<Value> {
        ensure!(history_id > 0, "history id 0 refers to the current version");
        require_group_file(group_id,file_id)?;
        let query = vec![("groupid".to_owned(), group_id.to_string())];
        self.request_json(Method::POST, &self.drive(&format!("/api/v3/files/{file_id}/histories/{history_id}/recover")), &query, Some(&json!({})))
    }

    pub fn rename(&self, group_id: i64, file_id: i64, new_name: &str) -> Result<()> {
        require_group_file(group_id,file_id)?;
        let body = json!({"fname": new_name});
        self.request_json(Method::PUT, &self.drive(&format!("/api/v3/groups/{group_id}/files/{file_id}")), &[], Some(&body))?;
        Ok(())
    }

    pub fn move_node(&self, source_group: i64, file_id: i64, target_group: i64, target_parent: i64) -> Result<()> {
        require_group_file(source_group,file_id)?;
        require_group_parent(target_group,target_parent)?;
        let body = json!({"fileids": [file_id], "target_groupid": target_group, "target_parentid": target_parent});
        let value = self.request_json(Method::POST, &self.drive(&format!("/api/v3/groups/{source_group}/files/batch/move")), &[], Some(&body))?;
        Self::validate_batch_ack(&value, "move", file_id)
    }

    /// Host-only namespace submission. The host must durably arm before calling.
    /// A response is not proof of completion: independently observe exact metadata.
    #[doc(hidden)]
    pub fn rename_node_once(&self, group: i64, id: i64, name: &str) -> Result<()> {
        require_group_file(group,id)?;
        ensure!(!name.is_empty(), "empty WPS rename target");
        let bytes=self.namespace_mutation_once_raw(Method::PUT,format!("/api/v3/groups/{group}/files/{id}"),json!({"fname":name}))?;
        Self::validate_rename_ack(&bytes,group,id,name)
    }

    #[doc(hidden)]
    pub fn move_node_once(&self, group: i64, id: i64, target_group: i64, parent: i64) -> Result<()> {
        require_group_file(group,id)?;
        require_group_parent(target_group,parent)?;
        let bytes=self.namespace_mutation_once_raw(Method::POST,format!("/api/v3/groups/{group}/files/batch/move"),json!({"fileids":[id],"target_groupid":target_group,"target_parentid":parent}))?;
        Self::validate_namespace_ack(&bytes)
    }

    // OpenAPI ApiResult documents result/msg and permits additional fields.
    // Reject ambiguous last-wins top-level objects on this host-only route;
    // legacy generic API response handling is unchanged.
    fn parse_unique_namespace_envelope(bytes:&[u8])->Result<serde_json::Map<String,Value>> {
        struct UniqueEnvelope(serde_json::Map<String,Value>);
        impl<'de> Deserialize<'de> for UniqueEnvelope{
            fn deserialize<D:serde::Deserializer<'de>>(deserializer:D)->std::result::Result<Self,D::Error>{
                struct Unique;
                impl<'de> serde::de::Visitor<'de> for Unique{
                    type Value=UniqueEnvelope;
                    fn expecting(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("unique WPS response object")}
                    fn visit_map<A:serde::de::MapAccess<'de>>(self,mut access:A)->std::result::Result<Self::Value,A::Error>{
                        let mut map=serde_json::Map::new();
                        while let Some((key,value))=access.next_entry::<String,Value>()?{
                            if map.insert(key,value).is_some(){return Err(serde::de::Error::custom("duplicate WPS response field"));}
                        }
                        Ok(UniqueEnvelope(map))
                    }
                }
                deserializer.deserialize_map(Unique)
            }
        }
        let UniqueEnvelope(value)=serde_json::from_slice(bytes).map_err(|_|anyhow!("WPS namespace acknowledgement invalid or ambiguous"))?;
        if let Some(v)=value.get("msg"){ensure!(v.is_string(),"WPS namespace acknowledgement message malformed");}
        for key in ["failed","failures","failed_files","failed_list","faillist"]{
            if let Some(v)=value.get(key){ensure!(v.as_array().is_some_and(Vec::is_empty),"WPS namespace acknowledgement failure or malformed list");}
        }
        if let Some(v)=value.get("failed_count"){ensure!(json_i64(v)==Some(0),"WPS namespace acknowledgement failure count unverified");}
        Ok(value)
    }

    fn validate_namespace_ack(bytes:&[u8])->Result<()> {
        let value=Self::parse_unique_namespace_envelope(bytes)?;
        ensure!(value.get("result").and_then(Value::as_str)==Some("ok"),"WPS namespace acknowledgement unverified");
        Ok(())
    }

    // Live WPS 365 PUT /api/v3/groups/{group}/files/{id} returns HTTP 200 with
    // the updated file/folder object directly and omits `"result": "ok"`.
    // Accept that shape only when id, groupid, and fname match exactly and
    // deleted != true; any explicit `result` field must still equal `"ok"`.
    fn validate_rename_ack(bytes:&[u8], expected_group:i64, expected_id:i64, expected_name:&str)->Result<()> {
        let value=Self::parse_unique_namespace_envelope(bytes)?;
        if let Some(res)=value.get("result"){
            ensure!(res.as_str()==Some("ok"),"WPS namespace acknowledgement unverified");
            return Ok(());
        }
        ensure!(
            value.get("id").or_else(||value.get("fileid")).and_then(json_i64)==Some(expected_id)
                && value.get("groupid").and_then(json_i64)==Some(expected_group)
                && value.get("fname").and_then(Value::as_str)==Some(expected_name)
                && value.get("deleted").and_then(Value::as_bool)!=Some(true),
            "WPS rename acknowledgement unverified"
        );
        Ok(())
    }

    fn namespace_mutation_once_raw(&self, method:Method, path:String, body:Value)->Result<Vec<u8>> {
        let request=(||{
            self.ordinary_control_origin()?;
            self.ensure_fresh()?;
            self.check_bound_sync_session()?;
            let cookie=self.cookie_header();
            ensure!(!cookie.trim().is_empty(),"WPS namespace session unavailable");
            Ok(self.strict_control_client()?.request(method,format!("{}{path}",self.ordinary_control_origin()?)).timeout(Duration::from_secs(90))
                .header(COOKIE,cookie).header(ACCEPT,"application/json").header(USER_AGENT,&self.user_agent)
                .header(ORIGIN,"https://365.kdocs.cn").header(REFERER,"https://365.kdocs.cn/")
                .json(&body))
        })().context(NamespaceUnchanged)?;
        let response=request.send_io().map_err(|error|{
            let unsent=error.is_connect();
            let error=anyhow!("WPS namespace submission outcome unverified");
            if unsent{error.context(NamespaceUnchanged)}else{error}
        })?;
        let status=response.status();
        if status.is_client_error()&&status!=reqwest::StatusCode::REQUEST_TIMEOUT{
            // WPS gives its reason with a refusal. These reasons are none: an
            // equal request can still be running, or may be carried out later.
            let reason=read_seed_only_metadata_body(response,None).ok()
                .and_then(|body|serde_json::from_slice::<Value>(&body).ok())
                .and_then(|body|body.get("result").and_then(Value::as_str).map(str::to_owned))
                .filter(|reason|!matches!(reason.as_str(),"ok"|"fileTaskDuplicated"|"serviceUnavailable"|"tryLate"));
            return Err(match reason{
                Some(result)=>anyhow::Error::from(ApiError{status:status.as_u16(),result,message:String::new()}).context(NamespaceUnchanged),
                None=>anyhow!("WPS namespace acknowledgement unverified"),
            });
        }
        ensure!(status==reqwest::StatusCode::OK,"WPS namespace acknowledgement unverified");
        let bounds=response.headers().get_all(CONTENT_LENGTH);let mut lens=bounds.iter();
        let size=lens.next().map(|v|v.to_str().ok().and_then(|v|v.parse::<u64>().ok()).context("WPS namespace acknowledgement length invalid")).transpose()?;
        ensure!(lens.next().is_none(),"WPS namespace acknowledgement length ambiguous");
        read_seed_only_metadata_body(response,size)
    }

    pub fn delete_node(&self, group_id: i64, file_id: i64) -> Result<()> {
        require_group_file(group_id,file_id)?;
        let body = json!({"fileids": [file_id]});
        let value = self.request_json(Method::POST, &self.drive(&format!("/api/v3/groups/{group_id}/files/batch/delete")), &[], Some(&body))?;
        Self::validate_delete_ack(&value,file_id)
    }

    /// Return the original item or any same-name replacement from an exact,
    /// terminal parent listing. Neither a filtered snapshot nor a failed read
    /// is evidence of absence. This cannot provide server-side conditional delete.
    pub fn observe_delete_target(&self, group: i64, parent: i64, id: i64, name: &str) -> Result<Option<WpsFile>> {
        ensure!(group > 0 && parent >= 0 && id > 0 && !name.is_empty(), "invalid WPS delete observation scope");
        self.ordinary_control_origin()?;
        let listing = self.observe_directory_readonly(group, parent)?;
        ensure!(listing.group_id == group && listing.parent_id == parent, "WPS delete parent differs");
        let mut found = listing.files.into_iter().filter(|f| f.id == id || f.fname == name);
        let target = found.next();
        ensure!(found.next().is_none(), "ambiguous WPS delete target");
        Ok(target)
    }

    /// Read every physical child, including names filtered from the sync view.
    /// Callers must check the exact reviewed snapshot and parent separately.
    pub fn observe_reviewed_children(&self, group: i64, folder_id: i64) -> Result<Vec<WpsFile>> {
        ensure!(group > 0 && folder_id > 0, "invalid WPS folder review scope");
        self.ordinary_control_origin()?;
        let listing = self.observe_directory_readonly(group, folder_id)?;
        ensure!(listing.group_id == group && listing.parent_id == folder_id,
            "WPS folder review parent differs");
        Ok(listing.files)
    }

    /// Observe via an unfiltered, terminal listing whether a remote folder has
    /// zero children (including hidden or excluded items).
    pub fn observe_folder_empty(&self, group: i64, folder_id: i64) -> Result<bool> {
        ensure!(group > 0 && folder_id > 0, "invalid WPS folder empty check scope");
        self.ordinary_control_origin()?;
        let listing = self.observe_directory_readonly(group, folder_id)?;
        ensure!(listing.group_id == group && listing.parent_id == folder_id, "WPS folder empty check parent differs");
        Ok(listing.files.is_empty())
    }

    /// Ordinary host one-attempt acknowledgement only. The caller must
    /// independently persist the exact intended object before calling.
    /// No automatic mutation replay, redirect, or claim of recycle/CAS.
    pub fn delete_node_once_acknowledged(&self,group_id:i64,file_id:i64)->Result<()>{
        ensure!(group_id>0&&file_id>0,"WPS exact delete target unavailable");
        self.ordinary_control_origin()?;
        self.ensure_fresh()?;
        let cookie=self.cookie_header();
        ensure!(!cookie.trim().is_empty(),"WPS delete session unavailable");
        let path=format!("/api/v3/groups/{group_id}/files/batch/delete");
        let client=self.strict_control_client().context("build WPS single delete client")?;
        let response=client.post(format!("{}{path}",self.ordinary_control_origin()?)).timeout(Duration::from_secs(90))
            .header(COOKIE,cookie).header(ACCEPT,"application/json").header(USER_AGENT,&self.user_agent)
            .header(ORIGIN,"https://365.kdocs.cn").header(REFERER,"https://365.kdocs.cn/")
            .json(&json!({"fileids":[file_id]})).send_io().map_err(|_|anyhow!("WPS delete submission outcome unverified"))?;
        ensure!(response.status()==reqwest::StatusCode::OK,"WPS delete acknowledgement unverified");
        let bounds=response.headers().get_all(CONTENT_LENGTH);let mut lens=bounds.iter();
        let size=lens.next().map(|v|v.to_str().ok().and_then(|v|v.parse::<u64>().ok()).context("WPS delete acknowledgement length invalid")).transpose()?;
        ensure!(lens.next().is_none(),"WPS delete acknowledgement length ambiguous");
        let bytes=read_seed_only_metadata_body(response,size)?;
        let value:Value=serde_json::from_slice(&bytes).map_err(|_|anyhow!("WPS delete acknowledgement invalid"))?;
        Self::validate_single_delete_ack(&value,file_id)
    }

    /// Read-only exact terminal parent observation for a same-pass qualified
    /// one-attempt delete. Absence is not provider CAS or recycle membership.
    pub fn single_delete_parent_observed_absent(&self,group_id:i64,parent_id:i64,file_id:i64)->Result<bool>{
        ensure!(group_id>0&&parent_id>=0&&file_id>0,"WPS delete observation scope unavailable");
        self.ordinary_control_origin()?;
        let observation=self.observe_directory_readonly(group_id,parent_id)?;
        ensure!(observation.group_id==group_id&&observation.parent_id==parent_id,"WPS delete parent observation scope differs");
        Ok(!observation.files.iter().any(|f|f.id==file_id))
    }
    fn validate_single_delete_ack(value:&Value,file_id:i64)->Result<()>{
        ensure!(value.is_object()&&value.get("result").and_then(Value::as_str)==Some("ok"),"WPS delete acknowledgement unverified");
        for key in ["failed","failures","failed_files","failed_list","faillist"]{
            if let Some(v)=value.get(key){ensure!(v.as_array().is_some_and(Vec::is_empty),"WPS delete acknowledgement failure or malformed list");}
        }
        if let Some(v)=value.get("failed_count"){ensure!(json_i64(v)==Some(0),"WPS delete acknowledgement failure count unverified");}
        let entries:Vec<&Value>=match value.get("fileinfo"){
            None=>Vec::new(),Some(v@Value::Object(_))=>vec![v],
            Some(Value::Array(items)) if items.len()<=1=>items.iter().collect(),
            _=>bail!("WPS delete acknowledgement identity unverified"),
        };
        for item in entries{
            ensure!(item.is_object(),"WPS delete acknowledgement item unverified");
            for k in ["id","fileid"]{if let Some(v)=item.get(k){ensure!(json_i64(v)==Some(file_id),"WPS delete acknowledgement wrong item");}}
            if let Some(v)=item.get("success"){ensure!(v.as_bool()==Some(true),"WPS delete acknowledgement item failure");}
            if let Some(v)=item.get("code"){ensure!(json_i64(v)==Some(0),"WPS delete acknowledgement item failure");}
            for k in ["result","status","state"]{if let Some(v)=item.get(k){ensure!(v.as_str().is_some_and(|v|matches!(v.to_ascii_lowercase().as_str(),"ok"|"success"|"succeed"|"succeeded"|"deleted")),"WPS delete acknowledgement item status unverified");}}
        }
        Self::validate_delete_ack(value,file_id)
    }

    fn validate_delete_ack(value:&Value,file_id:i64)->Result<()>{
        Self::validate_batch_ack(value, "delete", file_id)
    }

    fn validate_batch_ack(value:&Value,action:&str,file_id:i64)->Result<()>{
        // Batch endpoints may report `result:"ok"` while listing per-item
        // failures. Never treat those as a successful mutation.
        for key in ["failed", "failures", "failed_files", "failed_list", "faillist"] {
            if let Some(raw_field) = value.get(key).filter(|v| !v.is_null()) {
                let items = raw_field
                    .as_array()
                    .with_context(|| format!("WPS {action} reported malformed {key} field for file {file_id}"))?;
                ensure!(
                    items.is_empty(),
                    "WPS {action} reported failed item(s) for file {file_id}: {}",
                    items.iter().map(Value::to_string).collect::<Vec<_>>().join(", ")
                );
            }
        }
        if let Some(raw_count) = value.get("failed_count").filter(|v| !v.is_null()) {
            let count = strict_json_i64(raw_count)
                .with_context(|| format!("WPS {action} reported malformed failed_count for file {file_id}: {raw_count}"))?;
            ensure!(count == 0, "WPS {action} reported {count} failed item(s) for file {file_id}");
        }
        let entries: Vec<&Value> = match value.get("fileinfo") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(items)) => items.iter().collect(),
            Some(item @ Value::Object(_)) => vec![item],
            Some(other) => bail!("WPS {action} reported malformed fileinfo for file {file_id}: {other}"),
        };
        for item in entries {
            ensure!(item.is_object(), "WPS {action} reported non-object fileinfo entry for file {file_id}: {item}");
            if let Some(raw_success) = item.get("success").filter(|v| !v.is_null()) {
                ensure!(
                    raw_success.as_bool() == Some(true),
                    "WPS {action} reported per-item failure for file {file_id}: {item}"
                );
            }
            // Align with Java SDK & OpenList driver: null and "" are ignored as
            // legacy empty status placeholders, non-string types fail closed,
            // and if several textual aliases coexist none may contradict action.
            for alias in ["result", "status", "state"] {
                let Some(explicit) = item.get(alias).filter(|v| !v.is_null()) else {
                    continue;
                };
                let status = explicit
                    .as_str()
                    .with_context(|| format!("WPS {action} reported malformed per-item {alias} for file {file_id}: {item}"))?;
                if status.is_empty() {
                    continue;
                }
                let ok_status = match status.to_ascii_lowercase().as_str() {
                    "ok" | "success" | "succeed" | "succeeded" => true,
                    "deleted" => action == "delete",
                    "moved" => action == "move",
                    "copied" => action == "copy",
                    "recovered" | "restored" => action == "recover",
                    _ => false,
                };
                ensure!(
                    ok_status,
                    "WPS {action} reported per-item status {status} for file {file_id}: {item}"
                );
            }
            if let Some(raw_code) = item.get("code").filter(|v| !v.is_null()) {
                let code = strict_json_i64(raw_code)
                    .with_context(|| format!("WPS {action} reported malformed per-item code for file {file_id}: {item}"))?;
                ensure!(code == 0, "WPS {action} reported per-item code {code} for file {file_id}: {item}");
            }
        }
        Ok(())
    }

    /// Request a v5 create/update upload ticket. `existing` is included for
    /// updates so the server can version the upload and detect conflicts.
    fn create_upload_response(
        &self,
        group_id: i64,
        parent_id: i64,
        name: &str,
        size: u64,
        sha1: &str,
        sha256: &str,
        existing: Option<&WpsFile>,
        rapid_checksums: Option<&str>,
    ) -> Result<Value> {
        require_upload_identity(group_id,parent_id,existing)?;
        let mut body = serde_json::Map::new();
        let mut put = |key: &str, value: String| {
            body.insert(key.to_owned(), Value::String(value));
        };
        put("group_id", group_id.to_string());
        put("parent_id", parent_id.to_string());
        put("name", name.to_owned());
        put("size", size.to_string());
        put("sha1", sha1.to_owned());
        put("sha256", sha256.to_owned());
        if let Some(md5) = rapid_checksums {
            put("md5", md5.to_owned());
        }
        if let Some(existing) = existing {
            // New versions keep the existing file id/version. Both snake_case
            // and compact names are accepted by different WPS uploader builds.
            put("file_id", existing.id.to_string());
            put("fileid", existing.id.to_string());
            put("file_version", existing.fver.to_string());
            put("fver", existing.fver.to_string());
            if !existing.fsha.is_empty() {
                put("file_sha1", existing.fsha.clone());
            }
        }
        if rapid_checksums.is_some() {
            body.insert("with_rapid".into(), Value::Bool(true));
        }
        let body=Value::Object(body);
        if self.seed_only_ephemeral{
            self.request_json(Method::PUT,&self.drive("/api/v5/files/upload/create_update"),&[],Some(&body))
        }else{
            self.upload_control_once(Method::PUT,"/api/v5/files/upload/create_update",&body,None)
        }
    }
    fn create_upload(&self,group_id:i64,parent_id:i64,name:&str,size:u64,sha1:&str,sha256:&str,existing:Option<&WpsFile>,rapid_checksums:Option<&str>)->Result<UploadTicket>{
        let value=self.create_upload_response(group_id,parent_id,name,size,sha1,sha256,existing,rapid_checksums)?;
        if !self.seed_only_ephemeral&&alternate_upload_ticket_family(&value){
            // Alternate ticket family documented as free-form; this path was
            // already unsupported by the ordinary PUT-only shape gate.
            bail!("WPS alternate upload ticket family is not qualified");
        }
        if value.get("url").and_then(Value::as_str).unwrap_or_default().is_empty()
            && value.get("upload_url").and_then(Value::as_str).unwrap_or_default().is_empty()
        {
            if self.seed_only_ephemeral{bail!("saved-seed upload ticket missing storage address")}
            bail!("WPS upload ticket did not include a supported storage address");
        }
        if self.seed_only_ephemeral{
            serde_json::from_value(value).map_err(|_|anyhow!("saved-seed upload ticket decode failed"))
        }else{serde_json::from_value(value).context("decode WPS upload ticket")}
    }

    /// A documented explicit miss may fall back to ordinary upload.
    /// Unknown transport/business/shape outcomes never start a second path.
    #[doc(hidden)]
    pub fn plain_block_recovery_enabled(&self)->bool{
        !self.enable_rapid_upload && !self.seed_only_ephemeral && !self.transform_active() && self.drive_base==DEFAULT_DRIVE
    }

    fn rapid_upload_lookup(&self, size: u64, md5: &str, sha1: &str, sha256: &str) -> Result<RapidUploadLookup> {
        // Preserve the existing public failure text when the ordinary
        // rapid endpoint is not supported. The explicit fixture keeps
        // its own retained-listener origin qualification.
        if !self.is_owned_loopback_fixture(){
            ensure!(!self.seed_only_ephemeral&&self.drive_base==DEFAULT_DRIVE,"WPS rapid lookup endpoint unavailable");
        }
        let origin=self.ordinary_control_origin()?;
        let query = vec![
            ("size".to_owned(), size.to_string()),
            ("md5".to_owned(), md5.to_owned()),
            ("sha1".to_owned(), sha1.to_owned()),
            ("sha256".to_owned(), sha256.to_owned()),
        ];
        let client=self.strict_control_client().map_err(|_|anyhow!("WPS rapid control client unavailable"))?;
        let response=client.get(format!("{origin}/api/v5/files/rapidupload")).query(&query).timeout(Duration::from_secs(90))
            .header(COOKIE,self.cookie_header()).header(ACCEPT,"application/json").header(USER_AGENT,&self.user_agent)
            .send_io().map_err(seed_only_dynamic_transport_error)?;
        let status=response.status().as_u16();let lengths=response.headers().get_all(CONTENT_LENGTH);let mut lens=lengths.iter();
        let size=lens.next().map(|v|v.to_str().ok().and_then(|s|s.parse::<u64>().ok()).context("WPS rapid response length invalid")).transpose()?;
        ensure!(lens.next().is_none(),"WPS rapid response length ambiguous");
        let bytes=read_seed_only_metadata_body(response,size)?;
        rapid_lookup_response(status,&bytes)
    }

    fn commit_upload(
        &self,
        group_id: i64,
        parent_id: i64,
        name: &str,
        size: u64,
        sha1: &str,
        etag: &str,
        key: &str,
        store: &str,
        commit_hint:&mut Option<CommitIdentityHint>,
    ) -> Result<Option<WpsFile>> {
        let body = json!({
            "etag": etag,
            "groupid": group_id,
            "key": key,
            "name": name,
            "parentid": parent_id,
            "sha1": sha1,
            "size": size,
            "store": store,
            "storekey": key,
        });
        let committed = self.upload_control_once(Method::POST,"/api/v5/files/file",&body,None)?;
        let Some((mut file,hint))=ordinary_rapid_block_commit_result(&committed)? else{return Ok(None)};
        *commit_hint=Some(hint);
        if file.groupid == 0 { file.groupid = group_id; }
        if file.parentid == 0 { file.parentid = parent_id; }
        if file.fname.is_empty() { file.fname = name.to_owned(); }
        if file.ftype.is_empty() { file.ftype = "file".into(); }
        Ok(Some(file))
    }

    fn upload_data_inner(&self, group_id:i64,parent_id:i64,name:&str,source:UploadSource<'_>,expected_size:u64,existing:Option<&WpsFile>,progress:Option<&TransferProgress>,commit_hint:&mut Option<CommitIdentityHint>,stored_sha1:&mut String,test_transfer:Option<&mut Option<ConnectionTestTransfer>>,block_transport_display:bool)->Result<Option<WpsFile>>{
        let mut publication=Publication::NotStarted;
        let result=self.upload_data_attempt(group_id,parent_id,name,source,expected_size,existing,progress,
            commit_hint,stored_sha1,test_transfer,block_transport_display,&mut publication);
        result.map_err(|error| {
            if self.seed_only_ephemeral{return error;}
            match publication {
                Publication::Armed=>error,
                Publication::StagingBlock{state,id} if self.block_scope(&state).and_then(|scope|state_journal::retire_unpublished(&state,scope.as_ref(),&id)).is_err()=>error,
                _=>error.context(UnpublishedUpload),
            }
        })
    }

    fn upload_data_attempt(&self, group_id:i64,parent_id:i64,name:&str,source:UploadSource<'_>,expected_size:u64,
        existing:Option<&WpsFile>,progress:Option<&TransferProgress>,commit_hint:&mut Option<CommitIdentityHint>,
        stored_sha1:&mut String,mut test_transfer:Option<&mut Option<ConnectionTestTransfer>>,
        block_transport_display:bool,publication:&mut Publication)->Result<Option<WpsFile>>{
        require_upload_identity(group_id,parent_id,existing)?;
        ensure!(!self.is_owned_loopback_fixture()||expected_size<20*1024*1024||self.state_path.is_some(),"WPS fixture block state missing");
        if self.seed_only_ephemeral{
            ensure!(existing.is_none()&&expected_size<SEED_ONLY_MAX_UPLOAD_BYTES&&matches!(&source,UploadSource::SeedOnly(bytes) if bytes.len() as u64==expected_size),
                "saved-seed initial upload requires small new verified held bytes");
        }
        if let Some(cb)=progress{cb(0,expected_size);}
        let source_guard=match &source{UploadSource::QualifiedHeldStage(s,..)|UploadSource::GuardedHeldStage(s)|UploadSource::PreparedStream(_,s)=>Some(*s),_=>None};
        let needs_independent_plain_readback=matches!(&source,UploadSource::GuardedHeldStage(_));
        let generated_guard=match &source{UploadSource::GeneratedMemory(_,verify,_)=>Some(*verify),_=>None};
        if let Some(verify)=generated_guard{verify()?;}

        if let Some(s)=source_guard{s.verify_source()?;}
        let mut direct_file=match &source{
            UploadSource::QualifiedHeldStage(file,_,_)|UploadSource::GuardedHeldStage(file)=>Some(ordinary_held_upload_source(file.held_file(),expected_size,file.qualified_placeholder())?),
            UploadSource::Memory(_)|UploadSource::OwnedLogicalBytes(..)|UploadSource::GeneratedMemory(..)|UploadSource::SeedOnly(_)|UploadSource::PreparedStream(..)=>None,
        };
        let qualified_reader=match &source {
            UploadSource::QualifiedHeldStage(file,_,_)|UploadSource::GuardedHeldStage(file)=>Some(file.open_reader()?),
            _=>None,
        };
        let block_new=existing.is_none() && expected_size>=20*1024*1024;
        let rapid_enabled=!self.seed_only_ephemeral && self.enable_rapid_upload;
        // A block upload without rapid lookup only sends per-part MD5s.
        // Direct tickets can require Content-MD5 even for an overwrite.
        let need_md5=if self.seed_only_ephemeral{self.seed_only_provider_signed_storage}else{!block_new||rapid_enabled};
        let need_sha256=!block_new||rapid_enabled;
        let (sha1_hex,sha256_hex,md5_hex,body_hash)=match &source{
            UploadSource::QualifiedHeldStage(_,hash,sha1)=>hash_held_reader_exact(direct_file.as_ref().context("WPS held source unavailable")?,qualified_reader.as_ref().context("WPS held reader unavailable")?.clone(),expected_size,Some((*hash,*sha1)),need_md5,need_sha256)?,
            UploadSource::GuardedHeldStage(_)=>hash_held_reader_exact(direct_file.as_ref().context("WPS held source unavailable")?,qualified_reader.as_ref().context("WPS held reader unavailable")?.clone(),expected_size,None,need_md5,need_sha256)?,
            UploadSource::PreparedStream(prepared,_)=>{ensure!(prepared.wire_len()==expected_size,"WPS prepared wire length differs");(prepared.wire_sha1().into(),prepared.wire_sha256().map(str::to_owned),prepared.wire_md5().map(str::to_owned),prepared.wire_blake3())},
            UploadSource::Memory(bytes)|UploadSource::SeedOnly(bytes)=>(hex(&protocol_digest::Sha1::digest(bytes)),need_sha256.then(||hex(&protocol_digest::Sha256::digest(bytes))),need_md5.then(||hex(&protocol_digest::Md5::digest(bytes))),blake3::hash(bytes)),
            UploadSource::OwnedLogicalBytes(bytes,identity)=>{
                // The generated Vec is now owned by this transport. Qualify
                // its actual extent/B3 in the existing ticket prehash, before
                // any storage request; the protocol SHA1 is computed once.
                let actual=blake3::hash(bytes);
                ensure!(identity.bytes()==expected_size&&bytes.len() as u64==expected_size&&actual==identity.blake3(),
                    "WPS owned generated raw content differs");
                (hex(&protocol_digest::Sha1::digest(bytes)),need_sha256.then(||hex(&protocol_digest::Sha256::digest(bytes))),need_md5.then(||hex(&protocol_digest::Md5::digest(bytes))),actual)
            },
            UploadSource::GeneratedMemory(bytes,_,reused)=>(reused.map(str::to_owned).unwrap_or_else(||hex(&protocol_digest::Sha1::digest(bytes))),need_sha256.then(||hex(&protocol_digest::Sha256::digest(bytes))),need_md5.then(||hex(&protocol_digest::Md5::digest(bytes))),blake3::hash(bytes)),
        };
        let ticket_sha256=||sha256_hex.as_deref().context("WPS ticket SHA-256 unavailable");
        let required_md5=||md5_hex.as_deref().context("WPS local MD5 unavailable");
        // Return the exact stored digest from the already-held body prehash
        // on success, not another path traversal or independent scan.
        stored_sha1.clone_from(&sha1_hex);
        if let Some(existing) = existing {
            let current = self.metadata(existing.id)?;
            ensure!(
                current.fver == existing.fver && current.fsize == existing.fsize && (existing.fsha.is_empty() || current.fsha.eq_ignore_ascii_case(&existing.fsha)),
                "WPS file version conflict before upload for {name}: target changed from fver {} to {}; re-run reconciliation instead of overwriting",
                existing.fver, current.fver
            );
        }
        if !self.seed_only_ephemeral {
            if let Some(state)=self.state_path.as_ref().and_then(|p|p.parent()) {
                if let Err(error)=self.block_scope(state).and_then(|scope|state_journal::require_clear_target(state,scope.as_ref(),group_id,parent_id,name)){
                    *publication=Publication::Armed;
                    return Err(error);
                }
            }
        }
        let mut rapid_context=None;
        if existing.is_none() {
            let rapid=if !rapid_enabled{RapidUploadLookup::Unavailable}else{
                self.rapid_upload_lookup(expected_size,required_md5()?,&sha1_hex,ticket_sha256()?)?
            };
            if matches!(rapid,RapidUploadLookup::Miss){rapid_context=Some(required_md5()?);}
            if let RapidUploadLookup::Hit{store,etag,key}=rapid{
                // Some deployments expect the rapid-capable create_update
                // context before accepting the direct commit. Its returned
                // ticket may be unused when the server already has the object.
                let context=self.create_upload_response(group_id,parent_id,name,expected_size,&sha1_hex,ticket_sha256()?,None,Some(required_md5()?))?;
                ensure!(rapid_create_context_accepted(&context),"WPS rapid create context unverified");
                if let Some(s)=source_guard{s.verify_source()?;}
                // A rapid hit sends no actual body. Native file metadata/USN
                // can remain unchanged during a long-lived mapped write, so
                // independently consume the same held source before the
                // visible mutation. A prepared replay verifies every logical
                // group before encryption and also proves full wire BLAKE3.
                match source{
                    UploadSource::PreparedStream(prepared,_)=>{
                        use cloudsync_transfer_io::source::{ContentDigest,ContentProofObserver};
                        let mut replay=prepared.start()?;let mut proof=ContentProofObserver::new(expected_size);
                        let mut buf=vec![0u8;1024*1024];
                        loop{let n=replay.read(&mut buf)?;if n==0{break}proof.observe(&buf[..n])?;}
                        ensure!(proof.finish()?.digest()==ContentDigest::new(expected_size,body_hash),"WPS rapid prepared replay changed");
                    }
                    UploadSource::GuardedHeldStage(s)|UploadSource::QualifiedHeldStage(s,..)=>{
                        // The same actual BLAKE3 proves the wire bytes already
                        // pinned by the required WPS SHA1 ticket. Do not compute
                        // the protocol SHA1 a second time on this no-body proof.
                        let observed_b3=hash_held_logical_b3_exact(s.held_file(),s.open_reader()?,expected_size)?;
                        if observed_b3!=body_hash{
                            return Err(cloudsync_transfer_io::source::UploadSourceError::Changed.into());
                        }
                    }
                    UploadSource::Memory(_)|UploadSource::OwnedLogicalBytes(..)|UploadSource::GeneratedMemory(..)|UploadSource::SeedOnly(_)=>{}
                }
                if let Some(s)=source_guard{s.verify_source()?;}
                if let Some(verify)=generated_guard{verify()?;}
                *publication=Publication::Armed;
                if let Some(file) = self.commit_upload(group_id, parent_id, name, expected_size, &sha1_hex, &etag, &key, &store,commit_hint)? {
                    if let Some(observed)=test_transfer.as_deref_mut(){*observed=Some(ConnectionTestTransfer::RapidHit);}
                    return Ok(Some(file));
                }
                // An ambiguous success response must not trigger a second
                // object upload/commit that could race with the first one.
                bail!("WPS rapid upload committed without a fileinfo result for {name}");
            }
            if block_new {
                ensure!(!matches!(&source,UploadSource::SeedOnly(_)|UploadSource::GeneratedMemory(..)|UploadSource::OwnedLogicalBytes(..)),"bounded synthetic upload cannot use block path");
                let logical=match &source{
                    UploadSource::QualifiedHeldStage(_,hash,_)=>Some(((*hash).to_owned(),expected_size)),
                    UploadSource::GuardedHeldStage(_)=>Some((body_hash.to_hex().to_string(),expected_size)),
                    UploadSource::PreparedStream(p,_)=>Some((p.logical_blake3().to_hex().to_string(),p.logical_len())),
                    _=>None,
                };
                let prepared=match source{UploadSource::PreparedStream(prepared,_)=>Some(prepared.start()?),UploadSource::Memory(bytes)=>Some(Box::new(std::io::Cursor::new(bytes)) as Box<dyn std::io::Read+Send>),_=>None};
                return self.upload_block_new(group_id,parent_id,name,direct_file.take(),qualified_reader,prepared,source_guard,expected_size,&sha1_hex,&body_hash,logical.as_ref().map(|(b3,len)|(b3.as_str(),*len)),needs_independent_plain_readback,progress,commit_hint,block_transport_display,publication);
            }
        }
        let ticket_result=self.create_upload(group_id,parent_id,name,expected_size,&sha1_hex,ticket_sha256()?,existing,rapid_context);
        let ticket=if self.seed_only_provider_signed_storage{ticket_result.map_err(|e|seed_only_dynamic_api_error(e,SeedOnlyStorageFault::TicketInitUnverified))?}else{ticket_result?};
        let store = if ticket.store.trim().is_empty() { "ks3".to_owned() } else { ticket.store.trim().to_owned() };
        let method = if ticket.method.trim().is_empty() { "PUT".to_owned() } else { ticket.method.trim().to_ascii_uppercase() };
        let upload_url = if !ticket.url.trim().is_empty() { ticket.url.trim().to_owned() } else { String::new() };
        if self.seed_only_provider_signed_storage{seed_only_dynamic_check(!upload_url.is_empty(),SeedOnlyStorageFault::UrlUnqualified)?;}
        else{ensure!(!upload_url.is_empty(), "WPS upload ticket is missing a direct upload URL");}
        // Validate the actual authenticated provider ticket before constructing
        // the storage request. Never add the WPS session to the storage client.
        let ordinary_headers=if !self.seed_only_ephemeral{
            Some(direct_ticket_headers(&ticket,&method,expected_size,&md5_hex_to_b64(required_md5()?)?)?)
        }else{None};
        // Exercise the same typed pre-PUT rejection in owned tests. No
        // fixture may forward headers, including ordinarily valid ones.
        ensure!(!self.is_owned_loopback_fixture()||
            (ticket.request.headers.is_empty()&&ticket.request.form_data.is_empty()&&method=="PUT"),
            "WPS fixture storage accepts only its own simple synthetic PUT ticket");
        let ordinary_content_type=ordinary_headers.as_ref().map(|headers|direct_ticket_content_type(headers).to_owned());
        let mut dynamic_content_md5=None;
        let dynamic_storage=if self.seed_only_ephemeral{
            if self.seed_only_provider_signed_storage{
                let md5=match &source{
                    UploadSource::SeedOnly(_)=>md5_hex_to_b64(required_md5()?)?,
                    _=>return Err(SeedOnlyStorageFault::LocalSourceUnverified.into()),
                };
                if check_seed_only_provider_signed_ticket(&ticket,&method,expected_size,&md5)?{dynamic_content_md5=Some(md5);}
                Some(seed_only_provider_storage_client(&upload_url,self.connection_security)?)
            }else{
                check_seed_only_upload_ticket(&ticket,&method)?;
                seed_only_qualify_storage(&upload_url,"upload",&self.seed_only_storage_hosts)?;
                None
            }
        }else{Some(self.ordinary_storage_client(&upload_url)?)};
        let storage=dynamic_storage.as_ref().unwrap_or(&self.http);
        let multipart = method == "POST" && !ticket.request.form_data.is_empty();
        let mut request = storage.request(Method::from_bytes(method.as_bytes()).map_err(|_|anyhow!("WPS upload method invalid"))?, &upload_url);
        if self.seed_only_provider_signed_storage{
            // All content facts are generated locally; no raw ticket header
            // is forwarded. Exact byte length and MIME are set locally.
            if let Some(md5)=dynamic_content_md5{request=request.header("Content-MD5",md5);}
        }else if let Some(headers)=ordinary_headers{
            for (key,value) in headers{
                // Framing is constructed locally from the exact held body.
                if matches!(key.as_str(),"content-length"|"content-type"){continue}
                request=request.header(key,value);
            }
        }else{
            for (key, value) in &ticket.request.headers {
                if key.eq_ignore_ascii_case("content-length") || key.eq_ignore_ascii_case("content-type") && multipart {
                    continue;
                }
                request = request.header(key, value);
            }
        }
        request = request.header(USER_AGENT, &self.user_agent).timeout(Duration::from_secs(600));
        let body_proof=Arc::new(Mutex::new(UploadBodyProof::new()));
        let held_probe=direct_file.as_ref().map(File::try_clone).transpose()?;
        let meter=cloudsync_transfer_io::PartProgress::new(1);
        let proof=body_proof.clone();
        let events=meter.clone();
        let observe=move|bytes:&[u8],end:u64|{
            let mut record=proof.lock().map_err(|_|std::io::Error::other("WPS body proof unavailable"))?;
            record.bytes=end;record.hash.update(bytes);events.advance(0,end);Ok(())
        };
        let mut produce=None;
        let body=match source {
            UploadSource::PreparedStream(prepared,_)=>{
                let (body,producer)=prepared_wire_body(prepared.start()?,expected_size,observe);
                produce=Some(producer);reqwest::Body::wrap_stream(body)
            }
            UploadSource::Memory(bytes)|UploadSource::OwnedLogicalBytes(bytes,_)|UploadSource::GeneratedMemory(bytes,_,_)|UploadSource::SeedOnly(bytes)=>reqwest::Body::wrap_stream(cloudsync_transfer_io::file::Source::bytes(bytes).stream(expected_size,observe)),
            UploadSource::QualifiedHeldStage(..)|UploadSource::GuardedHeldStage(..)=>reqwest::Body::wrap_stream(payload::Source::Held(qualified_reader.context("WPS held reader unavailable")?,direct_file.take().context("WPS direct held file unavailable")?).stream(expected_size,observe)),
        };
        if multipart {
            let mut form = reqwest::multipart::Form::new();
            for (key, value) in &ticket.request.form_data {
                form = form.text(key.clone(), value.clone());
            }
            let part=reqwest::multipart::Part::stream_with_length(body,expected_size).file_name(name.to_owned());
            request=request.multipart(form.part("file",part));
        } else {
            request=request.header(CONTENT_TYPE,ordinary_content_type.as_deref().unwrap_or("application/octet-stream"))
                .header(reqwest::header::CONTENT_LENGTH,expected_size).body(body);
        }
        let result=cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime()?,meter.observe(async move {
            use futures_util::future::{select,Either};
            let send=std::pin::pin!(request.send());
            let Some(produce)=produce else{return send.await};
            // A refusal may arrive before the whole body was produced. A codec
            // or source error reaches the request through its body.
            match select(send,produce).await{Either::Left((reply,_))=>reply,Either::Right(((),send))=>send.await}
        },|done|{
            if let Some(cb)=progress { cb(done,expected_size); }
        })).map(cloudsync_transfer_io::http::Response::from);
        let response = if self.seed_only_provider_signed_storage{result.map_err(seed_only_dynamic_transport_error)?}
            else if self.seed_only_ephemeral{result.map_err(seed_only_safe_transport_error)?}
            else if multipart {result.context("upload WPS multipart object")?}
            else{result.map_err(seed_only_dynamic_transport_error)?};
        if !self.seed_only_ephemeral && !response.status().is_success() {
            return Err(UploadFault::storage("upload-send",response).into());
        }
        let body_matches=body_proof.try_lock().map(|proof|proof.matches(expected_size,&body_hash)).unwrap_or(false)
            &&held_probe.as_ref().is_none_or(|f|f.metadata().is_ok_and(|m|m.is_file()&&m.len()==expected_size));
        if self.seed_only_provider_signed_storage{seed_only_dynamic_check(body_matches,SeedOnlyStorageFault::LocalSourceUnverified)?;}
        else{ensure!(body_matches,"WPS actual upload body identity differs; commit refused");}
        let status = response.status().as_u16();
        let allowed = (ticket.response.expect_code.is_empty() || ticket.response.expect_code.contains(&status)) && (200..300).contains(&status);
        let headers = response.headers().clone();
        let bytes=if self.seed_only_provider_signed_storage{
            seed_only_dynamic_check(allowed,SeedOnlyStorageFault::HttpRejected)?;
            read_seed_only_storage_response(response).map_err(|_|SeedOnlyStorageFault::StorageResponseUnverified)?
        }else{
            ensure!(allowed,"WPS object upload status unverified");
            read_seed_only_storage_response(response).map_err(|_|anyhow!("WPS storage response unverified"))?
        };
        let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let pick = |pointer: &str| -> String {
            if pointer.is_empty() {
                return String::new();
            }
            if pointer.starts_with('/') {
                return json.pointer(pointer).and_then(Value::as_str).unwrap_or_default().to_owned();
            }
            json.get(pointer).and_then(Value::as_str).unwrap_or_default().to_owned()
        };
        let header_text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
        let (etag,key)=if !self.seed_only_ephemeral{
            (ordinary_direct_response_arg(&ticket.response.args_etag,&json,&headers,true)?,
             direct_storage_key(&ticket,&json,&headers)?)
        }else{
            let mut etag=normalize_etag(&pick(&ticket.response.args_etag));
            if etag.is_empty(){etag=normalize_etag(&header_text("etag"));}
            let mut key=pick(&ticket.response.args_key).trim().to_owned();
            if key.is_empty(){key=header_text("x-obs-save-key").trim().to_owned();}
            (etag,key)
        };
        // The supplied V5 schema separates opaque ETag, storage key and
        // content SHA1. Only the actual verified uploaded bytes determine SHA1.
        let server_sha1=if self.seed_only_provider_signed_storage{
            commit_response_sha1(&json,&sha1_hex).map_err(|_|SeedOnlyStorageFault::StorageResponseUnverified)?
        }else{commit_response_sha1(&json,&sha1_hex)?};
        if self.seed_only_provider_signed_storage{seed_only_dynamic_check(!etag.is_empty(),SeedOnlyStorageFault::StorageResponseUnverified)?;}
        else{ensure!(!etag.is_empty(), "WPS object storage returned no ETag");}
        let commit_key=if !ticket.response.args_key.is_empty(){
            if self.seed_only_provider_signed_storage{seed_only_dynamic_check(!key.is_empty(),SeedOnlyStorageFault::StorageResponseUnverified)?;}
            else{ensure!(!key.is_empty(),"WPS storage key required by ticket unavailable");}
            key
        }else{String::new()};
        let body = json!({
            "etag": etag,
            "groupid": group_id,
            "key": commit_key,
            "name": name,
            "parentid": parent_id,
            "sha1": server_sha1,
            "size": expected_size,
            "store": store,
            "storekey": commit_key,
        });
        if let Some(existing) = existing {
            let current = self.metadata(existing.id)?;
            ensure!(
                current.fver == existing.fver && current.fsize == existing.fsize && (existing.fsha.is_empty() || current.fsha.eq_ignore_ascii_case(&existing.fsha)),
                "WPS file version conflict before commit for {name}: target changed from fver {} to {}",
                existing.fver, current.fver
            );
        }
        if let Some(s)=source_guard{
            s.verify_source()?;
            if needs_independent_plain_readback{
                let observed_b3=hash_held_logical_b3_exact(s.held_file(),s.open_reader()?,expected_size)?;
                if observed_b3!=body_hash{return Err(cloudsync_transfer_io::source::UploadSourceError::Changed.into())}
                s.verify_source()?;
            }
        }
        if let Some(verify)=generated_guard{verify()?;}
        *publication=Publication::Armed;
        let committed_result=if self.seed_only_ephemeral{
            self.request_json(Method::POST,&self.drive("/api/v5/files/file"),&[],Some(&body))
        }else{self.upload_control_once(Method::POST,"/api/v5/files/file",&body,None)};
        // The v5 commit response normally embeds the committed fileinfo. Return
        // it so the caller can verify that the listing entry it later observes
        // is exactly this commit instead of an unrelated concurrent version.
        if self.seed_only_provider_signed_storage{
            let (file,hint)=seed_only_dynamic_commit_result(committed_result)?;
            *commit_hint=Some(hint);
            // No request defaults can be represented as response evidence.
            return Ok(Some(file));
        }
        let committed=committed_result?;
        let Some(info)=ordinary_commit_info(&committed)? else{return Ok(None)};
        let mut file=decode_provider_file(info.clone()).context("decode WPS commit fileinfo")?;
        ensure!(file.id!=0,"WPS commit response has no file id");
        *commit_hint=commit_identity_hint(info,&file)?;
        if file.groupid == 0 {
            file.groupid = group_id;
        }
        if file.parentid == 0 {
            file.parentid = parent_id;
        }
        if file.fname.is_empty() {
            file.fname = name.to_owned();
        }
        if file.ftype.is_empty() {
            file.ftype = "file".into();
        }
        if let Some(observed)=test_transfer.as_deref_mut(){
            if method=="PUT"&&!multipart&&!self.seed_only_ephemeral{*observed=Some(ConnectionTestTransfer::RawPut);}
        }
        Ok(Some(file))
    }

    /// App-only owned internal CloudSync state proof. Default standalone
    /// callers never opt in and remain strict ordinary paths.
    #[doc(hidden)]
    pub fn with_state_journal_local_excluded_proof(self,proof:StateJournalLocalExcludedProof)->Result<Self>{
        self.set_state_journal_local_excluded_proof(proof)?;Ok(self)
    }
    #[doc(hidden)]
    pub fn set_state_journal_local_excluded_proof(&self,proof:StateJournalLocalExcludedProof)->Result<()>{
        ensure!(self.state_path.as_ref().and_then(|p|p.parent()).is_some_and(Path::is_absolute),"WPS scoped state path unavailable");
        let _=self.state_journal_local_proof.set(proof);Ok(())
    }
    fn block_scope<'a>(&'a self,state:&'a Path)->Result<Option<cloudsync_workspace_state::LocalExcludedScope<'a>>>{
        self.state_journal_local_proof.get().map(|proof|cloudsync_workspace_state::LocalExcludedScope::new(state,proof.as_ref())).transpose()
    }
    #[doc(hidden)]
    pub fn durable_block_evidence_for_rebuild(&self,state:&Path)->Result<bool>{
        let scope=self.block_scope(state)?;state_journal::has_evidence_for_rebuild(state,scope.as_ref())
    }
    #[doc(hidden)]
    pub fn imported_block_recovery_digest(&self,state:&Path,group:i64,parent:i64,name:&str,size:u64,b3:&str,revision:&str,explicit:bool)->Result<Option<ImportedBlockRecoveryDigest>>{
        let scope=self.block_scope(state)?;state_journal::legacy_recovery_digest(state,scope.as_ref(),group,parent,name,size,b3,revision,explicit)
    }
    #[doc(hidden)]
    pub fn imported_block_receipt_selected(&self,state:&Path,group:i64,parent:i64,name:&str,size:u64,sha1:&str,b3:&str,sha256:Option<&str>,revision:&str)->Result<Option<ImportedBlockReceipt>>{
        let scope=self.block_scope(state)?;state_journal::legacy_for_recovery_selected(state,scope.as_ref(),group,parent,name,size,sha1,b3,sha256,revision)
    }
    #[doc(hidden)]
    pub fn imported_block_receipt_for_recovery(&self,state:&Path,group:i64,parent:i64,name:&str,size:u64,sha1:&str,b3:&str,sha256:&str,revision:&str)->Result<Option<ImportedBlockReceipt>>{
        let scope=self.block_scope(state)?;state_journal::legacy_for_recovery(state,scope.as_ref(),group,parent,name,size,sha1,b3,sha256,revision)
    }
    #[doc(hidden)]
    pub fn retire_imported_block_receipt_for_host(&self,state:&Path,receipt:&ImportedBlockReceipt,revision:&str)->Result<()>{
        let scope=self.block_scope(state)?;state_journal::retire_imported_for_host(state,scope.as_ref(),receipt,revision)
    }
    #[doc(hidden)]
    pub fn observed_block_parts(&self,state:&Path,group:i64,parent:i64,name:&str,size:u64,sha1:&str,b3:&str,id:i64,version:i64)->Result<usize>{
        let owner=self.block_scope(state)?;state_journal::observed_block_parts(state,owner.as_ref(),&state_journal::Scope{group,parent,name:name.to_owned(),size,sha1:sha1.to_owned(),wire_b3:b3.to_owned()},id,version)
    }
    /// Host finalization after independently confirmed exact commit identity
    /// and durable baseline/receipt. This is not an upload or replay grant.
    #[doc(hidden)]
    pub fn settle_confirmed_block_receipt(&self,group:i64,parent:i64,name:&str,size:u64,sha1:&str,file_id:i64,version:i64)->Result<()>{
        if let Some(state)=self.state_path.as_ref().and_then(|p|p.parent()){
            let scope=self.block_scope(state)?; state_journal::settle(state,scope.as_ref(),group,parent,name,size,sha1,file_id,version)?;
        }
        Ok(())
    }

    /// Standalone and mount callers have no ordinary host baseline transaction.
    /// If a positive block journal exists, independently qualify its exact
    /// current remote identity before releasing the target. Never download
    /// a full stored copy: missing provider checksums use a digest sink.
    #[doc(hidden)]
    pub fn verify_and_settle_positive_block_receipt(&self,group:i64,parent:i64,name:&str,size:u64,sha1:&str,file_id:i64,version:i64)->Result<()>{
        let Some(state)=self.state_path.as_ref().and_then(|p|p.parent())else{return Ok(())};
        let scope=self.block_scope(state)?; let Some(wire_b3)=state_journal::positive_candidate(state,scope.as_ref(),group,parent,name,size,sha1,file_id,version)?else{return Ok(())};
        let meta=self.observe_upload_metadata_exact(group,parent,file_id,Duration::from_secs(90))?;
        ensure!(meta.file_id==file_id&&meta.version==version&&meta.group_id==group&&meta.parent_id==Some(parent)&&meta.name.as_deref()==Some(name)&&
            meta.size==Some(size)&&meta.kind.as_deref()==Some("file")&&meta.deleted==Some(false),"WPS block positive remote identity changed");
        match meta.sha1.as_deref().filter(|v|!v.is_empty()){
            Some(value)=>ensure!(value.eq_ignore_ascii_case(sha1),"WPS block positive checksum changed"),
            None=>ensure!(self.current_version_matches_bytes(&meta,size,&wire_b3,sha1)?,"WPS block positive exact wire readback differs"),
        }
        state_journal::settle(state,scope.as_ref(),group,parent,name,size,sha1,file_id,version)
    }

    /// Native multipart upload for new files at/above WPS's 20 MiB threshold.
    /// Mirrors the live-verified block create -> part tickets -> ks3 multipart
    /// PUT -> merge ticket XML POST -> commit state machine, and persists part
    /// ETags in a private append-only scoped session receipt. Evidence is
    /// retained on success or failure; a restarted sync cannot automatically
    /// resume, replay or discard an unresolved session.
    fn upload_block_new(&self, group_id:i64,parent_id:i64,name:&str,file:Option<File>,qualified_reader:Option<payload::Reader>,prepared:Option<Box<dyn std::io::Read+Send>>,source_guard:Option<&dyn HeldInput>,size:u64,sha1:&str,body_hash:&blake3::Hash,logical:Option<(&str,u64)>,needs_independent_plain_readback:bool,progress:Option<&TransferProgress>,commit_hint:&mut Option<CommitIdentityHint>,block_transport_display:bool,publication:&mut Publication)->Result<Option<WpsFile>>{
        // An unverified existing session is not an automatic retry permit.
        // This private, per-scoped-content session receipt remains even on
        // success; only an explicit owner reconciliation may remove it.
        // Drive roots use parent ID zero, including ordinary multipart creates.
        require_group_parent(group_id,parent_id)?;
        self.ordinary_control_origin().context("WPS block owner or endpoint unavailable")?;
        let state=self.state_path.as_ref().and_then(|p|p.parent()).context("WPS block requires private state")?;
        let reader=match (&file,qualified_reader) {
            (_,Some(reader))=>Some(reader),
            (Some(file),None)=>Some(payload::Reader::new(file,0)?),
            (None,None)=>None,
        };
        let generated=prepared.is_some();
        ensure!(generated==reader.is_none(),"WPS block source identity unavailable");
        let blake3=body_hash.to_hex().to_string();
        // A single durable state.db target slot holds the current attempt;
        // no random files or duplicate authority exist for future attempts.
        *publication=Publication::Armed;
        let owner=self.block_scope(state)?; let mut receipt=match state_journal::Receipt::reserve(state,owner.as_ref(),state_journal::Scope{
            group:group_id,parent:parent_id,name:name.to_owned(),size,sha1:sha1.to_owned(),wire_b3:blake3.clone()
        },logical){
            Ok(receipt)=>receipt,
            Err(error) if error.is::<cloudsync_workspace_state::allocation_retry::RetryDeferred>()=>{
                *publication=Publication::NotStarted;
                return Err(error)
            }
            Err(error)=>return Err(error),
        };
        *publication=Publication::StagingBlock{state:state.to_owned(),id:receipt.id().to_owned()};
        let mut key=String::new();let mut store=String::new();let mut upload_id=String::new();
        let mut part_infos=Vec::<Value>::new();
        let mut part_metadata_bytes=2usize; // compact empty array: []
        let mut sequence=0u64;
        let scope_record=json!({"group_id":group_id,"parent_id":parent_id,"name":name,"size":size,"sha1":sha1,"blake3":blake3});
        let mut save=|receipt:&mut state_journal::Receipt,phase:&str,key:&str,store:&str,upload_id:&str,parts:&[Value],part_len:Option<u64>|->Result<()>{
            let session=block_journal_session_for_phase(phase,key,store,upload_id);
            let line=block_journal_record(sequence,phase,&scope_record,&session,parts,part_len)?;
            receipt.append_synced_scoped(owner.as_ref(),&line)?;
            sequence=sequence.checked_add(1).context("WPS block journal sequence exhausted")?;Ok(())
        };
        save(&mut receipt,"create-armed",&key,&store,&upload_id,&part_infos,None)?;
        let created=self.upload_control_once(Method::POST,"/api/v5/files/upload/block",&json!({
            "file_id":"0","group_id":group_id.to_string(),"parent_id":parent_id.to_string(),
            "name":name,"hash":sha1,"size":size.to_string(),"tried_store":[]}),None)?;
        let created=block_payload(&created,&["key","store","upload_id","limit","min_part_size","max_part_size","max_parts"])?;
        let get_string=|k:&str|->Result<String>{let v=created.get(k).and_then(Value::as_str).context("WPS block session identity unavailable")?;ensure!(!v.is_empty()&&v.len()<=8192,"WPS block session identity invalid");Ok(v.to_owned())};
        key=get_string("key")?;store=get_string("store")?;upload_id=get_string("upload_id")?;
        save(&mut receipt,"created",&key,&store,&upload_id,&part_infos,None)?;
        let limits=if let Some(limit)=created.get("limit"){
            ensure!(created.get("min_part_size").is_none()&&created.get("max_part_size").is_none()&&created.get("max_parts").is_none(),"WPS block limit ambiguous");limit
        }else{created};
        let limit=|k:&str|limits.get(k).and_then(json_u64).context("WPS block limit missing");
        let (part_size,count)=wps_block_geometry(size,limit("min_part_size")?,limit("max_part_size")?,limit("max_parts")?)?;
        ensure!(!generated||part_size<=64*1024*1024,"WPS prepared block part exceeds bounded in-memory transfer window");
        let mut whole=blake3::Hasher::new();
        let session = parallel_parts::Session{owner:self,key:&key,store:&store,upload_id:&upload_id};
        // A window owns immutable part data. Never share a seek cursor across
        // PUTs or reserve a server-supplied part size without a hard limit.
        let mut width = if self.serial_block_uploads() { 1 } else {
            self.transfer_threads(size).min((64 * 1024 * 1024 / part_size) as usize).max(1)
        };
        let mut last_len = 0;
        let display = progress.filter(|_|block_transport_display);
        if !generated&&(width == 1 || count == 1) {
            let reader=reader.context("WPS serial block reader unavailable")?;let file=file.as_ref().context("WPS serial block file unavailable")?;
            let mut buf=vec![0u8;1024*1024];
            for part in 1..=count{
                let offset=(part-1).checked_mul(part_size).context("WPS block offset overflow")?;
                let len=size.checked_sub(offset).context("WPS block offset invalid")?.min(part_size);last_len=len;
                let mut source=reader.at_offset(offset);
                let mut remaining=len;let mut md5=protocol_digest::Md5::new();let mut part_hash=blake3::Hasher::new();
                while remaining>0{
                    let max=remaining.min(buf.len() as u64) as usize;let n=source.read(&mut buf[..max])?;
                    ensure!(n>0,"WPS block source truncated");md5.update(&buf[..n]);part_hash.update(&buf[..n]);whole.update(&buf[..n]);remaining-=n as u64;
                }
                save(&mut receipt,"part-ticket-armed",&key,&store,&upload_id,&part_infos,None)?;
                let part_info=session.put(part,len,parallel_parts::Source{
                    input:payload::Source::Held(reader.at_offset(offset),file.try_clone()?),md5:md5.finalize().into(),blake3:part_hash.finalize()},
                    display.map(|cb|(size,offset,cb)),
                    ||save(&mut receipt,"part-send-armed",&key,&store,&upload_id,&part_infos,None))?;
                let metadata_next=block_next_metadata_bytes(part_metadata_bytes,part_infos.len(),&part_info);
                part_infos.push(part_info);
                save(&mut receipt,"part-observed",&key,&store,&upload_id,&part_infos,Some(len))?;
                part_metadata_bytes=metadata_next?; // no next ticket, merge or commit on budget exhaustion
                report_verified_block_part(progress,offset,len,size);
            }
        } else {
            let mut source:Box<dyn std::io::Read+Send>=match prepared{Some(source)=>source,None=>Box::new(reader.context("WPS buffered block reader unavailable")?)};
            let mut offset=0;
            while part_infos.len() < count as usize {
                if self.serial_block_uploads() { width=1; }
                let first=part_infos.len() as u64+1;
                let n=width.min(count as usize-part_infos.len());
                let mut bodies=Vec::with_capacity(n);
                for i in 0..n {
                    let start=offset+i as u64*part_size;
                    let mut bytes=vec![0;part_size.min(size-start) as usize];
                    source.read_exact(&mut bytes).context("WPS block source truncated")?;
                    whole.update(&bytes);
                    bodies.push(bytes);
                }
                save(&mut receipt,"parts-armed",&key,&store,&upload_id,&part_infos,Some(n as u64))?;
                let acknowledged=session.send_window(first,offset,size,bodies,display)?;
                for (len,info) in acknowledged {
                    let next=block_next_metadata_bytes(part_metadata_bytes,part_infos.len(),&info);
                    part_infos.push(info);
                    save(&mut receipt,"part-observed",&key,&store,&upload_id,&part_infos,Some(len))?;
                    part_metadata_bytes=next?;
                    if !block_transport_display {
                        report_verified_block_part(progress,offset,len,size);
                    }
                    offset+=len;
                    last_len=len;
                }
            }
            ensure!(offset==size,"WPS block acknowledged length mismatch");
            if generated{let mut extra=[0u8;1];ensure!(source.read(&mut extra)?==0,"WPS prepared block wire exceeds declared length");}
        }
        ensure!(file.as_ref().map(|f|f.metadata().map(|m|m.len()==size)).transpose()?.unwrap_or(generated)&&whole.finalize()==*body_hash,
            "WPS complete block source identity changed; merge refused");
        if let Some(s)=source_guard{s.verify_source()?;}
        save(&mut receipt,"merge-ticket-armed",&key,&store,&upload_id,&part_infos,None)?;
        let merge=self.upload_control_once(Method::POST,"/api/v5/files/upload/block/merge",&json!({
            "group_id":group_id.to_string(),"parent_id":parent_id.to_string(),"upload_id":upload_id,
            "part_number":count,"part_size":last_len,"store":store,"key":key,"part_infos":part_infos}),None)?;
        let merge=block_payload(&merge,&["url","method","request","response"])?;
        let body=merge.pointer("/request/body_data").and_then(Value::as_str).context("WPS block merge body absent")?;
        ensure!(!body.is_empty()&&body.len()<=4*1024*1024,"WPS block merge body unavailable");
        let md5=base64::Engine::encode(&base64::engine::general_purpose::STANDARD,protocol_digest::Md5::digest(body.as_bytes()));
        let request=block_storage_request(self,&upload_id,None,merge,Some(&store),"POST",body.len() as u64,&md5,true)
            .map_err(|e|UploadFault::upstream("merge-ticket",e))?;
        save(&mut receipt,"merge-send-armed",&key,&store,&upload_id,&part_infos,None)?;
        let response=request.body(body.to_owned()).send_io().map_err(|e|UploadFault::transport("merge-send",e))?;
        if !response.status().is_success(){return Err(UploadFault::storage("merge-send",response).into());}
        block_response_status(merge,response.status().as_u16())?;
        let xml=read_seed_only_storage_response(response).map_err(|_|anyhow!("WPS block merge response unverified"))?;
        let etag=xml_tag(&String::from_utf8_lossy(&xml),"ETag").trim_matches('"').to_owned();
        ensure!(!etag.is_empty()&&etag.len()<=8192,"WPS block merge response ETag unavailable");
        if let Some(s)=source_guard{
            s.verify_source()?;
            if needs_independent_plain_readback{
                let observed_b3=hash_held_logical_b3_exact(s.held_file(),s.open_reader()?,size)?;
                if observed_b3!=*body_hash{return Err(cloudsync_transfer_io::source::UploadSourceError::Changed.into())}
                s.verify_source()?;
            }
        }
        *publication=Publication::Armed;
        save(&mut receipt,"commit-armed",&key,&store,&upload_id,&part_infos,None)?;
        let committed=self.upload_control_once(Method::POST,"/api/v5/files/file",&json!({
            "etag":etag,"groupid":group_id,"key":upload_id,"name":name,"parentid":parent_id,
            "sha1":sha1,"size":size,"store":store,"storekey":key}),None)?;
        save(&mut receipt,"commit-response-seen",&key,&store,&upload_id,&part_infos,None)?;
        drop(save); // release the captured sequence before writing the typed record
        let (mut remote,hint)=ordinary_rapid_block_commit_result(&committed)?.context("WPS block commit response identity unavailable")?;
        let identity_record=block_journal_identity_record(sequence,part_infos.len(),hint.file_id,hint.version)?;
        receipt.append_synced_scoped(owner.as_ref(),&identity_record)?;
        *commit_hint=Some(hint);
        if remote.groupid==0{remote.groupid=group_id;}if remote.parentid==0{remote.parentid=parent_id;}
        if remote.fname.is_empty(){remote.fname=name.to_owned();}if remote.ftype.is_empty(){remote.ftype="file".into();}
        Ok(Some(remote))
    }
    fn upload_control_once(&self,method:Method,path:&str,body:&Value,md5:Option<&str>)->Result<Value>{
        ensure!(self.ordinary_control_origin().is_ok()&&
            ((method==Method::PUT&&matches!(path,"/api/v5/files/upload/create_update"|"/api/v5/files/upload/block"))||
             (method==Method::POST&&matches!(path,"/api/v5/files/upload/block"|"/api/v5/files/upload/block/merge"|"/api/v5/files/file"))),
            "WPS upload control endpoint unavailable");
        let client=self.strict_control_client().map_err(|_|anyhow!("WPS upload control client unavailable"))?;
        let mut request=client.request(method.clone(),format!("{}{path}",self.ordinary_control_origin()?)).timeout(Duration::from_secs(90)).header(COOKIE,self.cookie_header()).header(ACCEPT,"application/json")
            .header(USER_AGENT,&self.user_agent).header(ORIGIN,"https://365.kdocs.cn").header(REFERER,"https://365.kdocs.cn/").json(body);
        if let Some(md5)=md5{request=request.header("X-Content-MD5",md5);}
        let stage=match path {
            "/api/v5/files/upload/block" if method==Method::PUT=>"part-ticket",
            "/api/v5/files/upload/block"=>"block-init",
            "/api/v5/files/upload/block/merge"=>"merge-ticket",
            "/api/v5/files/file"=>"upload-commit",
            _=>"upload-ticket",
        };
        let response=request.send_io().map_err(|e|UploadFault::transport(stage,e))?;
        let http=response.status().as_u16();
        if http!=200 {
            let value=read_seed_only_storage_response(response).ok()
                .and_then(|b|serde_json::from_slice(&b).ok()).unwrap_or(Value::Null);
            return Err(UploadFault::control(stage,http,&value).into());
        }
        let bounds=response.headers().get_all(CONTENT_LENGTH);let mut lens=bounds.iter();
        let size=lens.next().map(|v|v.to_str().ok().and_then(|v|v.parse::<u64>().ok()).context("WPS block control length invalid")).transpose()?;
        ensure!(lens.next().is_none(),"WPS block control length ambiguous");
        let bytes=read_seed_only_metadata_body(response,size)?;
        let value:Value=serde_json::from_slice(&bytes).map_err(|_|anyhow!("WPS block control response invalid"))?;
        if !value.is_object()||!value.get("result").is_none_or(|v|v.is_object()||v.as_str()==Some("ok")){
            return Err(UploadFault::control(stage,http,&value).into());
        }
        Ok(value)
    }

    /// Upload a local file. When `existing` is supplied the write is intended as
    /// a new version; callers can verify the resulting listing and retry.
    ///
    /// With transparent transforms enabled the local plaintext is compressed
    /// then encrypted into a synced staging file before any hashing, rapid
    /// upload lookup, upload or commit happens; WPS only ever sees the
    /// transformed bytes. The staged file is fully written and synced before
    /// upload, so a failed transform leaves the remote untouched.
    pub fn upload_file(&self, group_id: i64, parent_id: i64, name: &str, source: &Path, existing: Option<&WpsFile>) -> Result<Option<WpsFile>> {
        Ok(self.upload_file_with_stats(group_id, parent_id, name, source, existing)?.file)
    }

    /// Like [`Self::upload_file`], but also reports the size and (when
    /// transforms are active) the SHA-1 of the object actually stored in WPS.
    /// Sync engines must verify remote listings against these stored values,
    /// not against the plaintext size/hash of the local file.
    pub fn upload_file_with_stats(&self, group_id: i64, parent_id: i64, name: &str, source: &Path, existing: Option<&WpsFile>) -> Result<UploadOutcome> {
        self.upload_file_with_stats_progress(group_id,parent_id,name,source,existing,None)
    }
    /// Qualified ordinary single-pass test only. The sync owner supplies the
    /// exact already-held staging file and its previously verified identity.
    /// No source-path reopen: the exact bounded owned bytes are hashed and sent.
    pub fn upload_seed_only_exact(&self,group_id:i64,parent_id:i64,name:&str,source:&mut File,expected_size:u64,expected_hash:&str,progress:Option<&TransferProgress>)->Result<ObservedUploadOutcome>{
        self.upload_seed_only_observed_exact(group_id,parent_id,name,source,expected_size,expected_hash,progress)
    }
    pub fn upload_seed_only_observed_exact(&self,group_id:i64,parent_id:i64,name:&str,source:&mut File,expected_size:u64,expected_hash:&str,progress:Option<&TransferProgress>)->Result<ObservedUploadOutcome>{
        ensure!(self.seed_only_ephemeral&&!self.transform_active()&&group_id>0&&parent_id>0&&!name.is_empty()&&!crate::model::is_reserved_dot_segment(name),"saved-seed held upload unavailable");
        let meta=source.metadata()?;ensure!(meta.is_file()&&meta.len()==expected_size,"saved-seed held upload metadata differs");
        let payload=read_seed_only_upload_payload(payload::Reader::new(source,0)?,expected_size,expected_hash)?;
        let mut hint=None;let mut stored_sha1=String::new();
        let file=self.upload_data_inner(group_id,parent_id,name,UploadSource::SeedOnly(payload),expected_size,None,progress,&mut hint,&mut stored_sha1,None,false)?;
        Ok(upload_outcome_from_held_digest(file,hint,expected_size,stored_sha1,true))
    }
    pub fn upload_file_with_stats_progress(&self, group_id:i64,parent_id:i64,name:&str,source:&Path,existing:Option<&WpsFile>,progress:Option<&TransferProgress>)->Result<UploadOutcome>{
        Ok(self.upload_file_observed_with_stats_progress(group_id,parent_id,name,source,existing,progress)?.into_legacy())
    }
    pub fn upload_file_for_path_with_stats(&self, group_id:i64,parent_id:i64,relative_path:&str,name:&str,source:&Path,existing:Option<&WpsFile>)->Result<UploadOutcome>{
        Ok(self.upload_file_for_path_observed_with_stats_progress(group_id,parent_id,relative_path,name,source,existing,None)?.into_legacy())
    }
    pub fn upload_file_observed_with_stats(&self,group_id:i64,parent_id:i64,name:&str,source:&Path,existing:Option<&WpsFile>)->Result<ObservedUploadOutcome>{
        self.upload_file_observed_with_stats_progress(group_id,parent_id,name,source,existing,None)
    }
    pub fn upload_file_observed_with_stats_progress(&self, group_id:i64,parent_id:i64,name:&str,source:&Path,existing:Option<&WpsFile>,progress:Option<&TransferProgress>)->Result<ObservedUploadOutcome>{
        self.upload_file_observed_inner(group_id, parent_id, None, name, source, existing, progress)
    }
    pub fn upload_file_for_path_observed_with_stats_progress(&self, group_id:i64,parent_id:i64,relative_path:&str,name:&str,source:&Path,existing:Option<&WpsFile>,progress:Option<&TransferProgress>)->Result<ObservedUploadOutcome>{
        self.upload_file_observed_inner(group_id, parent_id, Some(relative_path), name, source, existing, progress)
    }
    fn upload_file_observed_inner(&self, group_id:i64,parent_id:i64,relative_path:Option<&str>,name:&str,source:&Path,existing:Option<&WpsFile>,progress:Option<&TransferProgress>)->Result<ObservedUploadOutcome>{
        ensure!(!name.is_empty() && !crate::model::is_reserved_dot_segment(name), "WPS cannot store reserved dot names");
        require_upload_identity(group_id,parent_id,existing)?;
        ensure!(!self.seed_only_ephemeral,"saved-seed upload requires the held verified payload");
        let transform = self.select_transform_for_path(relative_path)?;
        let stable=std::sync::Arc::new(cloudsync_transfer_io::source::StableSource::open_caller_path(source)?);
        let held=stable.open_reader()?;
        let size=stable.len();
        let verify=|| -> Result<()> { stable.verify_unchanged()?; Ok(()) };
        let live=LiveHeldInput{file:&held,verify:&verify,qualified_placeholder:false};
        live.verify_source()?;
        let mut hint=None;let mut stored_sha1=String::new();
        let (file,stored_size,transformed)=if let Some(transform)=transform {
            let hash=hash_held_logical_b3_exact(&held,payload::Reader::new(&held,0)?,size)?;
            live.verify_source()?;
            let opener=stable.clone();
            let hash=hash.to_hex().to_string();
            if let Some(plan)=transform.plan_streaming_upload(relative_path.or(Some(name)),size,&hash,move||Ok(opener.open_reader()?))?{
                let wire_len=plan.wire_len();let block_new=existing.is_none()&&wire_len>=20*1024*1024;
                let need_ticket_hashes=!block_new||self.enable_rapid_upload;
                let prepared=plan.prepare_replay(need_ticket_hashes,need_ticket_hashes)?;
                live.verify_source()?;
                (self.upload_data_inner(group_id,parent_id,name,UploadSource::PreparedStream(prepared,&live),wire_len,existing,progress,&mut hint,&mut stored_sha1,None,false)?,wire_len,true)
            }else{
                (self.upload_data_inner(group_id,parent_id,name,UploadSource::QualifiedHeldStage(&live,&hash,HeldWireSha1::Compute(None)),size,existing,progress,&mut hint,&mut stored_sha1,None,false)?,size,false)
            }
        }else{
            // One normal protocol prehash pass and proof of actual transmitted
            // bytes; no redundant initial digest or temporary payload.
            (self.upload_data_inner(group_id,parent_id,name,UploadSource::GuardedHeldStage(&live),size,existing,progress,&mut hint,&mut stored_sha1,None,false)?,size,false)
        };
        let actual_stored_sha1=stored_sha1.clone();
        let observed=upload_outcome_from_held_digest(file,hint,stored_size,stored_sha1,transformed);
        if live.verify_source().is_err(){
            // Do not attach a deferred source error to this post-publication
            // receipt; a generic deferred classifier must not replay it.
            return Err(PostCommitSourceUncertain{observed}.into());
        }
        if let Some(hint)=observed.commit_identity_hint.as_ref(){
            // The raw ordinary API has no separate local baseline owner.
            let sha=actual_stored_sha1.as_str();
            if !sha.is_empty()&&self.verify_and_settle_positive_block_receipt(group_id,parent_id,name,observed.stored_size,sha,hint.file_id,hint.version).is_err(){
                return Err(PostCommitSourceUncertain{observed}.into());
            }
        }
        Ok(observed)
    }

    /// Ordinary host-owned staging file, with actual plaintext identity from
    /// the host snapshot/archive. The caller retains its owned file for this
    /// synchronous operation; no path reopen or new exclusive-sharing grant.
    /// The caller must not access the shared cursor concurrently.
    pub fn upload_ordinary_held_stage_with_stats_progress(&self,group_id:i64,parent_id:i64,name:&str,source:&File,expected_size:u64,expected_hash:&str,expected_sha1:&str,existing:Option<&WpsFile>,progress:Option<&TransferProgress>)->Result<ObservedUploadOutcome>{
        self.upload_ordinary_held_stage_observed_with_stats_progress(group_id,parent_id,name,source,expected_size,expected_hash,expected_sha1,existing,progress)
    }
    pub fn upload_ordinary_held_stage_observed_with_stats_progress(&self,group_id:i64,parent_id:i64,name:&str,source:&File,expected_size:u64,expected_hash:&str,expected_sha1:&str,existing:Option<&WpsFile>,progress:Option<&TransferProgress>)->Result<ObservedUploadOutcome>{
        self.upload_ordinary_held_stage_observed_mode(group_id,parent_id,None,name,source,expected_size,expected_hash,expected_sha1,existing,progress,false)
    }
    pub fn upload_ordinary_held_stage_for_path_observed_with_stats_progress(&self,group_id:i64,parent_id:i64,relative_path:&str,name:&str,source:&File,expected_size:u64,expected_hash:&str,expected_sha1:&str,existing:Option<&WpsFile>,progress:Option<&TransferProgress>)->Result<ObservedUploadOutcome>{
        self.upload_ordinary_held_stage_observed_mode(group_id,parent_id,Some(relative_path),name,source,expected_size,expected_hash,expected_sha1,existing,progress,false)
    }
    /// Host-only advisory transport progress for an ordinary new block upload.
    /// These bytes are consumed by the storage request, not remote ACK or
    /// verified commit. The legacy SDK callback retains its prior semantics.
    #[doc(hidden)]
    pub fn upload_ordinary_new_block_with_transport_progress(&self,group_id:i64,parent_id:i64,name:&str,source:&File,expected_size:u64,expected_hash:&str,expected_sha1:&str,progress:Option<&TransferProgress>)->Result<ObservedUploadOutcome>{
        ensure!(!self.seed_only_ephemeral&&!self.transform_active()&&expected_size>=20*1024*1024,"WPS host block display requires a new untransformed block upload");
        self.upload_ordinary_held_stage_observed_mode(group_id,parent_id,None,name,source,expected_size,expected_hash,expected_sha1,None,progress,true)
    }
    #[doc(hidden)]
    pub fn upload_ordinary_held_stage_for_path_observed_with_codec(&self,group_id:i64,parent_id:i64,relative_path:&str,name:&str,source:&File,expected_size:u64,expected_hash:&str,expected_sha1:&str,existing:Option<&WpsFile>,progress:Option<&TransferProgress>)->Result<(ObservedUploadOutcome,&'static str)>{
        self.upload_ordinary_held_stage_observed_mode_codec(group_id,parent_id,Some(relative_path),name,source,expected_size,expected_hash,expected_sha1,existing,progress,false)
    }
    /// Additive live-source API: host supplies a non-blocking identity/change
    /// verifier, called again immediately before rapid/direct/block commit.
    #[doc(hidden)]
    pub fn upload_ordinary_live_source_observed_with_codec(&self,group_id:i64,parent_id:i64,relative_path:&str,name:&str,source:&File,expected_size:u64,expected_hash:&str,expected_sha1:&str,existing:Option<&WpsFile>,progress:Option<&TransferProgress>,block_transport_display:bool,verify:&dyn Fn()->Result<()>,open:std::sync::Arc<dyn Fn()->Result<File>+Send+Sync>,qualified_placeholder:bool)->Result<(ObservedUploadOutcome,&'static str)>{
        // Preserve the historical SDK paired-input/raw empty result contract.
        self.upload_ordinary_live_source_codec_inner(group_id,parent_id,relative_path,name,source,expected_size,expected_hash,Some(expected_sha1),None,existing,progress,block_transport_display,verify,open,qualified_placeholder)
    }
    /// BLAKE3-only logical identity, with actual stored WPS SHA1 returned even
    /// for plain/raw fallback. No clear SHA1, payload stage or extra read pass.
    #[doc(hidden)]
    pub fn upload_ordinary_live_source_b3_observed_with_codec(&self,group_id:i64,parent_id:i64,relative_path:&str,name:&str,source:&File,identity:LogicalUploadIdentity,existing:Option<&WpsFile>,progress:Option<&TransferProgress>,block_transport_display:bool,verify:&dyn Fn()->Result<()>,open:std::sync::Arc<dyn Fn()->Result<File>+Send+Sync>,qualified_placeholder:bool)->Result<(ObservedUploadOutcome,&'static str)>{
        let hash=identity.digest.to_hex().to_string();
        self.upload_ordinary_live_source_codec_inner(group_id,parent_id,relative_path,name,source,identity.bytes,&hash,None,None,existing,progress,block_transport_display,verify,open,qualified_placeholder)
    }
    /// Reuse a required prior raw WPS SHA1 observation (for example, the
    /// same-size update equality check). The SDK verifies the original
    /// stable source generation itself, consumes the original held object,
    /// and independently rechecks B3 in the existing ticket prehash pass.
    #[doc(hidden)]
    pub fn upload_ordinary_live_source_b3_with_raw_observation(&self,group_id:i64,parent_id:i64,relative_path:&str,name:&str,
        source:&cloudsync_transfer_io::source::StableSource,observed:&ObservedRawWireSha1,existing:Option<&WpsFile>,
        progress:Option<&TransferProgress>,block_transport_display:bool,verify:&dyn Fn()->Result<()>,
        open:std::sync::Arc<dyn Fn()->Result<File>+Send+Sync>,qualified_placeholder:bool)->Result<(ObservedUploadOutcome,&'static str)>{
        let fence=||->Result<()>{source.verify_generation_token(&observed.generation)?;verify()?;Ok(())};
        fence().context(UnpublishedUpload)?;
        let hash=observed.logical.digest.to_hex().to_string();
        self.upload_ordinary_live_source_codec_inner(group_id,parent_id,relative_path,name,&observed.held,observed.logical.bytes,&hash,None,Some(&observed.sha1),existing,progress,block_transport_display,&fence,open,qualified_placeholder)
    }
    fn upload_ordinary_live_source_codec_inner(&self,group_id:i64,parent_id:i64,relative_path:&str,name:&str,source:&File,expected_size:u64,expected_hash:&str,expected_sha1:Option<&str>,observed_raw_sha1:Option<&str>,existing:Option<&WpsFile>,progress:Option<&TransferProgress>,block_transport_display:bool,verify:&dyn Fn()->Result<()>,open:std::sync::Arc<dyn Fn()->Result<File>+Send+Sync>,qualified_placeholder:bool)->Result<(ObservedUploadOutcome,&'static str)>{
        ensure!(!self.seed_only_ephemeral&&!name.is_empty()&&!crate::model::is_reserved_dot_segment(name),"WPS ordinary live source unavailable");
        require_upload_identity(group_id,parent_id,existing)?;
        if let Some(sha1)=expected_sha1{ordinary_expected_plain_identity(expected_hash,sha1)?;}else{ordinary_expected_logical_identity(expected_hash)?;}
        let live=LiveHeldInput{file:source,verify,qualified_placeholder};
        live.verify_source().context(UnpublishedUpload)?;
        if let Some(transform)=self.select_transform_for_path(Some(relative_path)).context(UnpublishedUpload)?{
            ensure!(observed_raw_sha1.is_none(),UnpublishedUpload);
            let planning_start=Instant::now();
            if let Some(plan)=transform.plan_streaming_upload(Some(relative_path),expected_size,expected_hash,move||open()).context(UnpublishedUpload)?{
                if self.is_owned_loopback_fixture(){eprintln!("WPS_FIXTURE_PHASE logical_plan_ms={}",planning_start.elapsed().as_millis());}
                let preflight_start=Instant::now();
                let wire_len=plan.wire_len();let block_new=existing.is_none()&&wire_len>=20*1024*1024;
                let need_ticket_hashes=!block_new||self.enable_rapid_upload;
                let prepared=plan.prepare_replay(need_ticket_hashes,need_ticket_hashes).context(UnpublishedUpload)?;
                if self.is_owned_loopback_fixture(){eprintln!("WPS_FIXTURE_PHASE wire_preflight_ms={} wire_size={}",preflight_start.elapsed().as_millis(),wire_len);}
                let codec=prepared.codec();live.verify_source().context(UnpublishedUpload)?;
                let transport_start=Instant::now();
                let mut hint=None;let mut stored_sha1=String::new();
                let file=self.upload_data_inner(group_id,parent_id,name,UploadSource::PreparedStream(prepared,&live),wire_len,existing,progress,&mut hint,&mut stored_sha1,None,false)?;
                if self.is_owned_loopback_fixture(){eprintln!("WPS_FIXTURE_PHASE actual_transfer_ms={}",transport_start.elapsed().as_millis());}
                return Ok((upload_outcome_from_held_digest(file,hint,wire_len,stored_sha1,true),codec));
            }
        }
        // No transform emitted, including an entropy/expansion skip. Do not
        // call the old staging adapter again for such a live source.
        let mut hint=None;let mut stored_sha1=String::new();
        let expected_wire=observed_raw_sha1.map_or(HeldWireSha1::Compute(expected_sha1),HeldWireSha1::ReuseObserved);
        let file=self.upload_data_inner(group_id,parent_id,name,UploadSource::QualifiedHeldStage(&live,expected_hash,expected_wire),expected_size,existing,progress,&mut hint,&mut stored_sha1,None,block_transport_display)?;
        Ok((upload_outcome_from_held_digest(file,hint,expected_size,stored_sha1,expected_sha1.is_none()),"plain"))
    }
    /// A bounded generated projection is not a filesystem upload source.
    /// Preserve the same path codec policy and actual commit proof, without
    /// manufacturing a temporary file merely to pass the SDK's older path API.
    #[doc(hidden)]
    pub fn upload_generated_memory_observed_with_codec(
        &self, group_id:i64,parent_id:i64,relative_path:&str,name:&str,
        plain:&[u8],expected_hash:&str,expected_sha1:&str,existing:Option<&WpsFile>,
        progress:Option<&TransferProgress>,verify:&dyn Fn()->Result<()>,
    )->Result<(ObservedUploadOutcome,&'static str)>{
        self.upload_generated_memory_codec_inner(group_id,parent_id,relative_path,name,plain,expected_hash,Some(expected_sha1),None,existing,progress,verify)
    }
    #[doc(hidden)]
    pub fn upload_generated_memory_b3_observed_with_codec(&self,group_id:i64,parent_id:i64,relative_path:&str,name:&str,plain:&[u8],
        identity:LogicalUploadIdentity,existing:Option<&WpsFile>,progress:Option<&TransferProgress>,verify:&dyn Fn()->Result<()>)->Result<(ObservedUploadOutcome,&'static str)>{
        ensure!(plain.len() as u64==identity.bytes,"WPS generated logical extent differs");
        let hash=identity.digest.to_hex().to_string();
        self.upload_generated_memory_codec_inner(group_id,parent_id,relative_path,name,plain,&hash,None,None,existing,progress,verify)
    }
    #[doc(hidden)]
    pub fn upload_generated_memory_b3_with_raw_observation(&self,group_id:i64,parent_id:i64,relative_path:&str,name:&str,plain:&[u8],
        observed:&ObservedRawGeneratedSha1,existing:Option<&WpsFile>,progress:Option<&TransferProgress>,verify:&dyn Fn()->Result<()>)->Result<(ObservedUploadOutcome,&'static str)>{
        ensure!(plain.len() as u64==observed.logical.bytes,"WPS generated logical extent differs");
        let hash=observed.logical.digest.to_hex().to_string();
        self.upload_generated_memory_codec_inner(group_id,parent_id,relative_path,name,plain,&hash,None,Some(&observed.sha1),existing,progress,verify)
    }
    fn upload_generated_memory_codec_inner(&self,group_id:i64,parent_id:i64,relative_path:&str,name:&str,plain:&[u8],
        expected_hash:&str,expected_sha1:Option<&str>,observed_raw_sha1:Option<&str>,existing:Option<&WpsFile>,progress:Option<&TransferProgress>,verify:&dyn Fn()->Result<()>)->Result<(ObservedUploadOutcome,&'static str)>{
        ensure!(!self.seed_only_ephemeral&&!name.is_empty()&&!crate::model::is_reserved_dot_segment(name)&&plain.len()<=64*1024,
            "WPS generated memory source unavailable");
        require_upload_identity(group_id,parent_id,existing)?;
        if let Some(sha1)=expected_sha1{ordinary_expected_plain_identity(expected_hash,sha1)?;}else{ordinary_expected_logical_identity(expected_hash)?;}
        ensure!(blake3::hash(plain).to_hex().as_str().eq_ignore_ascii_case(expected_hash)
            &&expected_sha1.is_none_or(|v|hex(&protocol_digest::Sha1::digest(plain)).eq_ignore_ascii_case(v)),"WPS generated source identity changed");
        verify().context(UnpublishedUpload)?;
        let transform=self.select_transform_for_path(Some(relative_path)).context(UnpublishedUpload)?;
        ensure!(observed_raw_sha1.is_none()||transform.is_none(),UnpublishedUpload);
        let transformed=transform.as_ref()
            .map(|t| t.encode_adaptive_generated_bytes(Some(relative_path),plain)).transpose().context(UnpublishedUpload)?.flatten();
        let (stored,codec)=transformed.unwrap_or_else(||(plain.to_vec(),"plain"));
        let size=stored.len() as u64;let mut hint=None;let mut stored_sha1=String::new();
        let file=self.upload_data_inner(group_id,parent_id,name,UploadSource::GeneratedMemory(stored,verify,observed_raw_sha1),size,existing,progress,&mut hint,&mut stored_sha1,None,false)?;
        Ok((upload_outcome_from_held_digest(file,hint,size,stored_sha1,codec!="plain"||expected_sha1.is_none()),codec))
    }
    /// Raw controlled-policy writer: the host owns the strict codec plan and
    /// independently pins its expected stored identity before durably arming.
    /// The same plan is consumed once, with bounded proof-checked replay.
    #[doc(hidden)]
    pub fn upload_controlled_prepared_stream(
        &self, group_id:i64, parent_id:i64, name:&str, held:&File,
        prepared:crate::transform::PreparedStreamingUpload,
        existing:Option<&WpsFile>, verify:&dyn Fn()->Result<()>,
    )->Result<ObservedUploadOutcome>{
        ensure!(!self.seed_only_ephemeral&&!self.transform_active(),"controlled prepared stream requires raw ordinary client");
        require_upload_identity(group_id,parent_id,existing)?;
        let guard=LiveHeldInput{file:held,verify,qualified_placeholder:false};
        guard.verify_source().context(UnpublishedUpload)?;
        let wire_len=prepared.wire_len();
        let mut hint=None;let mut stored_sha1=String::new();
        let file=self.upload_data_inner(group_id,parent_id,name,UploadSource::PreparedStream(prepared,&guard),wire_len,existing,None,&mut hint,&mut stored_sha1,None,false)?;
        Ok(upload_outcome_from_held_digest(file,hint,wire_len,stored_sha1,true))
    }
    pub(crate) fn upload_ordinary_held_stage_observed_mode(&self,group_id:i64,parent_id:i64,relative_path:Option<&str>,name:&str,source:&dyn HeldInput,expected_size:u64,expected_hash:&str,expected_sha1:&str,existing:Option<&WpsFile>,progress:Option<&TransferProgress>,block_transport_display:bool)->Result<ObservedUploadOutcome>{
        Ok(self.upload_ordinary_held_stage_observed_mode_codec(group_id,parent_id,relative_path,name,source,expected_size,expected_hash,expected_sha1,existing,progress,block_transport_display)?.0)
    }
    fn upload_ordinary_held_stage_observed_mode_codec(&self,group_id:i64,parent_id:i64,relative_path:Option<&str>,name:&str,source:&dyn HeldInput,expected_size:u64,expected_hash:&str,expected_sha1:&str,existing:Option<&WpsFile>,progress:Option<&TransferProgress>,block_transport_display:bool)->Result<(ObservedUploadOutcome,&'static str)>{
        ensure!(!self.seed_only_ephemeral&&!name.is_empty()&&!crate::model::is_reserved_dot_segment(name),"WPS ordinary held stage unavailable");
        require_upload_identity(group_id,parent_id,existing)?;
        ordinary_expected_plain_identity(expected_hash,expected_sha1)?;
        let transform = self.select_transform_for_path(relative_path).context(UnpublishedUpload)?;
        if let Some(transform)=transform.as_ref(){
            // This legacy contract accepts only a held object, not a source
            // path. Duplicate the handle (never payload bytes); every producer
            // reader has an independent positional cursor. Caller owns the
            // original immutable stage and its lifecycle.
            // Preserve the old caller's paired SHA-1/BLAKE3 identity
            // contract before entering strict replay; hashing is not copying.
            hash_held_reader_exact(source.held_file(),source.open_reader().context(UnpublishedUpload)?,expected_size,Some((expected_hash,HeldWireSha1::Compute(Some(expected_sha1)))),false,false).context(UnpublishedUpload)?;
            let held=std::sync::Arc::new(source.held_file().try_clone().context(UnpublishedUpload)?);
            source.verify_source().context(UnpublishedUpload)?;
            if let Some(plan)=transform.plan_streaming_upload(relative_path.or(Some(name)),expected_size,expected_hash,move||Ok(held.try_clone()?)).context(UnpublishedUpload)?{
                let stored_size=plan.wire_len();let block_new=existing.is_none()&&stored_size>=20*1024*1024;
                let need_ticket_hashes=!block_new||self.enable_rapid_upload;
                let prepared=plan.prepare_replay(need_ticket_hashes,need_ticket_hashes).context(UnpublishedUpload)?;
                let codec=prepared.codec();
                source.verify_source().context(UnpublishedUpload)?;
                let mut hint=None;let mut stored_sha1=String::new();
                let file=self.upload_data_inner(group_id,parent_id,name,UploadSource::PreparedStream(prepared,source),stored_size,existing,progress,&mut hint,&mut stored_sha1,None,false)?;
                return Ok((upload_outcome_from_held_digest(file,hint,stored_size,stored_sha1,true),codec));
            }
        }
        let mut hint=None;let mut stored_sha1=String::new();
        let file=self.upload_data_inner(group_id,parent_id,name,UploadSource::QualifiedHeldStage(source,expected_hash,HeldWireSha1::Compute(Some(expected_sha1))),expected_size,existing,progress,&mut hint,&mut stored_sha1,None,block_transport_display)?;
        Ok((upload_outcome_from_held_digest(file,hint,expected_size,stored_sha1,false),"plain"))
    }

    /// Connection tests require positive exact commit identity, rather than
    /// accepting an ambiguous response and finding an object by name alone.
    pub(crate) fn upload_connection_test_observed(&self,group_id:i64,parent_id:i64,name:&str,bytes:&[u8])->Result<ConnectionTestUploadObservation>{
        ensure!(!name.starts_with('.')&&!name.is_empty(),"WPS upload test name is invalid");
        require_group_parent(group_id,parent_id)?;
        ensure!(!self.seed_only_ephemeral,"WPS ordinary connection test unavailable");
        let transformed=self.select_transform_for_path(Some(name))?.as_ref().map(|t|t.encode_bytes(bytes)).transpose().context("transform WPS connection-test content")?;
        let stored=transformed.as_deref().unwrap_or(bytes);
        let stored_size=stored.len() as u64;
        ensure!(stored_size>0&&stored_size<20*1024*1024,"WPS connection test content outside ordinary upload scope");
        let mut hint=None;let mut stored_sha1=String::new();let mut transfer=None;
        let payload=transformed.unwrap_or_else(||bytes.to_vec());
        let file=self.upload_data_inner(group_id,parent_id,name,UploadSource::Memory(payload),stored_size,None,None,&mut hint,&mut stored_sha1,Some(&mut transfer),false)?.context("WPS connection test commit response incomplete")?;
        let commit=hint.context("WPS connection test commit identity unavailable")?;
        ensure!(commit.file_id>0&&commit.version>0&&file.id==commit.file_id&&file.fver==commit.version&&
            commit.group_id.is_none_or(|v|v==group_id)&&commit.parent_id.is_none_or(|v|v==parent_id)&&
            commit.name.as_deref().is_none_or(|v|v==name)&&commit.size.is_none_or(|v|v==stored_size)&&
            commit.sha1.as_deref().is_none_or(|v|v.eq_ignore_ascii_case(&stored_sha1)),
            "WPS connection test commit identity differs");
        Ok(ConnectionTestUploadObservation{transfer:transfer.context("WPS connection test transfer branch unverified")?,commit,stored_size,stored_sha1})
    }

    /// Publish already-generated raw metadata/pack bytes without another
    /// full byte buffer, file stage or caller-side legacy digest. Logical B3
    /// is independently checked by the actual transport prehash. This API
    /// returns the real WPS stored digest, not the legacy empty raw field.
    /// Upper bound is 16 MiB generated metadata plus its 64 KiB envelope;
    /// this cannot enter the block path or accept arbitrary source files.
    #[doc(hidden)]
    pub fn upload_owned_raw_bytes_b3_observed(&self,group_id:i64,parent_id:i64,name:&str,bytes:Vec<u8>,identity:LogicalUploadIdentity)->Result<ObservedUploadOutcome>{
        ensure!(!self.seed_only_ephemeral&&!self.transform_active()&&!name.is_empty()&&!crate::model::is_reserved_dot_segment(name),
            "WPS owned generated raw bytes require ordinary raw client");
        require_group_parent(group_id,parent_id)?;
        ensure!(bytes.len()<=16*1024*1024+65536&&bytes.len() as u64==identity.bytes(),"WPS owned generated raw extent exceeds metadata bound or differs");
        let size=identity.bytes();let mut hint=None;let mut stored_sha1=String::new();
        let file=self.upload_data_inner(group_id,parent_id,name,UploadSource::OwnedLogicalBytes(bytes,identity),size,None,None,&mut hint,&mut stored_sha1,None,false)?;
        let observed=upload_outcome_from_held_digest(file,hint,size,stored_sha1,true);
        if let Some(hint)=observed.commit_identity_hint.as_ref(){
            if self.verify_and_settle_positive_block_receipt(group_id,parent_id,name,size,&observed.stored_sha1,hint.file_id,hint.version).is_err(){
                return Err(PostCommitSourceUncertain{observed}.into());
            }
        }
        Ok(observed)
    }

    /// Upload small in-memory content for a connection test.
    pub fn upload_bytes(&self, group_id: i64, parent_id: i64, name: &str, bytes: &[u8]) -> Result<()> {
        ensure!(!name.starts_with('.') && !name.is_empty(), "WPS upload test name is invalid");
        require_group_parent(group_id,parent_id)?;
        ensure!(!self.seed_only_ephemeral,"saved-seed upload requires the held verified payload");
        // Input to this legacy API already resides in memory. Preserve its
        // arbitrary length/strict transform semantics without creating a file.
        let stored=if let Some(transform)=self.select_transform_for_path(None)?{
            transform.encode_bytes(bytes).context("transform WPS connection-test content")?
        }else{bytes.to_vec()};
        let size=stored.len() as u64;
        let mut hint=None;let mut stored_sha1=String::new();
        let _=self.upload_data_inner(group_id,parent_id,name,UploadSource::Memory(stored),size,None,None,&mut hint,&mut stored_sha1,None,false)?;
        if let Some(hint)=hint{self.verify_and_settle_positive_block_receipt(group_id,parent_id,name,size,&stored_sha1,hint.file_id,hint.version)?;}
        Ok(())
    }
}

fn parse_content_range(value: &str) -> Result<(u64, u64, Option<u64>)> {
    let rest = value.trim().strip_prefix("bytes ").ok_or_else(|| anyhow!("unsupported Content-Range unit"))?;
    let (range, total) = rest.split_once('/').ok_or_else(|| anyhow!("missing Content-Range total"))?;
    let (start, end) = range.split_once('-').ok_or_else(|| anyhow!("missing Content-Range span"))?;
    let start: u64 = start.trim().parse().context("invalid Content-Range start")?;
    let end: u64 = end.trim().parse().context("invalid Content-Range end")?;
    ensure!(start <= end, "invalid Content-Range span");
    let total = match total.trim() {
        "*" => None,
        other => Some(other.parse::<u64>().context("invalid Content-Range total")?),
    };
    Ok((start, end, total))
}

fn read_response_exact(response: &mut impl Read, body: &mut [u8],observe:&mut dyn FnMut(usize)) -> Result<()> {
    let mut at = 0;
    while at < body.len() {
        match response.read(&mut body[at..]) {
            Ok(0) => break,
            Ok(n) => { at += n; observe(at); },
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    ensure!(at == body.len(), "WPS range response ended after {at} of {} bytes", body.len());
    Ok(())
}

fn read_response_at(mut response: impl Read, offset: u64, body: &mut [u8], expected_size: Option<u64>,observe:&mut dyn FnMut(usize)) -> Result<()> {
    let skipped = std::io::copy(&mut response.by_ref().take(offset), &mut std::io::sink())?;
    ensure!(skipped == offset, "WPS storage response ended before offset {offset}");
    read_response_exact(&mut response, body,observe)?;
    if let Some(total) = expected_size {
        let end = offset + body.len() as u64;
        let remaining = total.saturating_sub(end);
        if remaining > 0 {
            let drained = std::io::copy(&mut response.by_ref().take(remaining), &mut std::io::sink())?;
            ensure!(drained == remaining, "WPS 200 fallback ended after {end}+{drained} of {total} bytes");
        }
        let mut extra = [0u8; 1];
        ensure!(response.read(&mut extra)? == 0, "WPS 200 fallback returned more than the expected {total} bytes");
    }
    Ok(())
}

fn ttl_or_default(header: &str) -> Duration {
    advertised_ttl_secs(header).map(Duration::from_secs).unwrap_or(DEFAULT_RENEWAL).max(MIN_RENEWAL)
}

#[allow(dead_code)]
fn resolve_cookie<C: WpsConfig + ?Sized>(config: &C) -> Result<String> {
    resolve_cookie_with_resolver(config, &|_, _| Ok(None))
}

fn resolve_cookie_with_resolver<C: WpsConfig + ?Sized>(
    config: &C,
    resolve_secret: &impl Fn(&str, &str) -> Result<Option<String>>,
) -> Result<String> {
    if let Some(name) = config.credential("cookie") {
        let value = match resolve_secret("cookie", name)? {
            Some(v) => v,
            None => std::env::var(name)
                .with_context(|| format!("missing WPS credential environment variable {name}"))?,
        };
        ensure!(!value.trim().is_empty(), "WPS cookie environment variable {name} is empty");
        return Ok(value.trim().to_owned());
    }
    if let Some(value) = config.option("cookie").filter(|v| !v.trim().is_empty()) {
        return Ok(value.trim().to_owned());
    }
    if let Ok(value) = std::env::var("CLOUDSYNC_WPS_COOKIE") {
        if !value.trim().is_empty() {
            return Ok(value.trim().to_owned());
        }
    }
    bail!("WPS storage requires credentials.cookie (environment variable name) or options.cookie")
}

/// Whether an explicit cookie source is configured, even if its referenced
/// environment variable is missing/empty. Explicit cookie errors must not be
/// silently masked by lower-precedence credential modes.
fn cookie_configured<C: WpsConfig + ?Sized>(config: &C) -> bool {
    config.credential("cookie").is_some()
        || config.option("cookie").is_some_and(|value| !value.trim().is_empty())
        || std::env::var("CLOUDSYNC_WPS_COOKIE").map(|value| !value.trim().is_empty()).unwrap_or(false)
}

#[derive(Debug)]
struct AuthSources {
    configured_cookie: Option<String>,
    wps_email: Option<WpsEmailLoginRequest>,
    nwafu: Option<NwafuLoginRequest>,
}

/// Resolve authentication sources in precedence order without letting a
/// partial lower-precedence credential set mask a selected/complete higher
/// mode: explicit cookie → complete `wps_email`/`wps_password` → complete
/// NWAFU.
///
/// A configured cookie whose environment variable is missing or empty is an
/// error, not a fall-through. With a cookie selected, lower modes are
/// best-effort fallback only. Without a cookie, an incomplete email credential
/// set is ignored when a complete NWAFU set exists; otherwise the
/// partial-credential error is returned.
fn ensure_seed_only_transform_disabled<C:WpsConfig+?Sized>(config:&C)->Result<()>{
    // The general parser also resolves dormant optional crypt credentials.
    // Supply only nonsecret mode/level settings and never ask the host for
    // any transform credential or inline key in this explicit test policy.
    ensure!(config.option("transform_rules").map(str::trim).unwrap_or("").is_empty(),"saved-seed test requires disabled transparent transforms");
    let parsed=TransformConfigV2::from_sources(|key|if matches!(key,"transform_encrypt"|"transform_compress"|"transform_compress_level"){
        config.option(key).map(str::to_owned)
    }else{None},|_|None)?;
    ensure!(!parsed.active(),"saved-seed test requires disabled transparent transforms");
    Ok(())
}
fn resolve_seed_only_auth<C: WpsConfig + ?Sized>(config:&C,read:impl FnOnce(&str)->Result<String>)->Result<AuthSources>{
    ensure!(config.option("cookie").is_none(),"saved WPS seed-only mode requires a managed reference, not an inline value");
    ensure!(["drive_base","account_base","plus_base"].iter().all(|key|config.option(key).is_none()),
        "saved WPS seed-only mode requires the normal configured service endpoints");
    let reference=config.credential("cookie").context("saved WPS seed-only mode requires a managed reference")?;
    ensure!(reference.strip_prefix("CLOUDSYNC_UI_STORAGE_").is_some_and(|id|
        id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit())),"saved WPS seed reference is not managed");
    let value=read(reference).map_err(|_|anyhow!("managed saved WPS seed is unavailable"))?;
    ensure!(!value.trim().is_empty(),"managed saved WPS seed is unavailable");
    Ok(AuthSources{configured_cookie:Some(value.trim().to_owned()),wps_email:None,nwafu:None})
}

#[allow(dead_code)]
fn resolve_auth_sources<C: WpsConfig + ?Sized>(config: &C) -> Result<AuthSources> {
    resolve_auth_sources_with_resolver(config, &|_, _| Ok(None))
}

fn resolve_auth_sources_with_resolver<C: WpsConfig + ?Sized>(
    config: &C,
    resolve_secret: &impl Fn(&str, &str) -> Result<Option<String>>,
) -> Result<AuthSources> {
    let cookie_configured = cookie_configured(config);
    let configured_cookie = match resolve_cookie_with_resolver(config, resolve_secret) {
        Ok(cookie) => Some(cookie),
        Err(error) if cookie_configured => return Err(error),
        Err(_) => None,
    };
    let email_result = wps_email::resolve(config);
    let nwafu_result = resolve_nwafu(config);
    let (wps_email, nwafu) = if configured_cookie.is_some() {
        // Fallback-only credentials: a leftover or partial NWAFU/email
        // setting must not break cookie mode.
        (email_result.ok().flatten(), nwafu_result.ok().flatten())
    } else {
        match email_result {
            Ok(Some(request)) => (Some(request), nwafu_result.ok().flatten()),
            other_email => match nwafu_result {
                Ok(Some(request)) => (None, Some(request)),
                other_nwafu => {
                    if let Err(error) = other_email {
                        return Err(error);
                    }
                    if let Err(error) = other_nwafu {
                        return Err(error);
                    }
                    (None, None)
                }
            },
        }
    };
    Ok(AuthSources { configured_cookie, wps_email, nwafu })
}

/// Resolve the optional transparent transform pipeline from WPS options.
/// Both stages default to off; an enabled encrypt stage without a password is
/// rejected instead of silently storing plaintext.
#[cfg(any(test, feature = "owned-wps-loopback-fixture"))]
fn resolve_transform_and_policy<C: WpsConfig + ?Sized>(config: &C) -> Result<(Option<TransformV2>, Option<TransformPolicyV2>)> {
    resolve_transform_and_policy_with_resolver(config, |key, name| {
        let value = std::env::var(name)
            .with_context(|| format!("missing WPS credential environment variable {name} ({key})"))?;
        Ok(Some(value))
    })
}
fn resolve_transform_and_policy_with_resolver<C: WpsConfig + ?Sized>(
    config: &C,
    resolve_secret: impl Fn(&str, &str) -> Result<Option<String>>,
) -> Result<(Option<TransformV2>, Option<TransformPolicyV2>)> {
    let rules = TransformPolicyV2::parse_rules_json(config.option("transform_rules"))?;
    let base = TransformConfigV2::from_sources_with_resolver(
        |key| config.option(key).map(str::to_owned),
        |key| config.credential(key).map(str::to_owned),
        resolve_secret,
    )?;
    if let Some(raw) = config.option("transform_write_levels") {
        let levels = crate::transform::WriteLevels::from_json(raw)?;
        let policy = TransformPolicyV2::with_levels(base, rules, Some(levels))?;
        let global = if policy.has_rules() { None } else { policy.default_encoder() };
        return Ok((global, policy.any_active().then_some(policy)));
    }
    if rules.is_empty() {
        return Ok((if base.active() { Some(TransformV2::new(base)?) } else { None }, None));
    }
    let policy = TransformPolicyV2::new(base, rules)?;
    // The policy owns the cached engines, with one key derivation.
    Ok((None, policy.any_active().then_some(policy)))
}
fn select_path_transform<'a>(
    legacy: Option<&'a TransformV2>,
    policy: Option<&'a TransformPolicyV2>,
    relative_path: Option<&str>,
) -> Result<Option<&'a TransformV2>> {
    if let Some(policy) = policy {
        if relative_path.is_none() && !policy.has_rules() { return Ok(legacy); }
        let path = relative_path.context("active transform_rules requires an explicit workspace-relative file path")?;
        return policy.transform_for_path(path);
    }
    Ok(legacy)
}

/// Stream a file once to compute `(size, BLAKE3 hex, SHA-1 hex)`.
fn hash_file_blake3(file: &File) -> Result<(u64, String, String)> {
    let mut file = payload::Reader::new(file, 0)?;
    let mut blake = blake3::Hasher::new();
    let mut sha1 = protocol_digest::Sha1::new();
    let mut buffer = vec![0u8; 256 * 1024];
    let mut size = 0u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        blake.update(&buffer[..count]);
        sha1.update(&buffer[..count]);
        size += count as u64;
    }
    Ok((size, blake.finalize().to_hex().to_string(), hex(&sha1.finalize())))
}

/// Resolve NWAFU credentials from environment-variable references or inline
/// options. Accepted names: `nwafu_username`, `nwafu_password`,
/// `nwafu_totp_secret`; when no credential reference is configured the
/// environment variables `NWAFU_USERNAME`, `NWAFU_PASSWORD`,
/// `NWAFU_TOTP_SECRET` are used as a final fallback. Partial credential sets
/// are an error rather than silently falling back to cookie-only mode.
fn resolve_nwafu<C: WpsConfig + ?Sized>(config: &C) -> Result<Option<NwafuLoginRequest>> {
    fn field<C: WpsConfig + ?Sized>(config: &C, key: &str, env_fallback: &str) -> Result<Option<String>> {
        if let Some(name) = config.credential(key) {
            let value = std::env::var(name).with_context(|| format!("missing NWAFU credential environment variable {name}"))?;
            if !value.trim().is_empty() { return Ok(Some(value)); }
        }
        if let Some(value) = config.option(key).filter(|v| !v.trim().is_empty()) {
            return Ok(Some(value.to_owned()));
        }
        Ok(std::env::var(env_fallback).ok().filter(|v| !v.trim().is_empty()))
    }
    let username = field(config, "nwafu_username", "NWAFU_USERNAME")?;
    let password = field(config, "nwafu_password", "NWAFU_PASSWORD")?;
    let totp = field(config, "nwafu_totp_secret", "NWAFU_TOTP_SECRET")?;
    if username.is_none() && password.is_none() && totp.is_none() { return Ok(None); }
    Ok(Some(NwafuLoginRequest::new(
        username.context("NWAFU login requires nwafu_username")?,
        password.context("NWAFU login requires nwafu_password")?,
        totp.context("NWAFU login requires nwafu_totp_secret")?,
    )))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// Reference path-based hashing for the ignored owner-qualified local benchmark.
#[cfg(test)]
fn hash_file(path: &Path) -> Result<(String, String, String)> {
    let mut file = File::open(path)?;
    let mut sha1 = protocol_digest::Sha1::new();
    let mut sha256 = protocol_digest::Sha256::new();
    let mut md5 = protocol_digest::Md5::new();
    // Keep large buffers on the heap: the Windows main thread's stack can be
    // as small as 1 MiB in debug builds.
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        sha1.update(&buffer[..count]);
        sha256.update(&buffer[..count]);
        md5.update(&buffer[..count]);
    }
    Ok((hex(&sha1.finalize()), hex(&sha256.finalize()), hex(&md5.finalize())))
}

fn normalize_etag(value: &str) -> String {
    let mut value = value.trim();
    if let Some(rest) = value.strip_prefix("W/") {
        value = rest.trim();
    }
    value.trim_matches('"').to_owned()
}

fn xml_tag(value: &str, tag: &str) -> String {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    value.find(&open).and_then(|start| {
        let rest = &value[start + open.len()..];
        rest.find(&close).map(|end| rest[..end].trim_matches('"').to_owned())
    }).unwrap_or_default()
}

/// Parse selected-folder options: comma-separated `group:file` pairs. A zero
/// file id selects an entire team/group root.
pub fn parse_folders(value: &str) -> Result<Vec<(i64, i64)>> {
    let mut out = Vec::new();
    for item in value.split(',').map(str::trim).filter(|v| !v.is_empty()) {
        let (group, file) = item.split_once(':').with_context(|| format!("invalid WPS folder selection {item:?}; expected group:file"))?;
        let group: i64 = group.parse().context("invalid WPS group id")?;
        let file: i64 = file.parse().context("invalid WPS file id")?;
        ensure!(group > 0 && file >= 0, "invalid WPS folder selection");
        if !out.contains(&(group, file)) {
            out.push((group, file));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn changed_connection_policy_requires_new_session_and_does_not_reload_secrets() {
        let original=crate::Config::wps()
            .with_option("cookie","wps_sid=owned-policy-synthetic")
            .with_option("ignore_tls_certificate_errors","true")
            .with_option("drive_base","http://127.0.0.1:1")
            .with_option("account_base","http://127.0.0.1:1")
            .with_option("plus_base","http://127.0.0.1:1");
        let client=super::WpsClient::from_config_policy_with_login(
            &original,None,false,|_|panic!("must not resolve a seed"),
            |_,_|panic!("must not perform login")).unwrap();
        assert!(client.connection_security().ignore_tls_certificate_errors);
        client.require_connection_security_config(&original).unwrap();
        let changed=original.clone().with_option("ignore_tls_certificate_errors","false");
        let error=client.reload_transform_policy_with_resolver(
            &changed,|_,_|panic!("must not resolve transforms under a stale connection")).unwrap_err();
        assert!(error.to_string().contains("disconnect and reconnect"));
        assert!(client.check_bound_sync_session().is_err());
        assert!(client.strict_control_client().is_err());
        assert!(client.media_http_client().is_err());
        assert!(client.require_connection_security_config(&original).is_err());
        let reconnected=super::WpsClient::from_config_policy_with_login(
            &changed,None,false,|_|panic!("must not resolve a seed"),
            |_,_|panic!("must not perform login")).unwrap();
        assert!(!reconnected.connection_security().ignore_tls_certificate_errors);
        reconnected.require_connection_security_config(&changed).unwrap();
    }

    #[test]
    fn invalid_connection_option_fails_before_resolving_credentials() {
        let mut config=crate::Config::wps().with_option("follow_redirects","disabled");
        config.credentials.insert("cookie".into(),"OWNED_SYNTHETIC_UNUSED".into());
        let error=match super::WpsClient::from_config_with_secret_resolver(
            &config,None,|_,_|panic!("malformed policy must fail before secret resolution")) {
            Ok(_)=>panic!("malformed option accepted"),
            Err(error)=>error,
        };
        assert!(error.to_string().contains("follow_redirects"));
    }

    #[test]
    fn connection_policy_never_resolves_a_secret_reference_for_a_flag() {
        let mut config=crate::Config::wps().with_option("follow_redirects","true");
        config.credentials.insert("allow_credential_forwarding".into(),"OWNED_SYNTHETIC_UNUSED".into());
        let error=match super::WpsClient::from_config_with_secret_resolver(
            &config,None,|_,_|panic!("invalid policy namespace must fail before secret resolution")) {
            Ok(_)=>panic!("policy secret reference accepted"),
            Err(error)=>error,
        };
        assert!(error.to_string().contains("non-secret storage options"));
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("owned-config.json");
        std::fs::write(&path,serde_json::to_vec(&config).unwrap()).unwrap();
        assert!(crate::Config::read(&path).is_err());
    }

    #[test]
    fn automatic_syncer_holds_active_path_rules_before_state_or_request() {
        let legacy_cfg = crate::config::Config::wps().with_option("transform_compress", "gzip");
        let (legacy, policy) = super::resolve_transform_and_policy(&legacy_cfg).unwrap();
        assert!(legacy.is_some() && policy.is_none());
        let inactive = crate::config::Config::wps().with_option("transform_rules",
            r#"[{"kind":"file","path":"public.bin","patch":{"compress":"off"}}]"#);
        let (legacy, policy) = super::resolve_transform_and_policy(&inactive).unwrap();
        assert!(legacy.is_none() && policy.is_none());

        let config = crate::config::Config::wps().with_option("transform_rules",
            r#"[{"kind":"directory","path":"Vault","patch":{"compress":"gzip"}}]"#);
        let (transform, transform_policy) = super::resolve_transform_and_policy(&config).unwrap();
        assert!(transform.is_none() && transform_policy.is_some());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let cookie = "wps_sid=test-auto-policy-fixture";
        let client = super::WpsClient {
            connection_security:ConnectionSecurity::default(),
            connection_config_stale:AtomicBool::new(false),
            http: reqwest::Client::builder().no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never()).timeout(std::time::Duration::from_secs(2)).build().unwrap(),
            transfer_threads:std::sync::RwLock::new(Arc::new(|_| 1)),
            block_contention:Mutex::new(None),
            rejected_parallel_parts:AtomicU32::new(0),
            strict_control_http: std::sync::OnceLock::new(),
            media_http: std::sync::OnceLock::new(),
            #[cfg(feature="owned-wps-loopback-fixture")]
            owned_fixture_listener: None,
            drive_base:origin.clone(), account_base:origin.clone(), plus_base:origin,
            user_agent:super::DEFAULT_UA.into(), cookie:std::sync::Mutex::new(cookie.into()),
            source_hash:blake3::hash(cookie.as_bytes()).to_hex().to_string(), state_path:None,state_journal_local_proof:std::sync::OnceLock::new(),
            seed_only_ephemeral:false, enable_rapid_upload:false,
            seed_only_storage_hosts:Vec::new(), seed_only_provider_signed_storage:false,
            next_refresh:std::sync::Mutex::new(std::time::SystemTime::now()+std::time::Duration::from_secs(120)),
            retry_delay:std::sync::Mutex::new(super::DEFAULT_RETRY),
            refresh_lock: tokio::sync::Mutex::new(()), failures:std::sync::atomic::AtomicU32::new(0),
            nwafu:None, wps_email:None, transforms: std::sync::RwLock::new((transform, transform_policy)),
            just_logged_in:std::sync::atomic::AtomicBool::new(false),
            last_refresh_failed:std::sync::atomic::AtomicBool::new(false),
            refresh_serial:std::sync::atomic::AtomicU64::new(0),
            sync_account:std::sync::Mutex::new(None),
            sync_account_unverified:std::sync::atomic::AtomicBool::new(false),
        };
        // These exact object-level path APIs remain available. No transfer is
        // attempted because this test qualifies only automatic Syncer admission.
        assert!(client.resolve_transform_for_path("Vault/test.bin").unwrap().active());
        assert!(!client.resolve_transform_for_path("readme.bin").unwrap().active());
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("not-created-root");
        let state = temp.path().join("not-created-index");
        let error = crate::Syncer::open(&root, &state, std::sync::Arc::new(client),
            crate::SyncScope::folder(21, 99), crate::SyncOptions::default())
            .err().expect("unreachable listener must fail at list_spaces");
        assert!(!error.to_string().contains("verified remote codec provenance"));
        assert!(error.to_string().contains("list WPS spaces"), "unexpected error: {error:#}");
    }

    #[test]
    fn explicit_path_policy_refuses_pathless_and_preserves_legacy_defaults() {
        let config = crate::config::Config::wps().with_option("transform_compress", "gzip");
        let (legacy, policy) = super::resolve_transform_and_policy(&config).unwrap();
        assert!(policy.is_none());
        let old = legacy.as_ref().unwrap();
        assert!(std::ptr::eq(super::select_path_transform(Some(old), None, None).unwrap().unwrap(), old));
        let config = config.with_option("transform_rules",
            r#"[{"kind":"directory","path":"Vault","patch":{"compress":"zstd"}},{"kind":"file","path":"Vault/public.bin","patch":{"compress":"off"}}]"#);
        let (legacy, policy) = super::resolve_transform_and_policy(&config).unwrap();
        assert!(legacy.is_none());
        let policy = policy.as_ref().unwrap();
        assert!(super::select_path_transform(None, Some(policy), None).is_err());
        let one = super::select_path_transform(None, Some(policy), Some("vault/one.bin")).unwrap().unwrap();
        let two = super::select_path_transform(None, Some(policy), Some("Vault/two.bin")).unwrap().unwrap();
        assert!(std::ptr::eq(one, two));
        assert!(super::select_path_transform(None, Some(policy), Some("Vault/public.bin")).unwrap().is_none());
        assert!(super::select_path_transform(None, Some(policy), Some("VaultOther/public.bin")).unwrap().is_some());
        assert!(super::select_path_transform(None, Some(policy), Some("Vault/../public.bin")).is_err());
        // Exact client instance with inert synthetic credentials and an owned
        // nonblocking listener; all refused content operations must fail before
        // a request, staging, or any real account interaction.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let cookie = "wps_sid=test-policy-fixture";
        let (transform, transform_policy) = super::resolve_transform_and_policy(&config).unwrap();
        let client = super::WpsClient {
            connection_security:ConnectionSecurity::default(),
            connection_config_stale:AtomicBool::new(false),
            http: reqwest::Client::builder().no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never()).build().unwrap(),
            transfer_threads:std::sync::RwLock::new(Arc::new(|_| 1)),
            block_contention:Mutex::new(None),
            rejected_parallel_parts:AtomicU32::new(0),
            strict_control_http: std::sync::OnceLock::new(),
            media_http: std::sync::OnceLock::new(),
            #[cfg(feature="owned-wps-loopback-fixture")]
            owned_fixture_listener: None,
            drive_base:origin.clone(), account_base:origin.clone(), plus_base:origin,
            user_agent:super::DEFAULT_UA.into(), cookie:std::sync::Mutex::new(cookie.into()),
            source_hash:blake3::hash(cookie.as_bytes()).to_hex().to_string(), state_path:None,state_journal_local_proof:std::sync::OnceLock::new(),
            seed_only_ephemeral:false, enable_rapid_upload:false,
            seed_only_storage_hosts:Vec::new(), seed_only_provider_signed_storage:false,
            next_refresh:std::sync::Mutex::new(std::time::SystemTime::now()+std::time::Duration::from_secs(120)),
            retry_delay:std::sync::Mutex::new(super::DEFAULT_RETRY),
            refresh_lock: tokio::sync::Mutex::new(()), failures:std::sync::atomic::AtomicU32::new(0),
            nwafu:None, wps_email:None, transforms: std::sync::RwLock::new((transform, transform_policy)),
            just_logged_in:std::sync::atomic::AtomicBool::new(false),
            last_refresh_failed:std::sync::atomic::AtomicBool::new(false),
            refresh_serial:std::sync::atomic::AtomicU64::new(0),
            sync_account:std::sync::Mutex::new(None),
            sync_account_unverified:std::sync::atomic::AtomicBool::new(false),
        };
        assert!(client.transform_active());
        assert!(client.transform_active_for_path("Vault/private.bin"));
        assert!(!client.transform_active_for_path("Vault/public.bin"));
        assert!(client.select_transform_for_path(Some("Vault/public.bin")).unwrap().is_none());
        assert!(client.select_transform_for_path(Some("Vault/private.bin")).unwrap().is_some());
        assert!(client.select_transform_for_path(None).err().unwrap().to_string().contains("explicit workspace-relative"));
        assert!(!client.plain_block_recovery_enabled());
        assert!(!client.ordinary_commit_metadata_supported());
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("absent.bin");
        assert!(client.download_to(1, 1, root.path()).err().unwrap().to_string().contains("explicit workspace-relative"));
        assert!(client.download_to_for_path(1, 1, "Vault/../public.bin", root.path()).is_err());
        assert!(client.upload_file_with_stats(1, 1, "absent.bin", &source, None).err().unwrap().to_string().contains("explicit workspace-relative"));
        assert!(client.read_range(1, 1, 0, 1).unwrap_err().to_string().contains("explicit workspace-relative"));
        assert!(client.upload_file_for_path_with_stats(1, 1, "Vault/../absent.bin", "absent.bin", &source, None).is_err());
        assert!(root.path().read_dir().unwrap().next().is_none());
        assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn history_signed_transport_error_redacts_query_and_fragment_only()->Result<()>{
        use super::*;
        // reqwest's explicit HTTPS-only policy rejects this synthetic HTTP
        // URL before the connector/DNS/socket is used. Its blocking error
        // still carries the original query and fragment. No real URL,
        // account, saved session or credential is involved.
        let client=Client::builder().no_proxy().https_only(true)
            .redirect(reqwest::redirect::Policy::none()).retry(reqwest::retry::never())
            .timeout(Duration::from_secs(1)).build()?;
        let error=match client.get("http://fixture.invalid/history/exact?sig=synthetic-history-only#synthetic-fragment").send_io(){
            Err(e)=>e,Ok(_)=>panic!("HTTPS-only synthetic fixture accepted HTTP")
        };
        ensure!(error.is_builder()&&error.url().and_then(|u|u.query())==Some("sig=synthetic-history-only"),
            "fixture must exercise the actual reqwest error URL");
        assert!(error.to_string().contains("synthetic-history-only"));
        let status=error.status();let source=std::error::Error::source(&error).map(ToString::to_string);
        let error=history_signed_transport_error(error);
        assert!(error.is_builder());assert_eq!(error.status(),status);
        assert_eq!(std::error::Error::source(&error).map(ToString::to_string),source);
        let url=error.url().context("retained transport error URL")?;
        assert_eq!(url.as_str(),"http://fixture.invalid/history/exact");
        let rendered=error.to_string();assert!(rendered.contains("http://fixture.invalid/history/exact"));
        assert!(!rendered.contains("synthetic-history-only")&&!rendered.contains("synthetic-fragment"));
        assert!(url.query().is_none()&&url.fragment().is_none());
        Ok(())
    }

    #[test]
    fn scheduled_refresh_failure_publishes_backoff_before_serial_and_skips_waiters(){
        use super::*;
        use std::sync::mpsc;
        // No network, no account, no configured or ambient secret. The
        // production scheduling helper receives only injected completion
        // closures here. A request would be a fixture bug.
        let origin="http://127.0.0.1:1".to_owned();
        let client=WpsClient{
            connection_security:ConnectionSecurity::default(),
            connection_config_stale:AtomicBool::new(false),
            http:Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never()).timeout(Duration::from_secs(1)).build().unwrap(),
            transfer_threads:std::sync::RwLock::new(Arc::new(|_| 1)),
            block_contention:Mutex::new(None),
            rejected_parallel_parts:AtomicU32::new(0),
            strict_control_http:std::sync::OnceLock::new(),
            media_http:std::sync::OnceLock::new(),
            #[cfg(feature="owned-wps-loopback-fixture")]
            owned_fixture_listener:None,
            drive_base:origin.clone(),account_base:origin.clone(),plus_base:origin,
            user_agent:DEFAULT_UA.into(),cookie:Mutex::new(String::new()),source_hash:String::new(),state_path:None,state_journal_local_proof:std::sync::OnceLock::new(),
            seed_only_ephemeral:false,enable_rapid_upload:false,seed_only_storage_hosts:Vec::new(),
            seed_only_provider_signed_storage:false,
            next_refresh:Mutex::new(SystemTime::now()-Duration::from_secs(1)),
            retry_delay:Mutex::new(DEFAULT_RETRY),refresh_lock: tokio::sync::Mutex::new(()),failures:AtomicU32::new(0),
            nwafu:None,wps_email:None,transforms:std::sync::RwLock::new((None,None)),just_logged_in:AtomicBool::new(false),
            last_refresh_failed:AtomicBool::new(false),refresh_serial:AtomicU64::new(0),
            sync_account:Mutex::new(None),sync_account_unverified:AtomicBool::new(false),
        };
        let attempts=AtomicU32::new(0);
        let (entered_tx,entered_rx)=mpsc::channel();
        let (release_tx,release_rx)=mpsc::channel();
        let (waiter_tx,waiter_rx)=mpsc::channel();
        std::thread::scope(|scope|{
            let first_client=&client;let first_attempts=&attempts;
            let first=scope.spawn(move ||first_client.refresh_session_observed_inner(0,true,||{
                first_attempts.fetch_add(1,Ordering::AcqRel);
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                Err(anyhow!("synthetic scheduled renewal failure"))
            }));
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let waiter=scope.spawn(||{
                let observed=client.refresh_serial.load(Ordering::Acquire);
                assert_eq!(observed,0);
                waiter_tx.send(()).unwrap();
                client.refresh_session_observed_inner(observed,true,||{
                    attempts.fetch_add(1,Ordering::AcqRel);
                    panic!("old scheduled waiter must not execute")
                })
            });
            waiter_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            release_tx.send(()).unwrap();
            first.join().unwrap().unwrap();
            waiter.join().unwrap().unwrap();
        });
        assert_eq!(attempts.load(Ordering::Acquire),1);
        assert_eq!(client.refresh_serial.load(Ordering::Acquire),1);
        assert_eq!(client.failures.load(Ordering::Acquire),1);
        assert_eq!(*client.retry_delay.lock().unwrap(),DEFAULT_RETRY*2);
        let backoff=*client.next_refresh.lock().unwrap();
        assert!(backoff>SystemTime::now());
        // A caller that sees the new serial but has an old due observation
        // must recheck the now-current deadline inside the lock.
        client.refresh_session_observed_inner(1,true,||panic!("backoff not honored")).unwrap();
        let later=SystemTime::now()+Duration::from_secs(600);
        // Explicit manual renewal may still attempt immediately, and its
        // successful deadline must not be overwritten by stale scheduled work.
        client.refresh_session_observed_inner(1,false,||{
            attempts.fetch_add(1,Ordering::AcqRel);
            *client.next_refresh.lock().unwrap()=later;
            Ok(())
        }).unwrap();
        client.refresh_session_observed_inner(0,true,||panic!("old scheduled failure replay")).unwrap();
        client.refresh_session_observed_inner(2,true,||panic!("current successful deadline ignored")).unwrap();
        assert_eq!(*client.next_refresh.lock().unwrap(),later);
        assert_eq!(client.refresh_serial.load(Ordering::Acquire),2);
        assert_eq!(attempts.load(Ordering::Acquire),2);
    }

    #[test]
    fn recycle_wire_file_ids_refuse_cross_group_numeric_duplicates() {
        use super::recycle_request_file_ids;
        let (ids, allowed) = recycle_request_file_ids(&[(10, 42), (20, 43)]).unwrap();
        assert_eq!(ids, vec![42, 43]);
        assert_eq!(allowed.into_iter().collect::<Vec<_>>(), vec![42, 43]);
        let (ids, allowed) = recycle_request_file_ids(&[(10, 42)]).unwrap();
        assert_eq!(ids, vec![42]);
        assert_eq!(allowed.into_iter().collect::<Vec<_>>(), vec![42]);
        let error = recycle_request_file_ids(&[(10, 42), (20, 42)]).unwrap_err();
        assert!(error.to_string().contains("duplicate numeric file_id"));
    }
    // Explicit physical fixture: runner must qualify a fresh ordinary private
    // parent and use a sterile environment before selecting this ignored test.
    #[test]
    #[ignore = "requires explicitly admitted private test parent and loopback"]
    fn ordinary_history_refresh_owned_listener_preserves_exact_revision_and_no_failed_output() {
        use super::*;
        use std::net::{Ipv4Addr,TcpListener};
        use std::io::{Read,Write,ErrorKind};
        let parent=std::path::PathBuf::from(std::env::var_os("CS_SDK_HISTORY_FIXTURE_PARENT")
            .expect("explicit private fixture parent required"));
        assert!(parent.is_absolute() && parent.is_dir());
        assert_eq!(parent.canonicalize().unwrap(),parent);
        assert!(!std::fs::symlink_metadata(&parent).unwrap().file_type().is_symlink());
        let root=tempfile::Builder::new().prefix("history-refresh-").tempdir_in(&parent).unwrap();
        for success in [true,false] {
            let listener=TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let origin=format!("http://{}",listener.local_addr().unwrap());
            let cookie="wps_sid=synthetic-history-refresh";
            // Ordinary semantics are explicit, not achieved by weakening the
            // owned-fixture constructor or changing any production gate.
            // All fields are inert and local. No config/env/credential resolver.
            let client=WpsClient{
            connection_security:ConnectionSecurity::default(),
            connection_config_stale:AtomicBool::new(false),
                http:Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never()).connect_timeout(Duration::from_secs(2))
                    .timeout(Duration::from_secs(5)).build().unwrap(),
                transfer_threads:std::sync::RwLock::new(Arc::new(|_| 1)),
            block_contention:Mutex::new(None),
            rejected_parallel_parts:AtomicU32::new(0),
            strict_control_http:std::sync::OnceLock::new(),
                media_http:std::sync::OnceLock::new(),
                #[cfg(feature="owned-wps-loopback-fixture")]
                owned_fixture_listener:None,
                drive_base:origin.clone(),account_base:origin.clone(),plus_base:origin.clone(),
                user_agent:DEFAULT_UA.into(),cookie:Mutex::new(cookie.into()),
                source_hash:blake3::hash(cookie.as_bytes()).to_hex().to_string(),state_path:None,state_journal_local_proof:std::sync::OnceLock::new(),
                seed_only_ephemeral:false,enable_rapid_upload:false,seed_only_storage_hosts:Vec::new(),
                seed_only_provider_signed_storage:false,
                next_refresh:Mutex::new(SystemTime::now()+Duration::from_secs(120)),
                retry_delay:Mutex::new(DEFAULT_RETRY),refresh_lock: tokio::sync::Mutex::new(()),failures:AtomicU32::new(0),
                nwafu:None,wps_email:None,transforms:std::sync::RwLock::new((None,None)),just_logged_in:AtomicBool::new(false),
                last_refresh_failed:AtomicBool::new(false),refresh_serial:AtomicU64::new(0),
                sync_account:Mutex::new(None),sync_account_unverified:AtomicBool::new(false),
            };
            assert!(!client.is_owned_loopback_fixture());
            let output=root.path().join(if success {"success.txt"} else {"never.txt"});
            std::thread::scope(|scope| {
                // Sole listener owner is the bounded server thread. Once it
                // exits, any unexpected further request is refused promptly.
                let server=scope.spawn(move || {
                    let expected=if success {5}else{3};
                    let mut seen=0usize;
                    let deadline=Instant::now()+Duration::from_secs(15);
                    while seen<expected && Instant::now()<deadline {
                        let mut socket=match listener.accept(){
                            Ok((s,addr))=>{assert!(addr.ip().is_loopback());s},
                            Err(e) if e.kind()==ErrorKind::WouldBlock=>{
                                std::thread::sleep(Duration::from_millis(10));continue;
                            },
                            Err(e)=>panic!("fixture accept failed: {e}"),
                        };
                        // On Windows the accepted connection inherits the mode of the listener.
                        socket.set_nonblocking(false).unwrap();
                        socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                        socket.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
                        let mut request=Vec::new();let mut one=[0u8;1];
                        let header_deadline=(Instant::now()+Duration::from_secs(2)).min(deadline);
                        while !request.ends_with(b"\r\n\r\n") {
                            assert!(request.len()<8192,"fixture header limit");
                            let remaining=header_deadline.saturating_duration_since(Instant::now());
                            assert!(!remaining.is_zero(),"fixture absolute header deadline");
                            socket.set_read_timeout(Some(remaining)).unwrap();
                            socket.read_exact(&mut one).unwrap();request.push(one[0]);
                        }
                        let text=std::str::from_utf8(&request).unwrap();
                        let mut lines=text.lines();
                        let line=lines.next().unwrap();
                        let target=line.strip_prefix("GET ").unwrap().strip_suffix(" HTTP/1.1").unwrap();
                        let headers:Vec<_>=lines.filter_map(|s|s.split_once(':')).collect();
                        let cookies:Vec<_>=headers.iter().filter(|(k,_)|k.eq_ignore_ascii_case("cookie")).collect();
                        assert!(!headers.iter().any(|(k,_)|k.eq_ignore_ascii_case("authorization")||k.eq_ignore_ascii_case("proxy-authorization")));
                        let (status,body)=match seen {
                            0=>{
                                assert_eq!(target,"/api/v3/files/200/histories?groupid=100&offset=0&count=50");
                                assert_eq!(cookies.len(),1);assert_eq!(cookies[0].1.trim(),cookie);
                                ("200 OK",r#"{"result":"ok","histories":[{"id":77,"fileid":200,"groupid":100,"fname":"a.txt","fsize":5,"fver":2,"fsha":"AAF4C61DDCC5E8A2DABEDE0F3B482CD9AEA9434D"}]}"#.to_owned())
                            },
                            1|3=>{
                                assert_eq!(target,"/api/v3/files/200/histories/77/download?groupid=100");
                                assert_eq!(cookies.len(),1);assert_eq!(cookies[0].1.trim(),cookie);
                                let path=if seen==1{"/storage/first"}else{"/storage/fresh"};
                                ("200 OK",format!(r#"{{"result":"ok","fileinfo":{{"url":"{origin}{path}"}}}}"#))
                            },
                            2=>{
                                assert_eq!(target,"/storage/first");assert!(cookies.is_empty());
                                (if success{"403 Forbidden"}else{"404 Not Found"},"unavailable".to_owned())
                            },
                            4=>{
                                assert_eq!(target,"/storage/fresh");assert!(cookies.is_empty());
                                ("200 OK","hello".to_owned())
                            },
                            _=>unreachable!(),
                        };
                        write!(socket,"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
                        socket.flush().unwrap();seen+=1;
                    }
                    assert_eq!(seen,expected,"exact fixture request count");
                    // Any already queued extra request fails; subsequent ones
                    // fail connect once the sole listener drops on return.
                    assert!(matches!(listener.accept(),Err(e) if e.kind()==ErrorKind::WouldBlock));
                });
                let result=client.download_history_to(100,200,77,&output);
                server.join().unwrap();
                if success {
                    let entry=result.unwrap();
                    assert_eq!((entry.groupid,entry.fileid,entry.id,entry.fver),(100,200,77,2));
                    assert_eq!(std::fs::read(&output).unwrap(),b"hello");
                }else{
                    assert!(result.unwrap_err().to_string().contains("HTTP 404"));
                    assert!(matches!(std::fs::symlink_metadata(&output),Err(e) if e.kind()==ErrorKind::NotFound));
                }
            });
        }
    }

    #[test]
    fn history_retry_is_storage_status_only_and_exact_modes_never_repeat() {
        use reqwest::StatusCode;
        for (seed,owned,n) in [(false,false,3),(true,false,1),(false,true,1),(true,true,1)] {
            assert_eq!(super::WpsClient::history_response_attempts(seed,owned),n);
        }
        for status in [401,403,408,429,500,502,503,504] {
            assert!(super::WpsClient::history_refreshable_status(StatusCode::from_u16(status).unwrap()));
        }
        for status in [200,206,301,400,404,409,410,416,501] {
            assert!(!super::WpsClient::history_refreshable_status(StatusCode::from_u16(status).unwrap()));
        }
    }

    #[test]
    fn strict_download_length_decimal_and_duplicate_policy() {
        use reqwest::header::{HeaderMap,HeaderValue};
        let mut h=HeaderMap::new();
        assert_eq!(super::WpsClient::parse_single_content_length(&h,"fixture").unwrap(),None);
        for (raw,expected) in [("0",0),("0005",5),("18446744073709551615",u64::MAX)] {
            h.insert(super::CONTENT_LENGTH,HeaderValue::from_static(raw));
            assert_eq!(super::WpsClient::parse_single_content_length(&h,"fixture").unwrap(),Some(expected));
        }
        for raw in ["+5","-0","", "5, 5","x","18446744073709551616"] {
            h.insert(super::CONTENT_LENGTH,HeaderValue::from_static(raw));
            assert!(super::WpsClient::parse_single_content_length(&h,"fixture").is_err());
        }
        h.insert(super::CONTENT_LENGTH,HeaderValue::from_static("5"));
        h.append(super::CONTENT_LENGTH,HeaderValue::from_static("5"));
        assert!(super::WpsClient::parse_single_content_length(&h,"fixture").is_err());
        h.remove(super::CONTENT_LENGTH);
        assert_eq!(super::WpsClient::parse_single_content_length(&h,"fixture").unwrap(),None);
    }

    #[test]
    fn refreshed_download_resolution_preserves_initial_and_later_error_context() {
        let err=|| anyhow::anyhow!("synthetic resolution failure");
        let first=super::WpsClient::download_resolution_result::<()>(Err(err()),0,19,23).unwrap_err();
        assert_eq!(first.to_string(),"synthetic resolution failure");
        let later=super::WpsClient::download_resolution_result::<()>(Err(err()),1,19,23).unwrap_err();
        assert_eq!(later.to_string(),"download WPS file 19/23");
        assert_eq!(later.chain().nth(1).unwrap().to_string(),"synthetic resolution failure");
        assert_eq!(super::WpsClient::download_resolution_result(Ok(7),2,19,23).unwrap(),7);
    }

    #[test]
    fn ordinary_batch_text_aliases_accept_consistent_and_reject_contradiction() {
        use serde_json::json;
        for (operation,success,other) in [("move","moved","deleted"),("delete","deleted","moved")] {
            assert!(super::WpsClient::validate_batch_ack(&json!({}),operation,7).is_ok());
            assert!(super::WpsClient::validate_batch_ack(&json!({"fileinfo":[{"result":"ok","status":success,"state":"SUCCESS"}]}),operation,7).is_ok());
            assert!(super::WpsClient::validate_batch_ack(&json!({"fileinfo":[{"result":"ok","status":other}]}),operation,7).is_err());
            assert!(super::WpsClient::validate_batch_ack(&json!({"fileinfo":[{"result":"ok","state":"failed"}]}),operation,7).is_err());
        }
    }

    #[test]
    fn host_namespace_ack_rejects_duplicate_result_and_pending_envelope(){
        for body in [r#"{"result":"ok"}"#,r#"{"result":"ok","msg":"accepted","extra":{"value":1},"failed":[],"failed_count":0}"#]{
            assert!(super::WpsClient::validate_namespace_ack(body.as_bytes()).is_ok(),"{body}");
        }
        for body in [
            r#"{"result":"fileTaskDuplicated","result":"ok"}"#,
            r#"{"result":"ok","result":"ok"}"#,
            r#"{"result":"ok","failed":[1],"failed":[]}"#,
            r#"{"result":"ok","msg":null}"#,
            r#"{"result":"ok","msg":"a","msg":"b"}"#,
            r#"{"result":"ok","extra":1,"extra":2}"#,
            r#"{"result":"fileTaskDuplicated"}"#,
            r#"{"result":"ok","failed":null}"#,
            r#"{"result":"ok","failed_count":1}"#,
            r#"{}"#,r#"[]"#,
        ]{
            assert!(super::WpsClient::validate_namespace_ack(body.as_bytes()).is_err(),"{body}");
        }
    }

    #[test]
    fn host_rename_ack_accepts_live_updated_object_and_rejects_mismatch_or_error(){
        let gid=2438391622i64;
        let fid=606670291409i64;
        for body in [
            r#"{"result":"ok"}"#,
            r#"{"groupid":2438391622,"parentid":604986225696,"fname":"new.txt","id":606670291409,"deleted":false}"#,
            r#"{"groupid":2438391622,"fname":"new.txt","fileid":606670291409}"#,
        ]{
            assert!(super::WpsClient::validate_rename_ack(body.as_bytes(),gid,fid,"new.txt").is_ok(),"{body}");
        }
        for body in [
            r#"{"groupid":2438391622,"fname":"new.txt","id":999,"deleted":false}"#,
            r#"{"groupid":999,"fname":"new.txt","id":606670291409,"deleted":false}"#,
            r#"{"groupid":2438391622,"fname":"other.txt","id":606670291409,"deleted":false}"#,
            r#"{"groupid":2438391622,"fname":"new.txt","id":606670291409,"deleted":true}"#,
            r#"{"groupid":2438391622,"fname":"new.txt","fname":"new.txt","id":606670291409}"#,
            r#"{"result":"fileTaskDuplicated","groupid":2438391622,"fname":"new.txt","id":606670291409}"#,
            r#"{"groupid":2438391622,"fname":"new.txt","id":606670291409,"failed":[1]}"#,
            r#"{}"#,
        ]{
            assert!(super::WpsClient::validate_rename_ack(body.as_bytes(),gid,fid,"new.txt").is_err(),"{body}");
        }
    }

    #[cfg(feature="owned-wps-loopback-fixture")]
    #[test]
    fn owned_loopback_fixture_refresh_and_expiry_refuse_before_request(){
        let listener=std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let client=WpsClient::from_owned_loopback_fixture(&listener).unwrap();
        let fixed=client.cookie_header();
        let serial=client.refresh_serial.load(Ordering::Acquire);
        assert!(client.ensure_fresh().is_ok());
        assert!(client.refresh_session().is_err());
        assert!(client.refresh_session_observed(serial).is_err());
        assert!(client.refresh_session_locked().is_err());
        assert!(client.refresh_session_grant_locked().is_err());
        assert_eq!(client.cookie_header(),fixed);
        assert_eq!(client.refresh_serial.load(Ordering::Acquire),serial);
        *client.next_refresh.lock().unwrap()=SystemTime::now()-Duration::from_secs(1);
        assert!(client.ensure_fresh().is_err());
        assert!(client.ordinary_control_origin().is_err());
        let origin=format!("http://{}",listener.local_addr().unwrap());
        assert!(client.ordinary_storage_client(&format!("{origin}/blob/1")).is_err());
        assert!(client.request_json(Method::GET,&format!("{origin}/api/v3/islogin"),&[],None).is_err());
        assert!(client.authenticate().is_err());
        assert!(client.refresh_session().is_err());
        assert_eq!(client.cookie_header(),fixed);
        assert!(matches!(listener.accept(),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock));
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[test]
    fn owned_loopback_fixture_refuses_unowned_or_ambiguous_origin_without_request(){
        let listener=std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).unwrap();
        let second=std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).unwrap();
        let client=WpsClient::from_owned_loopback_fixture(&listener).unwrap();
        let port=listener.local_addr().unwrap().port();
        let other=second.local_addr().unwrap().port();
        assert!(client.state_path.is_none()&&client.nwafu.is_none()&&client.wps_email.is_none());
        assert_eq!(client.cookie_header(),"wps_sid=test; kso_sid=fixture-fixed; exp=60; nexp=60");
        assert_eq!(client.ordinary_control_origin().unwrap(),format!("http://127.0.0.1:{port}"));
        assert!(client.ordinary_storage_client(&format!("http://127.0.0.1:{port}/blob/1")).is_ok());
        for url in [
            format!("http://127.0.0.1:{other}/blob/1"),
            format!("http://127.1:{port}/blob/1"),
            format!("https://127.0.0.1:{port}/blob/1"),
            format!("http://fake@127.0.0.1:{port}/blob/1"),
            format!("http://127.0.0.1:{port}/blob/1#fragment"),
            format!("http://127.0.0.1:{port}/blob/1?unknown=x"),
            format!("http://127.0.0.1:{port}/unrelated"),
        ]{assert!(client.ordinary_storage_client(&url).is_err());}
        assert!(client.cloudpush_connector("tcp").is_err());
        // Retained cloned listener owns the address even after the caller
        // drops its handle; no I/O is sent during this qualification test.
        drop(listener);
        assert!(client.ordinary_storage_client(&format!("http://127.0.0.1:{port}/upload/item")).is_ok());
    }
    use super::*;

    #[test]
    fn private_provider_file_decoder_preserves_current_wire_validation(){
        for raw in [
            json!({}),json!({"id":42,"groupid":7,"parentid":0,"fver":3,"fname":"synthetic","fsize":7,"ftype":"file","ctime":1,"mtime":2,"fsha":"synthetic","deleted":false}),
            json!({"fileid":"42","groupid":"7","parentid":"0","fver":"3"}),
            // Numeric negatives deliberately differ: tested below.
            json!({"id":"-1"}),json!({"id":"01"}),json!({"id":null}),json!({"id":1.5}),
            json!({"id":42,"fileid":42}),json!({"fsize":"bad"}),json!({"fname":false}),json!(null)
        ]{
            let raw_is_null=raw.is_null();
            let old=serde_json::from_value::<WpsFile>(raw.clone());
            let new=decode_provider_file(raw);
            match (old,new){
                (Ok(a),Ok(b))=>assert_eq!(a,b),
                (Err(a),Err(b))=>{
                    assert_eq!(a.classify(),b.classify());
                    if raw_is_null {
                        // Serde reports the private struct name for null; compare the rejection class, not that diagnostic label.
                        assert!(a.is_data()&&b.is_data());
                        assert_eq!(a.to_string(),"invalid type: null, expected struct WpsFile");
                        assert_eq!(b.to_string(),"invalid type: null, expected struct ProviderWpsFile");
                    } else {
                        assert_eq!(a.to_string(),b.to_string());
                    }
                },
                _=>panic!("provider decoder changed acceptance"),
            }
        }
        let files=decode_provider_files(json!([{"id":"41"},{"id":42,"deleted":true}])).unwrap();
        assert_eq!(files.iter().map(|f|f.id).collect::<Vec<_>>(),vec![41,42]);
        assert!(decode_provider_files(json!([{"id":41},{"id":-42}])).is_err());
        assert!(decode_provider_files(json!(null)).is_err());
        // HEAD accepted signed numeric data in the public DTO; private wire
        // syntax must reject it even after eventual public compatibility work.
        for field in ["id","fileid","groupid","parentid","fver"]{
            let mut raw=serde_json::Map::new();raw.insert(field.into(),json!(-7));
            let raw=Value::Object(raw);
            let local:WpsFile=serde_json::from_value(raw.clone()).unwrap();
            assert!(local.id==-7||local.groupid==-7||local.parentid==-7||local.fver==-7);
            assert!(decode_provider_file(raw).is_err());
        }
    }

    #[test]
    fn public_signed_numeric_identity_roundtrip_and_network_input_rules(){
        let raw=json!({"fileid":i64::MIN,"groupid":-2,"parentid":-3,"fver":-4});
        let public:WpsFile=serde_json::from_value(raw).unwrap();
        assert_eq!((public.id,public.groupid,public.parentid,public.fver),(i64::MIN,-2,-3,-4));
        assert_eq!(serde_json::from_value::<WpsFile>(serde_json::to_value(&public).unwrap()).unwrap(),public);
        assert_eq!(serde_json::from_value::<WpsFile>(json!({})).unwrap(),WpsFile::default());
        assert_eq!(serde_json::from_value::<WpsFile>(json!({"id":"41"})).unwrap().id,41);
        assert!(decode_provider_file(json!({"id":-1})).is_err());
        assert!(require_group_parent(1,0).is_ok());
        let group_default=WpsFile{id:71,groupid:7,ftype:"folder".into(),..Default::default()};
        assert_eq!(folder_metadata_group(&group_default,0,71).unwrap(),7);
        assert!(require_group_file(1,1).is_ok());
        for (g,f) in [(-1,1),(1,-1),(0,1),(1,0)]{assert!(require_group_file(g,f).is_err());}
        for (g,p) in [(-1,0),(0,1),(1,-1)]{assert!(require_group_parent(g,p).is_err());}
        let known=WpsFile{id:7,fver:0,..Default::default()};
        assert!(require_upload_identity(1,0,Some(&known)).is_ok());
        assert!(require_upload_identity(1,0,Some(&public)).is_err());
        for bad in [
            WpsFile{id:-1,..known.clone()},WpsFile{groupid:-1,..known.clone()},
            WpsFile{parentid:-1,..known.clone()},WpsFile{fver:-1,..known.clone()},
        ]{assert!(require_upload_identity(1,0,Some(&bad)).is_err());}
    }

    #[cfg(feature="owned-wps-loopback-fixture")]
    #[test]
    fn owned_loopback_negative_identity_rejects_before_any_request(){
        let listener=std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let client=WpsClient::from_owned_loopback_fixture(&listener).unwrap();
        let scope="WPS network group/parent identity unavailable";
        let object="WPS network group/file identity unavailable";
        let negative:WpsFile=serde_json::from_value(json!({"id":-9,"fver":-1})).unwrap();
        let check=|got:anyhow::Error,expected:&str|assert_eq!(got.to_string(),expected);
        check(client.list_children(-1,0).unwrap_err(),scope);
        check(client.list_children(1,-1).unwrap_err(),scope);
        assert_eq!(client.metadata(-1).unwrap_err().downcast_ref::<FolderResolutionError>(),Some(&FolderResolutionError::InvalidIdentity));
        assert_eq!(client.resolve_folder(-1,1).unwrap_err().downcast_ref::<FolderResolutionError>(),Some(&FolderResolutionError::DifferentGroup));
        check(client.get_download_url(1,-1).unwrap_err(),object);
        check(client.download_to(-1,1,Path::new("not-opened-by-identity-guard")).unwrap_err(),object);
        check(client.read_range(1,-1,0,1).unwrap_err(),object);
        assert!(client.read_range(1,-1,0,0).unwrap().is_empty()); // local no-I/O legacy zero length
        check(client.create_folder(1,-1,"synthetic").unwrap_err(),scope);
        check(client.history_download_info(-1,1,1).unwrap_err(),object);
        check(client.history_download_info(1,1,0).unwrap_err(),"history id 0 refers to the current version, not a stored historical revision");
        check(client.recover_history(1,1,0).unwrap_err(),"history id 0 refers to the current version");
        check(client.recover_history(1,-1,1).unwrap_err(),object);
        check(client.rename(1,-1,"synthetic").unwrap_err(),object);
        check(client.move_node(1,1,1,-1).unwrap_err(),scope);
        check(client.delete_node(1,-1).unwrap_err(),object);
        check(client.upload_bytes(1,-1,"synthetic",&[]).unwrap_err(),scope);
        check(client.upload_file(1,0,"synthetic",Path::new("not-opened-by-identity-guard"),Some(&negative)).unwrap_err(),
            "WPS network update identity unavailable");
        let bad_version=WpsFile{id:7,fver:-1,..Default::default()};
        check(client.upload_file(1,0,"synthetic",Path::new("not-opened-by-identity-guard"),Some(&bad_version)).unwrap_err(),
            "WPS network update identity unavailable");
        assert!(matches!(listener.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
        // Separate fresh own listener: valid root sentinels actually dispatch.
        // No real account, or assertion of real-provider create semantics.
        owned_loopback_positive_root_sentinels_dispatch();
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    fn owned_loopback_positive_root_sentinels_dispatch(){
        use std::io::{Read,Write};
        use std::time::{Duration,Instant};
        let listener=std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let server=listener.try_clone().unwrap();
        let client=WpsClient::from_owned_loopback_fixture(&listener).unwrap();
        let worker=std::thread::spawn(move||->std::io::Result<usize>{
            let deadline=Instant::now()+Duration::from_secs(15);
            for index in 0..3{
                let mut socket=loop{
                    match server.accept(){
                        Ok((s,peer))=>{assert!(peer.ip().is_loopback());break s;}
                        Err(e) if e.kind()==std::io::ErrorKind::WouldBlock&&Instant::now()<deadline=>{
                           std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(e)=>return Err(e)
                    }
                };
                socket.set_nonblocking(false)?;
                socket.set_read_timeout(Some(Duration::from_secs(2)))?;
                socket.set_write_timeout(Some(Duration::from_secs(2)))?;
                let mut header=Vec::new();let mut byte=[0u8;1];
                while !header.ends_with(b"\r\n\r\n"){
                    if header.len()>=8192{return Err(std::io::Error::other("fixture header limit"))}
                    socket.read_exact(&mut byte)?;header.push(byte[0]);
                }
                let text=std::str::from_utf8(&header).map_err(std::io::Error::other)?;
                let mut lines=text.split("\r\n");
                let first=lines.next().unwrap_or("");
                let mut length=0usize;let mut seen_length=false;
                for line in lines{
                    if let Some((key,value))=line.split_once(':'){
                        if key.eq_ignore_ascii_case("content-length"){
                            assert!(!seen_length);seen_length=true;length=value.trim().parse().map_err(std::io::Error::other)?;
                        }
                        assert!(!key.eq_ignore_ascii_case("transfer-encoding"));
                    }
                }
                if length>1024{return Err(std::io::Error::other("fixture body limit"))}
                let mut body=vec![0u8;length];socket.read_exact(&mut body)?;
                let response=match index{
                    0=>{
                        assert_eq!(first,"GET /api/v5/files/71/metadata?include=group HTTP/1.1");
                        assert!(body.is_empty());
                        json!({"result":"ok","fileinfo":{"id":71,"groupid":7,"parentid":0,"fname":"synthetic","ftype":"folder","deleted":false}})
                    }
                    1=>{
                        assert_eq!(first,"GET /api/v5/groups/7/files?parentid=0&offset=0&count=200 HTTP/1.1");
                        assert!(body.is_empty());
                        json!({"result":"ok","files":[{"id":71,"groupid":7,"parentid":0,"fname":"synthetic","ftype":"folder","fver":0,"deleted":false}],"next_offset":-1})
                    }
                    _=>{
                        assert_eq!(first,"POST /api/v5/files/folder HTTP/1.1");
                        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(),json!({"groupid":7,"parentid":0,"name":"synthetic-new","retrieve_existent":true}));
                        json!({"result":"ok","fileinfo":{"id":72,"groupid":7,"parentid":0,"fname":"synthetic-new","ftype":"folder","deleted":false}})
                    }
                };
                let bytes=serde_json::to_vec(&response).unwrap();
                write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",bytes.len())?;
                socket.write_all(&bytes)?;socket.flush()?;
            }
            Ok(3)
        });
        let resolved=client.resolve_folder(0,71).unwrap();
        assert_eq!((resolved.group_id,resolved.root_folder_id),(7,71));
        let files=client.list_children(7,0).unwrap();
        assert_eq!((files.len(),files[0].id,files[0].parentid),(1,71,0));
        let created=client.create_folder(7,0,"synthetic-new").unwrap();
        assert_eq!((created.id,created.groupid,created.parentid),(72,7,0));
        assert_eq!(worker.join().unwrap().unwrap(),3);
        assert!(matches!(listener.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
    }

    #[test]
    fn metadata_aliases_preserve_exact_folder_identity() {
        let old: WpsFile = serde_json::from_value(json!({"fileid":42,"filetype":"folder"})).unwrap();
        assert!(!old.is_folder());
        for type_key in ["ftype", "filetype", "type", "Type"] {
            let mut record = json!({"FileId":"42","GroupId":7,"ParentId":9,"Name":"Synthetic folder"});
            record[type_key] = json!("Folder");
            for payload in [record.clone(), json!({"fileinfo":record.clone()}), json!({"data":{"fileinfo":record.clone()}})] {
                let (file, parent_known) = decode_wps_metadata(payload, 42).unwrap();
                assert!(parent_known && file.is_folder());
                let space = folder_from_metadata(file, 7, 42, None).unwrap();
                assert_eq!((space.group_id, space.root_folder_id, space.name.as_str()), (7,42,"Synthetic folder"));
            }
        }
        for payload in [
            json!({"id":43,"ftype":"folder"}),
            json!({"id":42,"FileId":43,"ftype":"folder"}),
            json!({"id":42,"groupid":7,"GroupId":8,"ftype":"folder"}),
            json!({"id":42,"ftype":"file","Type":"folder"}),
            json!({"fileinfo":{"id":42,"ftype":"folder"},"data":{"id":42,"ftype":"file"}}),
        ] {
            assert!(decode_wps_metadata(payload, 42).is_err());
        }
    }

    #[test]
    fn metadata_type_diagnostics_only_and_unknown_still_rejects() {
        for (kind,category) in [
            ("file",FolderMetadataType::File),
            ("shortcut",FolderMetadataType::Shortcut),
            ("sharefile",FolderMetadataType::OtherNonempty),
            ("synthetic-private-type",FolderMetadataType::OtherNonempty),
        ] {
            let (file,_)=decode_wps_metadata(json!({"id":42,"groupid":7,"parentid":9,"ftype":kind}),42).unwrap();
            let error=folder_from_metadata(file,7,42,None).unwrap_err();
            assert_eq!(error.downcast_ref::<FolderResolutionError>(),Some(&FolderResolutionError::NotFolder));
            assert_eq!(error.downcast_ref::<FolderMetadataType>(),Some(&category));
            assert!(!format!("{error:#}").contains("synthetic-private-type"));
        }
        let e=decode_wps_metadata(json!({"id":42,"ftype":"file","type":"folder"}),42).unwrap_err();
        assert_eq!(e.downcast_ref::<FolderMetadataType>(),Some(&FolderMetadataType::AliasConflict));
        let (missing,_)=decode_wps_metadata(json!({"id":42,"groupid":7,"parentid":9}),42).unwrap();
        let e=folder_from_metadata(missing.clone(),7,42,None).unwrap_err();
        assert_eq!(e.downcast_ref::<FolderMetadataType>(),Some(&FolderMetadataType::Missing));
        let listed=WpsFile{id:42,groupid:7,parentid:9,fname:"Shared".into(),ftype:"folder".into(),..Default::default()};
        assert!(folder_from_metadata(missing,7,42,Some(listed.clone())).is_ok());
        let (sharefolder,_)=decode_wps_metadata(json!({"id":42,"groupid":7,"parentid":9,"fname":"Shared","ftype":"sharefolder"}),42).unwrap();
        let unconfirmed=folder_from_metadata(sharefolder.clone(),7,42,None).unwrap_err();
        assert_eq!(unconfirmed.downcast_ref::<FolderResolutionError>(),Some(&FolderResolutionError::TypeUnconfirmed));
        assert_eq!(unconfirmed.downcast_ref::<FolderMetadataType>(),Some(&FolderMetadataType::OtherNonempty));
        let contradicted=folder_from_metadata(sharefolder.clone(),7,42,Some(WpsFile{ftype:"file".into(),..listed.clone()})).unwrap_err();
        assert_eq!(contradicted.downcast_ref::<FolderResolutionError>(),Some(&FolderResolutionError::TypeUnconfirmed));
        assert_eq!(contradicted.downcast_ref::<FolderMetadataType>(),Some(&FolderMetadataType::OtherNonempty));
        let renamed=folder_from_metadata(sharefolder.clone(),7,42,Some(WpsFile{fname:"Different".into(),..listed.clone()})).unwrap_err();
        assert_eq!(renamed.downcast_ref::<FolderResolutionError>(),Some(&FolderResolutionError::TypeUnconfirmed));
        let verified=folder_from_metadata(sharefolder,7,42,Some(listed)).unwrap();
        assert_eq!((verified.group_id,verified.root_folder_id,verified.name.as_str()),(7,42,"Shared"));
        // Legacy missing-type metadata may carry a stale display name. The
        // explicitly selected parent listing remains the authority by ID.
        let (missing_named,_)=decode_wps_metadata(json!({"id":42,"groupid":7,"parentid":9,"fname":"Old Name"}),42).unwrap();
        let current=WpsFile{id:42,groupid:7,parentid:9,fname:"Current Name".into(),ftype:"folder".into(),..Default::default()};
        assert_eq!(folder_from_metadata(missing_named,7,42,Some(current)).unwrap().name,"Current Name");
        let (folder,_)=decode_wps_metadata(json!({"id":42,"groupid":7,"ftype":"folder"}),42).unwrap();
        assert!(folder_from_metadata(folder,7,42,None).is_ok());
    }

    #[test]
    fn metadata_missing_type_requires_matching_parent_folder() {
        let (file, parent_known) = decode_wps_metadata(json!({"id":42,"groupid":7,"parentid":9}), 42).unwrap();
        assert!(parent_known && file.ftype.is_empty());
        let matching = WpsFile { id:42, groupid:7, parentid:9, ftype:"folder".into(), ..Default::default() };
        assert!(folder_from_metadata(file.clone(), 7, 42, Some(matching.clone())).is_ok());
        assert!(folder_from_metadata(file.clone(), 8, 42, Some(matching.clone())).is_err());
        assert!(folder_from_metadata(file.clone(), 7, 42, None).is_err());
        for candidate in [
            WpsFile { id:43, ..matching.clone() },
            WpsFile { groupid:8, ..matching.clone() },
            WpsFile { parentid:0, ..matching.clone() },
            WpsFile { ftype:"file".into(), ..matching.clone() },
            WpsFile { deleted:true, ..matching.clone() },
        ] {
            assert!(folder_from_metadata(file.clone(), 7, 42, Some(candidate)).is_err());
        }
        let explicit = WpsFile { ftype:"file".into(), ..file.clone() };
        let error=folder_from_metadata(explicit,7,42,Some(matching.clone())).unwrap_err();
        assert_eq!(error.downcast_ref::<FolderResolutionError>(),Some(&FolderResolutionError::NotFolder));
        let error=folder_from_metadata(file.clone(),8,42,Some(matching.clone())).unwrap_err();
        assert_eq!(error.downcast_ref::<FolderResolutionError>(),Some(&FolderResolutionError::DifferentGroup));
        let deleted = WpsFile { deleted:true, ..file };
        assert!(folder_from_metadata(deleted, 7, 42, Some(matching)).is_err());
        assert!(!decode_wps_metadata(json!({"id":42,"groupid":7}), 42).unwrap().1);
    }

    #[test]
    fn wps_placeholder_hash_is_deterministic_and_revision_bound() {
        let identity = WpsIdentity::new("Team/report.bin", 11, 22, 3, 128, 1_700_000_000, "aabbcc");
        identity.validate().unwrap();
        assert!(crate::model::valid_hash(&identity.hash()));
        assert_eq!(identity.hash(), WpsIdentity::synthetic_hash(11, 22, 3, 128, "aabbcc"));
        assert_eq!(identity.entry().hash, identity.hash());
        assert_eq!(identity.entry().size, 128);
        assert_eq!(identity.entry().modified, 1_700_000_000_000_000_000);
        assert_eq!(identity.entry().kind, "file");
        // Every revision field contributes to the synthetic digest.
        for other in [
            WpsIdentity::new("Team/report.bin", 12, 22, 3, 128, 1_700_000_000, "aabbcc"),
            WpsIdentity::new("Team/report.bin", 11, 23, 3, 128, 1_700_000_000, "aabbcc"),
            WpsIdentity::new("Team/report.bin", 11, 22, 4, 128, 1_700_000_000, "aabbcc"),
            WpsIdentity::new("Team/report.bin", 11, 22, 3, 129, 1_700_000_000, "aabbcc"),
            WpsIdentity::new("Team/report.bin", 11, 22, 3, 128, 1_700_000_000, "aabbcd"),
        ] {
            assert_ne!(identity.hash(), other.hash());
        }
        // A rename/move changes the identity document but not its content hash.
        let moved = WpsIdentity::new("Archive/report.bin", 11, 22, 3, 128, 1_700_000_001, "aabbcc");
        assert_ne!(identity, moved);
        assert_eq!(identity.hash(), moved.hash());
        assert!(identity.same_version(&moved));
        assert!(identity.validate().is_ok());
        assert!(WpsIdentity { path: "../escape".into(), ..identity.clone() }.validate().is_err());
        assert!(WpsIdentity { provider: "CloudSync.Native".into(), ..identity.clone() }.validate().is_err());
        assert!(WpsIdentity { size: u64::MAX, ..identity }.validate().is_err());
        assert!(WpsIdentity::parsed(b"{}").is_err());
    }

    #[test]
    fn hydration_range_reports_only_requested_bytes_and_rejects_short_bodies() {
        let mut bytes=[0u8;4];
        let mut visits=Vec::new();
        // A 200 that ignores Range includes both an unrelated prefix and suffix.
        read_response_at(&b"skipDATAend"[..],4,&mut bytes,Some(11),&mut |n|visits.push(n)).unwrap();
        assert_eq!(&bytes,b"DATA");
        assert_eq!(visits,[4]);
        visits.clear();
        let mut short=(&b"DA"[..]).chain(&b"T"[..]);
        assert!(read_response_exact(&mut short,&mut bytes,&mut |n|visits.push(n)).is_err());
        assert_eq!(visits,[2,3]);
        visits.clear();
        assert!(read_response_at(&b"ski"[..],4,&mut bytes,Some(11),&mut |n|visits.push(n)).is_err());
        assert!(visits.is_empty());
    }

    #[test]
    fn content_range_parser_accepts_bounded_and_open_ranges() {
        assert_eq!(parse_content_range("bytes 0-99/1000").unwrap(), (0, 99, Some(1000)));
        assert_eq!(parse_content_range("bytes 100-299/*").unwrap(), (100, 299, None));
        assert!(parse_content_range("items 0-1/2").is_err());
        assert!(parse_content_range("bytes 9-3/10").is_err());
        assert!(parse_content_range("bytes 0-9").is_err());
    }

    #[test]
    fn nwafu_credentials_resolution_requires_all_three_fields() {
        let partial = crate::Config::wps().with_option("nwafu_username", "student");
        assert!(resolve_nwafu(&partial).unwrap_err().to_string().contains("nwafu_password"));
        let complete = crate::Config::wps()
            .with_option("nwafu_username", "student")
            .with_option("nwafu_password", "pw")
            .with_option("nwafu_totp_secret", "BASE32SECRET");
        let request = resolve_nwafu(&complete).unwrap().unwrap();
        assert_eq!(request.username, "student");
        assert!(!request.redacted().contains("pw"));
        assert!(resolve_nwafu(&crate::Config::wps()).unwrap().is_none());
    }

    #[test]
    fn upload_ticket_accepts_one_existing_address_field_and_rejects_ambiguity(){
        for key in ["url","upload_url"]{
            let mut raw=serde_json::Map::new();
            raw.insert(key.into(),json!("synthetic-address"));
            let ticket:UploadTicket=serde_json::from_value(Value::Object(raw)).unwrap();
            assert_eq!(ticket.url,"synthetic-address");
        }
        for raw in [
            json!({"url":"one","upload_url":"two"}),
            json!({"url":"same","upload_url":"same"}),
            json!({"url":null}),
            json!({"upload_url":42}),
            json!({"upload_url":{"url":"nested"}}),
        ]{assert!(serde_json::from_value::<UploadTicket>(raw).is_err());}
        // No third spelling gains meaning. Missing address is still empty
        // and refused by the existing create_upload policy before any use.
        let missing:UploadTicket=serde_json::from_value(json!({"address":"other"})).unwrap();
        assert!(missing.url.is_empty());
    }
    #[test]
    fn seed_only_commit_request_and_success_identity_failures_are_distinct(){
        let err=seed_only_dynamic_commit_result(Err(anyhow!("synthetic private-shaped error"))).unwrap_err();
        assert_eq!(err.downcast_ref::<SeedOnlyStorageFault>(),Some(&SeedOnlyStorageFault::CommitRequestUnverified));
        assert_eq!(err.to_string(),"commit-request-unverified");
        for raw in [
            json!({}),json!({"fileinfo":null}),json!({"fileinfo":"invalid"}),
            json!({"fileinfo":{"id":0,"fver":3}}),json!({"fileinfo":{"id":71}}),
            json!({"fileinfo":{"id":71,"fileid":72,"fver":3}}),
            json!({"id":71,"fver":3}),
        ]{
            let err=seed_only_dynamic_commit_result(Ok(raw)).unwrap_err();
            assert_eq!(err.downcast_ref::<SeedOnlyStorageFault>(),Some(&SeedOnlyStorageFault::CommitResponseIdentityUnverified));
            assert_eq!(err.to_string(),"commit-response-identity-unverified");
        }
        for raw in [json!({"fileinfo":{"id":71,"fver":3}}),json!({"fileinfo":{"fileid":71,"fver":3}})]{
            let (f,hint)=seed_only_dynamic_commit_result(Ok(raw)).unwrap();
            assert_eq!((f.id,f.fver),(71,3));assert_eq!((hint.file_id,hint.version),(71,3));assert!(hint.size.is_none());
        }
    }
    #[test]
    fn documented_v5_commit_wrappers_decimal_identity_and_presence_are_exact(){
        for raw in [
            json!({"result":{"fileinfo":{"fileid":"71","fver":"3","groupid":"7","parentid":"8","fname":"synthetic","fsha":"synthetic-sha"}}}),
            json!({"fileinfo":{"id":71,"fver":3,"groupid":7,"parentid":8,"fname":"synthetic","fsha":"synthetic-sha"}}),
        ]{
            let (file,hint)=seed_only_dynamic_commit_result(Ok(raw)).unwrap();
            assert_eq!((file.id,file.fver),(71,3));
            assert_eq!((hint.group_id,hint.parent_id,hint.name.as_deref(),hint.size),(Some(7),Some(8),Some("synthetic"),None));
            assert_eq!(hint.sha1.as_deref(),Some("synthetic-sha"));
        }
        let (_,hint)=seed_only_dynamic_commit_result(Ok(json!({"result":{"fileinfo":{"fileid":"71","fver":"3","fsize":96256}}}))).unwrap();
        assert_eq!(hint.size,Some(96256));assert_eq!(hint.group_id,None);assert_eq!(hint.parent_id,None);assert_eq!(hint.name,None);
        for raw in [
            json!({"fileinfo":{"id":71,"fver":3},"result":{"fileinfo":{"fileid":"71","fver":"3"}}}),
            json!({"fileinfo":null,"result":{"fileinfo":{"fileid":"71","fver":"3"}}}),
            json!({"result":{"fileinfo":{"id":71,"fileid":"71","fver":"3"}}}),
            json!({"result":{"fileinfo":{"fileid":"071","fver":"3"}}}),
            json!({"result":{"fileinfo":{"fileid":"9223372036854775808","fver":"3"}}}),
            json!({"result":{"fileinfo":{"fileid":"71","fver":"0"}}}),
            json!({"result":{"fileinfo":{"fileid":"71","fver":"+3"}}}),
            json!({"result":{"fileinfo":{"fileid":"71","fver":"3","groupid":-7}}}),
            json!({"result":{"fileinfo":{"fileid":"71","fver":"3","fsize":-1}}}),
        ]{
            assert_eq!(seed_only_dynamic_commit_result(Ok(raw)).unwrap_err().downcast_ref::<SeedOnlyStorageFault>(),Some(&SeedOnlyStorageFault::CommitResponseIdentityUnverified));
        }
    }
    #[test]
    fn legacy_rapid_block_direct_commit_identity_is_preserved_without_ambiguity(){
        // Pure response fixtures for original HEAD's direct id route and the
        // documented wrappers. No request, submission, listing or replay.
        for raw in [
            json!({"id":71,"fver":3,"groupid":7,"parentid":8,"fname":"synthetic","fsize":4}),
            json!({"fileinfo":null,"id":"71","fver":"3"}),
            json!({"fileinfo":{"id":71,"fver":3}}),
            json!({"result":{"fileinfo":{"fileid":"71","fver":"3"}}}),
        ]{
            let (file,hint)=ordinary_rapid_block_commit_result(&raw).unwrap().unwrap();
            assert_eq!((file.id,file.fver),(71,3));assert_eq!((hint.file_id,hint.version),(71,3));
            if raw.get("fsize").is_some(){assert_eq!(hint.size,Some(4));assert_eq!(hint.group_id,Some(7));}
            else{assert_eq!(hint.size,None);assert_eq!(hint.group_id,None);}
        }
        for raw in [
            json!({"id":71,"fver":3,"fileinfo":{"id":72,"fver":4}}),
            json!({"id":71,"fver":3,"result":{"fileinfo":{"id":71,"fver":3}}}),
            json!({"id":71,"fver":3,"result":{"fileinfo":null}}),
            json!({"id":71,"fileid":"71","fver":3}),
            json!({"id":null,"fver":3}),
            json!({"id":0,"fver":3}),
            json!({"id":71,"fver":0}),
            json!({"id":71}),
            json!({"id":"071","fver":"3"}),
        ]{assert!(ordinary_rapid_block_commit_result(&raw).is_err());}
        assert!(ordinary_rapid_block_commit_result(&json!({"result":"ok"})).unwrap().is_none());
        assert!(ordinary_rapid_block_commit_result(&json!({"fileid":"71","fver":"3"})).unwrap().is_none());
        // Dedicated provider-signed testing never inherits the direct shape.
        assert_eq!(seed_only_dynamic_commit_result(Ok(json!({"id":71,"fver":3}))).unwrap_err().downcast_ref::<SeedOnlyStorageFault>(),Some(&SeedOnlyStorageFault::CommitResponseIdentityUnverified));
    }
    #[test]
    fn download_local_write_failures_are_terminal_but_read_failures_keep_retry_category(){
        struct FailingWriter { written: usize, fail_after: usize }
        impl std::io::Write for FailingWriter {
            fn write(&mut self,buf:&[u8])->std::io::Result<usize>{
                let n=buf.len().min(self.fail_after-self.written);
                if n==0{return Err(std::io::Error::other("injected local write failure"));}
                self.written+=n;Ok(n)
            }
            fn flush(&mut self)->std::io::Result<()>{Ok(())}
        }
        for fail_after in [0,3] {
            let mut writer=FailingWriter{written:0,fail_after};
            let error=write_download_chunk(&mut writer,b"abcdef").unwrap_err();
            assert_eq!(writer.written,fail_after);
            let terminal=ordinary_download_retry_error(error).unwrap_err();
            assert!(terminal.is::<LocalDownloadWriteFailure>());
            assert_eq!(terminal.to_string(),"write WPS download staging file failed");
            assert_eq!(terminal.downcast_ref::<std::io::Error>().unwrap().to_string(),"injected local write failure");
            // The common terminal return adds the existing group/file context.
            let (group_id,file_id)=(19,23);
            let scoped=Err::<(),_>(terminal).with_context(|| format!("download WPS file {group_id}/{file_id}")).unwrap_err();
            assert_eq!(scoped.to_string(),"download WPS file 19/23");
            assert_eq!(scoped.chain().nth(1).unwrap().to_string(),"write WPS download staging file failed");
            assert_eq!(scoped.downcast_ref::<std::io::Error>().unwrap().to_string(),"injected local write failure");
        }
        let mut output=Vec::new();
        write_download_chunk(&mut output,b"abcdef").unwrap();
        assert_eq!(output,b"abcdef");
        let network=ordinary_download_retry_error(std::io::Error::other("injected read failure").into()).unwrap();
        assert!(!network.is::<LocalDownloadWriteFailure>());
        assert_eq!(network.to_string(),"WPS download was truncated or interrupted");
        assert_eq!(network.downcast_ref::<std::io::Error>().unwrap().to_string(),"injected read failure");
    }
    #[test]
    fn download_scratch_known_small_length_is_bounded_without_changing_exact_eof_errors(){
        const M:usize=1024*1024;
        assert_eq!(download_scratch_len(None),M);
        for (size,want) in [(0,8192),(1,8192),(18,8192),(8191,8192),(8192,8193),(65537,65538),
            (M as u64-1,M),(M as u64,M),(u64::MAX,M)] {
            assert_eq!(download_scratch_len(Some(size)),want);
        }
        for size in [0usize,3,8192,65537] {
            let bytes:Vec<u8>=(0..size).map(|i|((i*31+i/251)%256) as u8).collect();
            let sha1=hex(&protocol_digest::Sha1::digest(&bytes));
            let expected_blake3=blake3::hash(&bytes).to_hex().to_string();
            let deadline=Instant::now()+Duration::from_secs(30);
            let mut output=Vec::new();
            let got=read_commit_exact_bytes(&bytes[..],&mut output,size as u64,&sha1,&expected_blake3,deadline).unwrap();
            assert_eq!(output,bytes);
            assert_eq!(got,(expected_blake3.clone(),sha1.clone()));
            let mut extra=bytes.clone();extra.push(0x5a);output.clear();
            let error=read_commit_exact_bytes(&extra[..],&mut output,size as u64,&sha1,&expected_blake3,deadline).unwrap_err();
            assert_eq!(error.to_string(),"WPS readback exceeds exact size");
            assert!(output.len()<=size);
            if size>0 {
                output.clear();
                let error=read_commit_exact_bytes(&bytes[..size-1],&mut output,size as u64,&sha1,&expected_blake3,deadline).unwrap_err();
                assert_eq!(error.to_string(),"WPS readback exact content differs");
                assert!(output.len()<size);
            }
            output.clear();
            let error=read_commit_exact_bytes(&bytes[..],&mut output,size as u64,&sha1,&"0".repeat(64),deadline).unwrap_err();
            assert_eq!(error.to_string(),"WPS readback exact content differs");
        }
    }
    #[test]
    fn single_delete_ack_requires_exact_success_and_no_conflicting_item(){
        assert!(WpsClient::validate_single_delete_ack(&json!({"result":"ok"}),71).is_ok());
        assert!(WpsClient::validate_single_delete_ack(&json!({"result":"ok","fileinfo":{"id":71,"success":true,"code":0}}),71).is_ok());
        for value in [json!({}),json!({"result":"ok","failed":[71]}),json!({"result":"ok","failed_count":-1}),
            json!({"result":"ok","fileinfo":{"id":72}}),json!({"result":"ok","fileinfo":{"id":71,"success":"true"}}),
            json!({"result":"ok","fileinfo":[{"id":71},{"id":71}]}),json!({"result":"ok","fileinfo":{"id":71,"status":"failed"}})] {
            assert!(WpsClient::validate_single_delete_ack(&value,71).is_err());
        }
        // Ordinary historical parser remains the exact former contract.
        assert!(WpsClient::validate_delete_ack(&json!({}),71).is_ok());
    }
    #[test]
    fn exact_empty_sha1_is_unavailable_only_for_internal_readback_comparison(){
        let raw=json!({"fileinfo":{"fileid":"71","fver":"3","groupid":"7","parentid":"8","fname":"synthetic",
            "fsize":3,"fsha":"","mtime":123,"ftype":"file","deleted":false}});
        let meta=decode_commit_metadata_exact(&raw,7,71).unwrap();
        assert_eq!(meta.sha1.as_deref(),Some(""));
        assert_eq!(commit_metadata_readback_size(&meta).unwrap(),3);
        let local="a9993e364706816aba3e25717850c26c9cd0d89d";
        assert!(commit_metadata_sha1_compatible(meta.sha1.as_deref(),local));
        assert!(commit_metadata_sha1_compatible(None,local));
        assert!(commit_metadata_sha1_compatible(Some(local),local));
        for wrong in [" ","bad","bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]{
            assert!(!commit_metadata_sha1_compatible(Some(wrong),local));
        }
        let mut invalid=raw.clone();invalid["fileinfo"]["fsha"]=Value::Null;
        assert!(decode_commit_metadata_exact(&invalid,7,71).is_err());
        invalid["fileinfo"]["fsha"]=json!(" ");
        assert!(commit_metadata_readback_size(&decode_commit_metadata_exact(&invalid,7,71).unwrap()).is_err());
        let file:WpsFile=serde_json::from_value(raw["fileinfo"].clone()).unwrap();
        assert_eq!(file.fsha,"");
        assert_eq!(commit_identity_hint(&raw["fileinfo"],&file).unwrap().unwrap().sha1.as_deref(),Some(""));
    }
    #[test]
    fn missing_live_state_requires_an_exact_unambiguous_directory_row(){
        let raw=json!({"id":71,"fver":3,"groupid":7,"parentid":8,"fname":"test.txt",
            "fsize":3,"fsha":"a9993e364706816aba3e25717850c26c9cd0d89d","mtime":123,"ftype":"file"});
        let meta=decode_commit_metadata_exact(&raw,7,71).unwrap();
        let mut row=raw.clone();
        row["deleted"]=json!(false);
        let mut collector=StrictDirectoryCollector::new(7,8).unwrap();
        collector.ingest(0,&json!({"next_offset":-1,"files":[row]})).unwrap();
        let mut listing=collector.finish().unwrap();
        let mut live=meta.clone();
        corroborate_commit_live(&mut live,&listing).unwrap();
        assert_eq!(live.deleted,Some(false));
        live.deleted=Some(true);
        assert!(corroborate_commit_live(&mut live,&listing).is_err());
        let mut changed=meta.clone();changed.version+=1;
        assert!(corroborate_commit_live(&mut changed,&listing).is_err());
        changed=meta.clone();changed.sha1=None;
        corroborate_commit_live(&mut changed,&listing).unwrap();
        assert_eq!(changed.deleted,Some(false));
        assert_eq!(changed.sha1.as_deref(),Some("a9993e364706816aba3e25717850c26c9cd0d89d"));
        let mut mismatch=meta.clone();mismatch.sha1=Some("0".repeat(40));
        assert!(corroborate_commit_live(&mut mismatch,&listing).is_err());
        let saved_fsha=listing.files[0].fsha.clone();
        listing.files[0].fsha.clear();
        let mut both_empty_meta=meta.clone();both_empty_meta.sha1=None;
        corroborate_commit_live(&mut both_empty_meta,&listing).unwrap();
        assert_eq!(both_empty_meta.deleted,Some(false));
        assert_eq!(both_empty_meta.sha1,None);
        listing.files[0].fsha=saved_fsha;
        let mut alias=listing.files[0].clone();alias.id+=1;
        listing.files.push(alias);
        assert!(corroborate_commit_live(&mut meta.clone(),&listing).is_err());
        listing.files.clear();
        assert!(corroborate_commit_live(&mut meta.clone(),&listing).is_err());
    }
    #[test]
    fn partial_commit_requires_exact_live_directory_even_with_deleted_false() {
        let raw=json!({"id":71,"fver":3,"groupid":7,"parentid":0,"fname":"file.jpg",
            "fsize":3,"mtime":123,"ftype":"file","deleted":false});
        let mut collector=StrictDirectoryCollector::new(7,0).unwrap();
        collector.ingest(0,&json!({"next_offset":-1,"files":[raw.clone()]})).unwrap();
        let mut listing=collector.finish().unwrap();
        let complete=decode_commit_metadata_exact(&raw,7,71).unwrap();
        for kind in [None,Some(" ShareFile "),Some("FILE")] {
            let mut partial=json!({"fileid":"71","fver":"3","groupid":7,"deleted":false});
            if let Some(k)=kind {partial["ftype"]=json!(k);}
            let mut observed=decode_commit_metadata_exact(&partial,7,71).unwrap();
            assert!(needs_commit_listing(&observed));
            corroborate_commit_live(&mut observed,&listing).unwrap();
            assert_eq!(observed,complete);
            assert!(!needs_commit_listing(&observed));
        }
        for (key,wrong) in [("fname",json!("other")),("fsize",json!(0)),("ftype",json!("folder")),
            ("ftype",json!("unknown")),("parentid",json!(1)),("deleted",json!(true)),("fver",json!(4))] {
            let mut partial=raw.clone();
            partial.as_object_mut().unwrap().remove("mtime");
            partial[key]=wrong;
            let mut observed=decode_commit_metadata_exact(&partial,7,71).unwrap();
            assert!(corroborate_commit_live(&mut observed,&listing).is_err(),"{key}");
        }
        let mut missing=complete.clone();
        missing.name=None;
        missing.mtime=None;
        listing.files[0].mtime=0;
        assert!(corroborate_commit_live(&mut missing,&listing).is_err());
        listing.files[0].mtime=123;
        listing.files.push(WpsFile{id:72,..listing.files[0].clone()});
        assert!(corroborate_commit_live(&mut missing,&listing).is_err());
    }
    #[test]
    fn documented_stable_metadata_presence_and_bounded_readback_are_exact(){
        let raw=json!({"fileinfo":{"fileid":"71","fver":"3","groupid":"7","parentid":"8",
            "fname":"synthetic","fsize":3,"fsha":"a9993e364706816aba3e25717850c26c9cd0d89d","mtime":123,"ftype":"file","deleted":false}});
        let meta=decode_commit_metadata_exact(&raw,7,71).unwrap();
        assert_eq!(commit_metadata_readback_size(&meta).unwrap(),3);assert_eq!(meta.mtime,Some(123));
        let mut missing_sha=meta.clone();missing_sha.sha1=None;assert_eq!(commit_metadata_readback_size(&missing_sha).unwrap(),3);
        let mut missing_mtime=meta.clone();missing_mtime.mtime=None;assert!(commit_metadata_readback_size(&missing_mtime).is_err());
        let absent=decode_commit_metadata_exact(&json!({"fileid":"71","fver":"3","groupid":"7"}),7,71).unwrap();
        assert_eq!(absent.parent_id,None);assert_eq!(absent.size,None);assert_eq!(absent.mtime,None);assert!(commit_metadata_readback_size(&absent).is_err());
        for raw in [
            json!({"fileid":"71","fver":"3","groupid":"9"}),
            json!({"fileid":"71","id":71,"fver":"3","groupid":"7"}),
            json!({"fileid":"71","fver":"03","groupid":"7"}),
            json!({"fileinfo":{"fileid":"71","fver":"3","groupid":"7"},"data":null}),
        ]{assert!(decode_commit_metadata_exact(&raw,7,71).is_err());}
        let expected_blake3=blake3::hash(b"abc").to_hex().to_string();let sha1=meta.sha1.as_deref().unwrap();
        let budget=CommitReadbackBudget{owner_max_bytes:128*1024*1024,owner_available_bytes:192*1024*1024,owner_reserve_bytes:64*1024*1024,timeout:Duration::from_secs(10)};
        let mut large=meta.clone();large.size=Some(96*1024*1024);
        assert_eq!(commit_metadata_readback_size(&large).unwrap(),96*1024*1024);
        assert!(budget.deadline(96*1024*1024).is_ok());assert!(budget.deadline(129*1024*1024).is_err());
        assert!(CommitReadbackBudget{owner_available_bytes:1,..budget}.deadline(3).is_err());
        let deadline=budget.deadline(3).unwrap();
        let mut output=Vec::new();assert!(read_commit_exact_bytes(&b"abc"[..],&mut output,3,sha1,&expected_blake3,deadline).is_ok());assert_eq!(output,b"abc");
        output.clear();assert!(read_commit_exact_bytes(&b"abcd"[..],&mut output,3,sha1,&expected_blake3,deadline).is_err());assert!(output.len()<=3);
        output.clear();assert!(read_commit_exact_bytes(&b"ab"[..],&mut output,3,sha1,&expected_blake3,deadline).is_err());
        output.clear();assert!(read_commit_exact_bytes(&b"abc"[..],&mut output,3,sha1,&"0".repeat(64),deadline).is_err());
        output.clear();assert!(read_commit_exact_bytes(&b"abc"[..],&mut output,3,sha1,&expected_blake3,Instant::now()).is_err());assert!(output.is_empty());
    }
    #[test]
    fn checksumless_b3_sinks_require_exact_extent_and_deadline(){
        let deadline=Instant::now()+Duration::from_secs(5);
        let data=b"actual bounded checksumless body";
        assert_eq!(hash_exact_version_b3_observed(&data[..],std::io::sink(),data.len() as u64,deadline,|_|{}).unwrap(),blake3::hash(data));
        assert!(hash_exact_version_b3_observed(&data[..],std::io::sink(),data.len() as u64+1,deadline,|_|{}).is_err());
        assert!(hash_exact_version_b3_observed(&data[..],std::io::sink(),data.len() as u64-1,deadline,|_|{}).is_err());
        assert!(hash_exact_version_b3_observed(&data[..],std::io::sink(),data.len() as u64,Instant::now(),|_|{}).is_err());
    }
    #[test]
    fn direct_upload_body_proof_and_commit_sha1_never_use_etag_or_key(){
        let bytes=b"abc";let sha1=hex(&protocol_digest::Sha1::digest(bytes));let body_hash=blake3::hash(bytes);
        let proof=Arc::new(Mutex::new(UploadBodyProof::new()));
        let mut reader=VerifiedUploadReader{reader:&bytes[..],expected:3,proof:proof.clone()};
        let mut observed=Vec::new();reader.read_to_end(&mut observed).unwrap();assert_eq!(observed,bytes);
        assert!(proof.lock().unwrap().matches(3,&body_hash));
        assert!(!proof.lock().unwrap().matches(4,&body_hash));assert!(!proof.lock().unwrap().matches(3,&blake3::hash(b"abd")));
        let proof=Arc::new(Mutex::new(UploadBodyProof::new()));
        let mut over=VerifiedUploadReader{reader:&b"abcd"[..],expected:3,proof:proof.clone()};
        let mut observed=Vec::new();assert!(over.read_to_end(&mut observed).is_err());
        assert!(!proof.lock().unwrap().matches(3,&body_hash));
        let split_proof=Arc::new(Mutex::new(UploadBodyProof::new()));
        let mut split=VerifiedUploadReader{reader:&b"abcd"[..],expected:3,proof:split_proof.clone()};
        let mut three=[0u8;3];assert_eq!(split.read(&mut three).unwrap(),3);
        let mut extra=[0u8;1];assert!(split.read(&mut extra).is_err());
        assert!(!split_proof.lock().unwrap().matches(3,&body_hash));
        assert_eq!(commit_response_sha1(&json!({"etag":"opaque","key":"0".repeat(40),"newfilename":"not-content"}),&sha1).unwrap(),sha1);
        assert!(commit_response_sha1(&json!({"sha1":"0".repeat(40)}),&sha1).is_err());
        assert!(commit_response_sha1(&json!({"sha1":42}),&sha1).is_err());
        assert_eq!(commit_response_sha1(&json!({"sha1":sha1.to_ascii_uppercase()}),&sha1).unwrap(),sha1);
    }
    #[test]
    fn old_block_session_never_grants_replay_after_digest_change(){
        let dir=tempfile::tempdir().unwrap();
        let sha1="a".repeat(40);
        let old=dir.path().join(format!("wps-block-session-{}.json","a".repeat(64)));
        let row=json!({"sequence":0,"phase":"create-armed","scope":{"group_id":1,"parent_id":0,"name":"old","size":20,"sha1":sha1}});
        fs::write(&old,format!("{row}\n")).unwrap();
        let check=|name:&str|check_legacy_block_sessions(dir.path(),1,0,name,20,&sha1);
        assert!(check("old").is_err());
        assert!(check("other").is_err(),"unknown/unqualified legacy scope must conservatively HOLD all new target writes");
        fs::write(old,b"{").unwrap();
        assert!(check("other").is_err());
    }
    #[test]
    fn documented_block_geometry_adapts_and_cached_limits_are_bounded(){
        const M:u64=1024*1024;
        assert_eq!(wps_block_geometry(20*M,5*M,5*1024*M,10000).unwrap(),(10*M,2));
        assert_eq!(wps_block_geometry(41*M,5*M,50*M,2).unwrap(),(41*M/2,2));
        assert!(wps_block_geometry(51*M,5*M,20*M,2).is_err());
        for (size,min,max,parts) in [(0,5*M,20*M,2),(20*M,0,20*M,2),(20*M,5*M,0,2),(20*M,5*M,20*M,0),(20*M,5*M,20*M,10001)]{
            assert!(wps_block_geometry(size,min,max,parts).is_err());
        }
        assert!(validate_cached_block_geometry(20*M,10*M,2).is_ok());
        assert!(validate_cached_block_geometry(20*M,0,2).is_err());
        assert!(validate_cached_block_geometry(20*M,10*M,3).is_err());
    }
    #[test]
    fn documented_block_storage_header_and_stream_policy_stays_closed(){
        use base64::{engine::general_purpose::STANDARD,Engine as _};
        let md5=STANDARD.encode(protocol_digest::Md5::digest(b"abc"));
        let synthetic="KSS synthetic opaque request signature";
        let date="synthetic-provider-date";
        let good=json!({"request":{"headers":{"Authorization":synthetic,"x-kss-date":date,"Content-MD5":md5,"Content-Length":"3"}}});
        assert_eq!(block_ticket_headers(&good,3,&md5,false,true).unwrap().len(),4);
        assert!(block_ticket_headers(&json!({"request":{"headers":{"Content-Length":"3"}}}),3,&md5,false,true).is_ok());
        for bad in [
            json!({"request":{"headers":{"Cookie":"synthetic"}}}),
            json!({"request":{"headers":{"Authorization":"Bearer synthetic","x-kss-date":date,"Content-MD5":md5}}}),
            json!({"request":{"headers":{"Authorization":"KSS ","x-kss-date":date,"Content-MD5":md5}}}),
            json!({"request":{"headers":{"Authorization":synthetic,"x-kss-date":"date\r\ninvalid","Content-MD5":md5}}}),
            json!({"request":{"headers":{"Authorization":synthetic,"x-kss-date":date}}}),
            json!({"request":{"headers":{"content-length":"3","Content-Length":"3"}}}),
            json!({"request":{"headers":{"Content-MD5":"wrong"}}}),
            json!({"request":{"headers":{"Content-Length":"4"}}}),
        ]{assert!(block_ticket_headers(&bad,3,&md5,false,true).is_err());}
        let merge=json!({"method":"POST","request":{"body_type":"data","body_data":"synthetic XML",
            "headers":{"Authorization":synthetic,"x-kss-date":date,"Content-Type":"application/octet-stream"}},
            "response":{"arg_etag":"body.CompleteMultipartUploadResult.ETag"}});
        assert!(block_ticket_shape(&merge,"POST",true).is_ok());
        assert!(block_ticket_headers(&merge,13,&md5,true,false).is_ok());
        let part=json!({"method":"PUT","request":{"body_type":"file"},"response":{"arg_etag":"header.ETag"}});
        assert!(block_ticket_shape(&part,"PUT",false).is_ok());
        assert!(block_ticket_shape(&json!({"method":"PUT","request":{"body_type":"data"},"response":{"arg_etag":"header.ETag"}}),"PUT",false).is_err());
        assert!(block_ticket_shape(&json!({"method":"PUT","response":{"arg_etag":"header.ETag","args_etag":"header.ETag"}}),"PUT",false).is_err());
        assert!(block_payload(&json!({"url":"a","result":{"url":"b"}}),&["url"]).is_err());
        assert!(block_payload(&json!({"result":{"url":"synthetic"}}),&["url"]).is_ok());
        assert!(block_response_status(&json!({"response":{"expect_code":[200]}}),200).is_ok());
        assert!(block_response_status(&json!({"response":{"expect_code":[500]}}),500).is_err());
        let proof=Arc::new(Mutex::new(BlockPartProof{bytes:0,md5:protocol_digest::Md5::new(),failed:false}));
        let mut reader=BlockPartReader{inner:(&b"abcdef"[..]).take(3),proof:proof.clone()};
        let mut output=Vec::new();reader.read_to_end(&mut output).unwrap();assert_eq!(output,b"abc");
        let proof=proof.lock().unwrap();assert_eq!(proof.bytes,3);assert_eq!(STANDARD.encode(proof.md5.clone().finalize()),md5);
    }
    #[test]
    fn block_transport_display_is_coalesced_and_keeps_legacy_ack_and_part_proof(){
        // Pure local reader, no HTTP, ticket, account or journal access.
        assert!(!progress_due(1,12,14,||Duration::from_millis(249)));
        assert!(progress_due(1,12,14,||Duration::from_millis(250)));
        assert!(progress_due(1,14,14,||panic!("final byte must report without timing")));
        assert!(!progress_due(0,14,14,||panic!("EOF must not report")));
        fn proof()->Arc<Mutex<BlockPartProof>>{Arc::new(Mutex::new(BlockPartProof{bytes:0,md5:protocol_digest::Md5::new(),failed:false}))}
        struct FailAfterOne(bool);
        impl Read for FailAfterOne{
            fn read(&mut self,b:&mut[u8])->std::io::Result<usize>{
                if self.0{return Err(std::io::Error::other("owned synthetic failed part"))}
                self.0=true;b[0]=b'x';Ok(1)
            }
        }
        let md5_hex=|b:&[u8]|hex(&protocol_digest::Md5::digest(b));
        let p=proof();let observed=Arc::new(Mutex::new(Vec::new()));
        let cb:TransferProgress={let p=p.clone();let observed=observed.clone();Arc::new(move|done,total|{
            let held=p.try_lock().expect("display callback must not execute under proof lock");
            observed.lock().unwrap().push((done,total,held.bytes));
        })};
        let base=11;let total=14;
        let reader=BlockPartReader{inner:(&b"abc"[..]).take(3),proof:p.clone()};
        let mut display=ProgressReader::with_offset(reader,total,base,Some(&cb));
        let mut b=[0u8;1];
        // Model a slow-reader interval without sleeping: force the existing
        // throttler's last timestamp into the past, not a provider callback.
        display.last=Instant::now()-Duration::from_millis(251);
        assert_eq!(display.read(&mut b).unwrap(),1);assert_eq!(b,[b'a']);
        assert_eq!(*observed.lock().unwrap(),vec![(12,14,1)]);
        display.last=Instant::now()-Duration::from_millis(251);
        assert_eq!(display.read(&mut b).unwrap(),1);assert_eq!(b,[b'b']);
        assert_eq!(display.read(&mut b).unwrap(),1);assert_eq!(b,[b'c']);
        assert_eq!(display.read(&mut b).unwrap(),0);
        assert_eq!(*observed.lock().unwrap(),vec![(12,14,1),(13,14,2),(14,14,3)]);
        {let p=p.lock().unwrap();assert!(!p.failed&&p.bytes==3);assert_eq!(hex(&p.md5.clone().finalize()),md5_hex(b"abc"));}
        // The legacy reader path has no transport callback. The actual block
        // callsite still emits the following helper only after verified ACK
        // and durable journal; here the pure helper is invoked explicitly.
        let legacy_proof=proof();let legacy_events=Arc::new(Mutex::new(Vec::new()));
        let legacy_cb:TransferProgress={let events=legacy_events.clone();Arc::new(move|d,t|events.lock().unwrap().push((d,t)))};
        let mut legacy=BlockPartReader{inner:(&b"abc"[..]).take(3),proof:legacy_proof.clone()};
        let mut bytes=Vec::new();legacy.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes,b"abc");assert!(legacy_events.lock().unwrap().is_empty());
        {let p=legacy_proof.lock().unwrap();assert!(!p.failed&&p.bytes==3);assert_eq!(hex(&p.md5.clone().finalize()),md5_hex(b"abc"));}
        report_verified_block_part(Some(&legacy_cb),base,3,total);
        assert_eq!(*legacy_events.lock().unwrap(),vec![(14,14)]);
        // Failure leaves exactly the existing proof's consumed prefix and
        // failed bit. No new progress is emitted for an unsuccessful read.
        let failed=proof();let failed_events=Arc::new(Mutex::new(Vec::new()));
        let failed_cb:TransferProgress={let p=failed.clone();let events=failed_events.clone();Arc::new(move|d,t|{
            assert!(p.try_lock().is_ok());events.lock().unwrap().push((d,t));
        })};
        let inner=BlockPartReader{inner:FailAfterOne(false),proof:failed.clone()};
        let mut display=ProgressReader::with_offset(inner,14,11,Some(&failed_cb));
        display.last=Instant::now()-Duration::from_millis(251);
        assert_eq!(display.read(&mut b).unwrap(),1);assert_eq!(b,[b'x']);
        display.last=Instant::now()-Duration::from_millis(251);
        assert!(display.read(&mut b).is_err());
        assert_eq!(*failed_events.lock().unwrap(),vec![(12,14)]);
        let p=failed.lock().unwrap();assert!(p.failed&&p.bytes==1);
        assert_eq!(hex(&p.md5.clone().finalize()),md5_hex(b"x"));
    }
    #[test]
    fn rapid_lookup_unsupported_route_only_allows_unambiguous_fallback(){
        for status in [404,405,501]{
            assert_eq!(rapid_lookup_response(status,b"").unwrap(),RapidUploadLookup::Unavailable);
            assert!(rapid_lookup_response(status,br#"{"result":"Forbidden"}"#).is_err());
            assert!(rapid_lookup_response(status,br#"{"result":"notFound","key":"unexpected"}"#).is_err());
            assert!(rapid_lookup_response(status,b"invalid").is_err());
        }
        for status in [200,302,401,403,408,429,500,503]{
            assert!(rapid_lookup_response(status,b"").is_err());
            assert!(rapid_lookup_response(status,br#"{"result":"notFound"}"#).is_err());
        }
        assert_eq!(rapid_lookup_response(405,br#"{"result":"methodNotAllowed"}"#).unwrap(),RapidUploadLookup::Unavailable);
        assert_eq!(rapid_lookup_response(403,br#"{"result":"fileNotExists"}"#).unwrap(),RapidUploadLookup::Miss);
    }
    #[test]
    fn documented_rapid_lookup_only_explicit_miss_and_unambiguous_hit_are_accepted(){
        assert_eq!(decode_rapid_lookup(403,&json!({"result":"fileNotExists"})).unwrap(),RapidUploadLookup::Miss);
        for raw in [json!({"result":"ok","store":"synthetic","etag":"opaque","key":"object"}),json!({"result":{"store":"synthetic","etag":"opaque","key":"object"}})]{
            assert_eq!(decode_rapid_lookup(200,&raw).unwrap(),RapidUploadLookup::Hit{store:"synthetic".into(),etag:"opaque".into(),key:"object".into()});
        }
        for (status,raw) in [
            (403,json!({"result":"Forbidden"})),(429,json!({"result":"tryLate"})),(200,json!({"result":"fileNotExists"})),
            (403,json!({"result":"fileNotExists","key":"unexpected"})),(200,json!({"result":"ok","store":"synthetic","etag":"opaque"})),
            (200,json!({"store":"x","result":{"store":"y","etag":"opaque","key":"object"}}))
        ]{assert!(decode_rapid_lookup(status,&raw).is_err());}
        assert!(rapid_create_context_accepted(&json!({"result":"ok"})));
        assert!(rapid_create_context_accepted(&json!({"url":"synthetic"})));
        assert!(!rapid_create_context_accepted(&json!({})));
        assert!(!rapid_create_context_accepted(&json!({"result":"Forbidden","url":"synthetic"})));
    }
    #[test]
    fn alternate_upload_ticket_diagnostic_does_not_reclassify_default_or_put(){
        for value in [json!({"date":"synthetic"}),json!({"method":"","date":"synthetic"}),json!({"method":"   ","date":"synthetic"}),
            json!({"method":" PUT ","date":"synthetic"}),json!({"method":"PUT","storekey":"synthetic"}),json!({"method":"POST"})]{
            assert!(!alternate_upload_ticket_family(&value));
        }
        assert!(alternate_upload_ticket_family(&json!({"method":"POST","put_auth":"synthetic"})));
    }

    #[test]
    fn ordinary_response_selectors_preserve_body_header_bare_pointer_and_reject_contradiction(){
        let json=json!({"md5":"synthetic-etag","newfilename":"synthetic-key","nested":{"key":"synthetic-key"}});
        let mut headers=reqwest::header::HeaderMap::new();
        assert_eq!(ordinary_direct_response_arg("body.md5",&json,&headers,true).unwrap(),"synthetic-etag");
        assert_eq!(ordinary_direct_response_arg("body.newfilename",&json,&headers,false).unwrap(),"synthetic-key");
        assert_eq!(ordinary_direct_response_arg("newfilename",&json,&headers,false).unwrap(),"synthetic-key");
        assert_eq!(ordinary_direct_response_arg("/nested/key",&json,&headers,false).unwrap(),"synthetic-key");
        headers.insert("etag",reqwest::header::HeaderValue::from_static("\"synthetic-etag\""));
        headers.insert("x-obs-save-key",reqwest::header::HeaderValue::from_static("synthetic-key"));
        assert_eq!(ordinary_direct_response_arg("header.ETag",&json,&headers,true).unwrap(),"synthetic-etag");
        assert_eq!(ordinary_direct_response_arg("header.x-obs-save-key",&json,&headers,false).unwrap(),"synthetic-key");
        assert_eq!(ordinary_direct_response_arg("header.newfilename",&json,&headers,false).unwrap(),"synthetic-key");
        headers.insert("etag",reqwest::header::HeaderValue::from_static("different"));
        assert!(ordinary_direct_response_arg("body.md5",&json,&headers,true).is_err());
        assert!(ordinary_direct_response_arg("body.md5",&json!({"md5":"A","body.md5":"B"}),&reqwest::header::HeaderMap::new(),true).is_err());
        headers.append("x-obs-save-key",reqwest::header::HeaderValue::from_bytes(&[0x80]).unwrap());
        assert_eq!(ordinary_direct_response_arg("",&json,&headers,false).unwrap(),"");
        assert!(ordinary_direct_response_arg("header.x-obs-save-key",&json,&headers,false).is_err());
    }

    #[test]
    fn rapid_upload_option_defaults_true_and_rejects_ambiguous_values(){
        assert_eq!(parse_enable_rapid_upload(None).unwrap(),true);
        assert_eq!(parse_enable_rapid_upload(Some("true")).unwrap(),true);
        assert_eq!(parse_enable_rapid_upload(Some("false")).unwrap(),false);
        for invalid in ["","1","0","TRUE","disabled"," false "]{assert!(parse_enable_rapid_upload(Some(invalid)).is_err());}
    }

    #[test]
    fn mixed_storage_ticket_header_rejections_are_stage_specific_and_redacted(){
        use StorageTicketHeaderPhase as Phase;
        use StorageTicketHeaderReason as Reason;
        use StorageTicketStore as Store;
        let md5=md5_hex_to_b64(&hex(&protocol_digest::Md5::digest(b"abc"))).unwrap();
        let private="synthetic-private-marker-never-report";
        let signature=format!("KSS {private}");
        let good=json!({"store":"ks3","request":{"headers":{
            "Authorization":signature,"x-kss-date":"synthetic-date","Content-MD5":md5,
            "CONTENT-TYPE":"application/octet-stream","Content-Length":"3"}}});
        for _ in 0..32{
            assert_eq!(block_ticket_headers(&good,3,&md5,false,true).unwrap().len(),5);
            assert!(block_ticket_headers(&json!({"request":{"headers":{}}}),3,&md5,false,false).unwrap().is_empty());
            let text_ticket=json!({"store":"ks3","request":{"headers":{"Content-Type":"text/plain"}}});
            assert_eq!(direct_ticket_content_type(&block_ticket_headers(&text_ticket,3,&md5,false,false).unwrap()),"text/plain");
            let merge=json!({"store":"bigks3","request":{"headers":{
                "Authorization":signature,"x-kss-date":"synthetic-date","Content-Type":"application/xml"}}});
            assert!(block_ticket_headers(&merge,3,&md5,true,false).is_ok());
            let live_bigks3_merge=json!({"request":{"headers":{
                "Authorization":signature,"Content-MD5":"","Content-Type":"application/octet-stream","x-kss-date":"synthetic-date"}}});
            let merged_headers=block_ticket_headers_with_store(&live_bigks3_merge,Some("bigks3"),219,&md5,true,false).unwrap();
            assert!(merged_headers.iter().any(|(k,v)|k=="content-md5"&&v.is_empty()));
            let bad_merge_md5=json!({"request":{"headers":{
                "Authorization":signature,"Content-MD5":private,"Content-Type":"application/octet-stream","x-kss-date":"synthetic-date"}}});
            let bad_merge_err=block_ticket_headers_with_store(&bad_merge_md5,Some("bigks3"),219,&md5,true,false).unwrap_err();
            assert_eq!(bad_merge_err.downcast_ref::<StorageTicketHeaderFault>(),Some(&StorageTicketHeaderFault{
                phase:Phase::BlockMerge,store:Store::BigKs3,reason:Reason::ContentMd5,
            }));
            let bad_part_empty_md5=json!({"request":{"headers":{
                "Authorization":signature,"Content-MD5":"","Content-Type":"application/octet-stream","x-kss-date":"synthetic-date"}}});
            let bad_part_err=block_ticket_headers_with_store(&bad_part_empty_md5,Some("bigks3"),3,&md5,false,true).unwrap_err();
            assert_eq!(bad_part_err.downcast_ref::<StorageTicketHeaderFault>(),Some(&StorageTicketHeaderFault{
                phase:Phase::BlockPart,store:Store::BigKs3,reason:Reason::ContentMd5,
            }));
            for (ticket,merge,require_md5,phase,store,reason) in [
                (json!({"store":"obscn","request":{"headers":{"Authorization":format!("AWS4-HMAC-SHA256 {private}")}}}),false,false,Phase::DirectPut,Store::Obscn,Reason::AuthorizationSignature),
                (json!({"store":private,"request":{"headers":{"x-obs-synthetic":private}}}),false,false,Phase::DirectPut,Store::Other,Reason::OtherStorageSignatureHeader),
                (json!({"request":{"headers":{"Cookie":private}}}),false,false,Phase::DirectPut,Store::Unspecified,Reason::CredentialHeader),
                (json!({"request":{"headers":{(private):private}}}),false,false,Phase::DirectPut,Store::Unspecified,Reason::UnknownHeader),
                (json!({"store":"ks3","request":{"headers":{"Content-Type":"multipart/form-data; boundary=synthetic"}}}),false,false,Phase::DirectPut,Store::Ks3,Reason::ContentType),
                (json!({"request":{"headers":{"Content-MD5":private}}}),false,true,Phase::BlockPart,Store::Unspecified,Reason::ContentMd5),
                (json!({"request":{"headers":{"Content-Length":"4"}}}),false,true,Phase::BlockPart,Store::Unspecified,Reason::ContentLength),
                (json!({"request":{"headers":{"Content-Length":"3","content-length":"3"}}}),false,true,Phase::BlockPart,Store::Unspecified,Reason::DuplicateName),
                (json!({"store":"bigks3","request":{"headers":{"Authorization":signature}}}),true,false,Phase::BlockMerge,Store::BigKs3,Reason::SignatureFieldsIncomplete),
            ]{
                let error=block_ticket_headers(&ticket,3,&md5,merge,require_md5).unwrap_err();
                assert_eq!(error.downcast_ref::<StorageTicketHeaderFault>(),Some(&StorageTicketHeaderFault{phase,store,reason}));
                let text=format!("{error:#}");
                assert!(!text.contains(private)&&!text.contains(&md5));
            }
        }
        let mut ticket=UploadTicket{method:"PUT".into(),url:"https://synthetic.invalid/object".into(),store:"obscn".into(),..Default::default()};
        ticket.request.headers.insert("Content-Type".into(),"text/plain; boundary=synthetic".into());
        let error=direct_ticket_headers(&ticket,"PUT",3,&md5).unwrap_err();
        assert_eq!(error.downcast_ref::<StorageTicketHeaderFault>(),Some(&StorageTicketHeaderFault{
            phase:Phase::DirectPut,store:Store::Obscn,reason:Reason::ContentType,
        }));
    }
    #[test]
    fn ks3_header_key_is_selected_only_by_exact_store_and_selector(){
        let mut t=UploadTicket{store:"ks3".into(),..Default::default()};
        t.response.args_key="HEADER.NewFilename".into();
        let mut headers=reqwest::header::HeaderMap::new();
        let empty=json!({});
        assert_eq!(direct_storage_key(&t,&empty,&headers).unwrap(),"");
        headers.insert("x-obs-save-key","legacy".parse().unwrap());
        assert_eq!(direct_storage_key(&t,&empty,&headers).unwrap(),"legacy");
        headers.remove("x-obs-save-key");
        headers.insert("newfilename","opaque-storage-key".parse().unwrap());
        assert_eq!(direct_storage_key(&t,&empty,&headers).unwrap(),"opaque-storage-key");
        headers.insert("x-obs-save-key","opaque-storage-key".parse().unwrap());
        assert_eq!(direct_storage_key(&t,&empty,&headers).unwrap(),"opaque-storage-key");
        headers.remove("x-obs-save-key");
        t.store="obscn".into();
        assert_eq!(direct_storage_key(&t,&empty,&headers).unwrap(),"");
        t.store="ks3".into();
        t.response.args_key="body.key".into();
        assert_eq!(direct_storage_key(&t,&json!({"key":"legacy"}),&headers).unwrap(),"legacy");
    }

    #[test]
    fn ks3_header_key_rejects_duplicate_invalid_or_conflicting_representations(){
        let mut t=UploadTicket{store:"ks3".into(),..Default::default()};
        t.response.args_key="header.newfilename".into();
        let mut headers=reqwest::header::HeaderMap::new();
        let empty=json!({});
        for v in ["","space key"," leading","trailing "]{
            headers.insert("newfilename",reqwest::header::HeaderValue::from_str(v).unwrap());
            assert!(direct_storage_key(&t,&empty,&headers).is_err());
        }
        headers.insert("newfilename",reqwest::header::HeaderValue::from_str(&"x".repeat(1025)).unwrap());
        assert!(direct_storage_key(&t,&empty,&headers).is_err());
        headers.insert("newfilename",reqwest::header::HeaderValue::from_bytes(&[0x80]).unwrap());
        assert!(direct_storage_key(&t,&empty,&headers).is_err());
        headers.insert("newfilename","selected".parse().unwrap());
        headers.append("newfilename","selected".parse().unwrap());
        assert!(direct_storage_key(&t,&empty,&headers).is_err());
        headers.remove("newfilename");
        headers.insert("newfilename","selected".parse().unwrap());
        headers.insert("x-obs-save-key","different".parse().unwrap());
        assert!(direct_storage_key(&t,&empty,&headers).is_err());
        headers.remove("x-obs-save-key");
        assert!(direct_storage_key(&t,&json!({"header.newfilename":"different"}),&headers).is_err());
        assert_eq!(direct_storage_key(&t,&json!({"header.newfilename":"selected"}),&headers).unwrap(),"selected");
        t.request.headers.insert("X-Kss-NewFilename-In-Body".into(),"true".into());
        assert!(direct_storage_key(&t,&empty,&headers).is_err());
        assert_eq!(direct_storage_key(&t,&json!({"newfilename":"selected"}),&headers).unwrap(),"selected");
        headers.append("newfilename","selected".parse().unwrap());
        assert!(direct_storage_key(&t,&json!({"newfilename":"selected"}),&headers).is_err());
    }

    #[test]
    fn ks3_signed_body_key_requires_the_exact_directive_and_no_contradiction(){
        let mut t=UploadTicket{store:"ks3".into(),..Default::default()};
        t.response.args_key="header.newfilename".into();
        let body=json!({"newfilename":"opaque-storage-key"});
        let mut headers=reqwest::header::HeaderMap::new();
        assert_eq!(direct_storage_key(&t,&body,&headers).unwrap(),"");
        t.request.headers.insert("X-Kss-Newfilename-In-Body".into(),"true".into());
        assert_eq!(direct_storage_key(&t,&body,&headers).unwrap(),"opaque-storage-key");
        assert!(direct_storage_key(&t,&json!({}),&headers).is_err());
        headers.insert("newfilename","different".parse().unwrap());
        assert!(direct_storage_key(&t,&body,&headers).is_err());
        headers.clear();
        headers.insert("x-obs-save-key","different".parse().unwrap());
        assert!(direct_storage_key(&t,&body,&headers).is_err());
    }
    #[test]
    fn ks3_direct_signed_upload_directives_are_exact() {
        let ticket=json!({"store":"ks3","request":{"headers":{
            "Authorization":"KSS fixture:signature","X-Kss-Date":"fixture",
            "X-Kss-NewFilename-In-Body":"true","X-Kss-Server-Side-Encryption":"AES256",
            "Content-Type":"text/plain"
        }}});
        let headers=block_ticket_headers(&ticket,3,"",false,false).unwrap();
        assert_eq!(headers.len(),5);
        assert!(block_ticket_headers(&ticket,3,"",true,false).is_err());
        for (path,value) in [
            ("/store","bigks3"),("/request/headers/X-Kss-NewFilename-In-Body","false"),
            ("/request/headers/X-Kss-Server-Side-Encryption","aes256"),
        ] {
            let mut invalid=ticket.clone();
            *invalid.pointer_mut(path).unwrap()=json!(value);
            assert!(block_ticket_headers(&invalid,3,"",false,false).is_err());
        }
        let unsigned=json!({"store":"ks3","request":{"headers":{"x-kss-newfilename-in-body":"true"}}});
        assert!(block_ticket_headers(&unsigned,3,"",false,false).is_err());
    }
    #[test]
    fn ks3_skipcrr_header_accepted_and_unsigned_or_invalid_rejected() {
        let md5 = md5_hex_to_b64(&hex(&protocol_digest::Md5::digest(b"abc"))).unwrap();
        // Live WPS 365 KS3 direct PUT ticket with x-kss-meta-skipcrr alongside
        // existing signed directives (8 headers total).
        for skipcrr in ["true", "false"] {
            let ticket = json!({"store":"ks3","request":{"headers":{
                "Authorization":"KSS fixture:signature",
                "X-Kss-Date":"fixture",
                "X-Kss-NewFilename-In-Body":"true",
                "X-Kss-Server-Side-Encryption":"AES256",
                "X-Kss-Meta-Skipcrr":skipcrr,
                "Content-Type":"image/jpeg",
                "Content-MD5":md5,
                "Content-Length":"3"
            }}});
            let headers = block_ticket_headers(&ticket, 3, &md5, false, false).unwrap();
            assert_eq!(headers.len(), 8);
            assert!(headers.iter().any(|(k, v)| k == "x-kss-meta-skipcrr" && v == skipcrr));
        }
        // Also accepted on KS3/bigks3 multipart part and merge when signed.
        let part_ticket = json!({"store":"bigks3","request":{"headers":{
            "Authorization":"KSS fixture:signature",
            "X-Kss-Date":"fixture",
            "X-Kss-Meta-Skipcrr":"true",
            "Content-Type":"application/octet-stream",
            "Content-MD5":md5,
            "Content-Length":"3"
        }}});
        assert_eq!(block_ticket_headers(&part_ticket, 3, &md5, false, true).unwrap().len(), 6);
        let merge_ticket = json!({"store":"bigks3","request":{"headers":{
            "Authorization":"KSS fixture:signature",
            "X-Kss-Date":"fixture",
            "X-Kss-Meta-Skipcrr":"true",
            "Content-Type":"application/xml"
        }}});
        assert_eq!(block_ticket_headers(&merge_ticket, 3, &md5, true, false).unwrap().len(), 4);

        // Invalid values, non-KS3 store, or unsigned header must be rejected.
        for bad in [
            json!({"store":"ks3","request":{"headers":{"Authorization":"KSS fixture:sig","X-Kss-Date":"d","X-Kss-Meta-Skipcrr":"yes"}}}),
            json!({"store":"ks3","request":{"headers":{"Authorization":"KSS fixture:sig","X-Kss-Date":"d","X-Kss-Meta-Skipcrr":"TRUE"}}}),
            json!({"store":"obscn","request":{"headers":{"Authorization":"KSS fixture:sig","X-Kss-Date":"d","X-Kss-Meta-Skipcrr":"true"}}}),
            json!({"store":"ks3","request":{"headers":{"X-Kss-Meta-Skipcrr":"true"}}}),
        ] {
            let err = block_ticket_headers(&bad, 3, &md5, false, false).unwrap_err();
            assert!(is_pre_upload_ticket_fault(&err));
            let diag = upload_ticket_fault_diagnostic(&err).unwrap();
            assert!(diag.starts_with("WPS upload ticket header rejected: phase=direct-put"));
        }
        // Multipart ticket faults must NOT be classified as pre-upload direct-put faults.
        let bad_merge = json!({"store":"bigks3","request":{"headers":{"Authorization":"KSS fixture:sig","X-Kss-Date":"d","X-Kss-Meta-Skipcrr":"bad"}}});
        let merge_err = block_ticket_headers(&bad_merge, 3, &md5, true, false).unwrap_err();
        assert!(!is_pre_upload_ticket_fault(&merge_err));
        assert!(upload_ticket_fault_diagnostic(&merge_err).is_some());
    }
    #[test]
    fn ks3_auto_compress_and_obscn_skipcrr_headers_accepted_and_invalid_rejected() {
        use StorageTicketHeaderReason as Reason;
        let md5 = md5_hex_to_b64(&hex(&protocol_digest::Md5::digest(b"abc"))).unwrap();
        // Live WPS 365 KS3 direct PUT ticket with x-kss-auto-compress (e.g. .pdf).
        for auto_compress in ["true", "false"] {
            let ticket = json!({"store":"ks3","request":{"headers":{
                "Authorization":"KSS fixture:signature",
                "X-Kss-Date":"fixture",
                "X-Kss-NewFilename-In-Body":"true",
                "X-Kss-Server-Side-Encryption":"AES256",
                "X-Kss-Auto-Compress":auto_compress,
                "Content-Type":"application/octet-stream",
            }}});
            let headers = block_ticket_headers(&ticket, 3, &md5, false, false).unwrap();
            assert_eq!(headers.len(), 6);
            assert!(headers.iter().any(|(k, v)| k == "x-kss-auto-compress" && v == auto_compress));
        }
        let both_kss = json!({"store":"ks3","request":{"headers":{
            "Authorization":"KSS fixture:signature",
            "X-Kss-Date":"fixture",
            "X-Kss-NewFilename-In-Body":"true",
            "X-Kss-Server-Side-Encryption":"AES256",
            "X-Kss-Auto-Compress":"true",
            "X-Kss-Meta-Skipcrr":"true",
            "Content-Type":"application/octet-stream",
        }}});
        assert_eq!(block_ticket_headers(&both_kss, 3, &md5, false, false).unwrap().len(), 7);
        // Invalid value, non-KS3 store, or unsigned x-kss-auto-compress must fail.
        for (bad, expected_reason) in [
            (json!({"store":"ks3","request":{"headers":{"Authorization":"KSS fixture:sig","X-Kss-Date":"d","X-Kss-Auto-Compress":"yes"}}}), Reason::UnknownHeader),
            (json!({"store":"obscn","request":{"headers":{"Authorization":"KSS fixture:sig","X-Kss-Date":"d","X-Kss-Auto-Compress":"true"}}}), Reason::UnknownHeader),
            (json!({"store":"ks3","request":{"headers":{"X-Kss-Auto-Compress":"true"}}}), Reason::SignatureFieldsIncomplete),
        ] {
            let err = block_ticket_headers(&bad, 3, &md5, false, false).unwrap_err();
            let fault = err.downcast_ref::<StorageTicketHeaderFault>().unwrap();
            assert_eq!(fault.reason, expected_reason);
        }
        // Live WPS 365 obscn URL-signed direct PUT ticket (NO Authorization header).
        for skipcrr in ["true", "false"] {
            let obs_direct = json!({"store":"obscn","request":{"headers":{
                "content-type":"application/octet-stream",
                "x-obs-meta-skipcrr":skipcrr,
            }}});
            let headers = block_ticket_headers(&obs_direct, 3, &md5, false, false).unwrap();
            assert_eq!(headers.len(), 2);
            assert!(headers.iter().any(|(k, v)| k == "x-obs-meta-skipcrr" && v == skipcrr));
        }
        // Also accepted on obscn multipart part and merge tickets (no Authorization).
        let obs_part = json!({"store":"obscn","request":{"headers":{
            "Content-MD5":md5,
            "Content-Type":"application/octet-stream",
            "x-obs-meta-skipcrr":"true",
        }}});
        assert_eq!(block_ticket_headers(&obs_part, 3, &md5, false, true).unwrap().len(), 3);
        let obs_merge = json!({"store":"obscn","request":{"headers":{
            "Content-Type":"application/xml",
            "x-obs-meta-skipcrr":"true",
        }}});
        assert_eq!(block_ticket_headers(&obs_merge, 3, &md5, true, false).unwrap().len(), 2);
        // Invalid value, non-obscn store, or other x-obs-* headers must be rejected.
        for bad in [
            json!({"store":"obscn","request":{"headers":{"content-type":"application/octet-stream","x-obs-meta-skipcrr":"yes"}}}),
            json!({"store":"ks3","request":{"headers":{"Authorization":"KSS fixture:sig","X-Kss-Date":"d","x-obs-meta-skipcrr":"true"}}}),
            json!({"store":"obscn","request":{"headers":{"content-type":"application/octet-stream","x-obs-other":"true"}}}),
        ] {
            let err = block_ticket_headers(&bad, 3, &md5, false, false).unwrap_err();
            let fault = err.downcast_ref::<StorageTicketHeaderFault>().unwrap();
            assert_eq!(fault.reason, Reason::OtherStorageSignatureHeader);
        }
    }
    #[test]
    fn ordinary_raw_direct_put_preserves_qualified_signed_mime_only(){
        let md5=md5_hex_to_b64(&hex(&protocol_digest::Md5::digest(b"abc"))).unwrap();
        for media in ["application/octet-stream","Application/Octet-Stream","text/plain","text/plain; charset=utf-8",
            "Text/Plain; Charset=\"UTF-8\"","application/pdf","image/png",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"]{
            let mut ticket=UploadTicket{method:"PUT".into(),url:"https://synthetic.invalid/object".into(),..Default::default()};
            ticket.request.headers.insert("Content-Type".into(),media.into());
            let headers=direct_ticket_headers(&ticket,"PUT",3,&md5).unwrap();
            assert_eq!(direct_ticket_content_type(&headers),media);
        }
        let absent=UploadTicket{method:"PUT".into(),url:"https://synthetic.invalid/object".into(),..Default::default()};
        assert_eq!(direct_ticket_content_type(&direct_ticket_headers(&absent,"PUT",3,&md5).unwrap()),"application/octet-stream");
        for media in ["multipart/form-data; boundary=synthetic","Multipart/Mixed","text/*","*/*",
            "text/plain, application/json","text/plain; charset=utf-8; charset=ascii","text/plain; boundary=x",
            "text/plain;","text/plain\r\nX-Test: synthetic","text"," text/plain"]{
            assert!(!direct_raw_content_type(media),"{media:?}");
            assert!(block_ticket_headers(&json!({"request":{"headers":{"Content-Type":media}}}),3,&md5,false,false).is_err());
        }
        assert!(!direct_raw_content_type(&format!("application/{}","x".repeat(257))));
        assert!(block_ticket_headers(&json!({"request":{"headers":{"Content-Type":"text/plain"}}}),3,&md5,false,true).is_err());
        assert!(block_ticket_headers(&json!({"request":{"headers":{"Content-Type":"application/octet-stream"}}}),3,&md5,false,true).is_ok());
        assert!(block_ticket_headers(&json!({"request":{"headers":{"Content-Type":"text/plain"}}}),3,&md5,true,false).is_err());
        assert!(block_ticket_headers(&json!({"request":{"headers":{"Content-Type":"application/xml"}}}),3,&md5,true,false).is_ok());
    }
    #[test]
    fn documented_ordinary_direct_ticket_is_bounded_and_unknown_forms_hold(){
        let md5=md5_hex_to_b64(&hex(&protocol_digest::Md5::digest(b"abc"))).unwrap();
        let mut ticket=UploadTicket{method:"PUT".into(),url:"https://synthetic.invalid/object".into(),..Default::default()};
        ticket.request.headers.insert("Authorization".into(),"KSS synthetic opaque".into());
        ticket.request.headers.insert("x-kss-date".into(),"synthetic-date".into());
        ticket.request.headers.insert("Content-MD5".into(),md5.clone());
        ticket.request.headers.insert("Content-Length".into(),"3".into());
        assert_eq!(direct_ticket_headers(&ticket,"PUT",3,&md5).unwrap().len(),4);
        ticket.request.headers.insert("Cookie".into(),"synthetic".into());assert!(direct_ticket_headers(&ticket,"PUT",3,&md5).is_err());ticket.request.headers.remove("Cookie");
        ticket.request.headers.insert("Authorization".into(),"Bearer synthetic".into());assert!(direct_ticket_headers(&ticket,"PUT",3,&md5).is_err());ticket.request.headers.insert("Authorization".into(),"KSS synthetic opaque".into());
        ticket.request.form_data.insert("unknown".into(),"synthetic".into());assert!(direct_ticket_headers(&ticket,"PUT",3,&md5).is_err());
        ticket.method="POST".into();assert!(direct_ticket_headers(&ticket,"POST",3,&md5).is_err());
    }
    #[test]
    #[ignore = "owner-qualified synthetic local performance fixture; no service or account"]
    fn wps_local_block_streaming_memory_throughput_fixture(){
        let root=std::env::var_os("CLOUDSYNC_WPS_BENCH_ROOT").map(PathBuf::from).expect("owner benchmark root");
        let root_meta=fs::symlink_metadata(&root).unwrap();
        assert!(root.is_absolute()&&root_meta.is_dir()&&!root_meta.file_type().is_symlink()&&fs::read_dir(&root).unwrap().next().is_none());
        #[cfg(windows)]{
            use std::os::windows::fs::MetadataExt;
            assert_eq!(root_meta.file_attributes()&0x400,0);
        }
        let dir=tempfile::tempdir_in(&root).unwrap();let path=dir.path().join("synthetic.bin");
        const M:usize=1024*1024;const SIZE:u64=96*M as u64;const PART:u64=10*M as u64;
        let mut pattern=vec![0u8;M];for (i,b) in pattern.iter_mut().enumerate(){*b=((i*31+i/4096)&255) as u8;}
        let mut fixture=fs::OpenOptions::new().write(true).create_new(true).open(&path).unwrap();
        for _ in 0..96{fixture.write_all(&pattern).unwrap();}fixture.sync_all().unwrap();drop(fixture);drop(pattern);
        let reference=hash_file(&path).unwrap();
        let baseline=||->Result<(u128,usize,u64)>{
            let started=Instant::now();
            let hashes=hash_file(&path)?;ensure!(hashes==reference,"fixture hash changed");
            let mut file=File::open(&path)?;let mut whole1=protocol_digest::Sha1::new();let mut whole256=protocol_digest::Sha256::new();let mut scratch=0usize;let mut done=0u64;
            while done<SIZE{
                let len=(SIZE-done).min(PART) as usize;let mut data=vec![0u8;len];file.read_exact(&mut data)?;
                whole1.update(&data);whole256.update(&data);let part_md5=protocol_digest::Md5::digest(&data);
                let body=data.clone();scratch=scratch.max(data.capacity()+body.capacity());
                ensure!(protocol_digest::Md5::digest(std::hint::black_box(body.as_slice()))==part_md5,"fixture body differs");done+=len as u64;
            }
            ensure!(done==SIZE&&hex(&whole1.finalize())==reference.0&&hex(&whole256.finalize())==reference.1,"fixture final identity differs");
            Ok((started.elapsed().as_nanos(),scratch,2*SIZE))
        };
        let streaming=||->Result<(u128,usize,u64)>{
            let started=Instant::now();let mut file=ordinary_direct_source(&path,SIZE)?;
            let hashes=hash_held_direct_file(&mut file,SIZE)?;ensure!(hashes==reference,"fixture hash changed");
            let mut whole1=protocol_digest::Sha1::new();let mut whole256=protocol_digest::Sha256::new();let mut input=vec![0u8;M];let mut output=vec![0u8;64*1024];let mut done=0u64;
            while done<SIZE{
                let len=(SIZE-done).min(PART);file.seek(SeekFrom::Start(done))?;
                let mut left=len;let mut md5=protocol_digest::Md5::new();
                while left>0{let limit=left.min(input.len() as u64) as usize;let n=file.read(&mut input[..limit])?;ensure!(n>0,"fixture source truncated");
                    md5.update(&input[..n]);whole1.update(&input[..n]);whole256.update(&input[..n]);left-=n as u64;}
                let expected=md5.finalize();file.seek(SeekFrom::Start(done))?;
                let proof=Arc::new(Mutex::new(BlockPartProof{bytes:0,md5:protocol_digest::Md5::new(),failed:false}));
                let mut body=BlockPartReader{inner:file.try_clone()?.take(len),proof:proof.clone()};
                loop{let n=body.read(&mut output)?;if n==0{break}std::hint::black_box(&output[..n]);}
                let p=proof.lock().map_err(|_|anyhow!("fixture proof unavailable"))?;
                ensure!(!p.failed&&p.bytes==len&&p.md5.clone().finalize()==expected,"fixture body differs");
                done+=len;
            }
            ensure!(done==SIZE&&hex(&whole1.finalize())==reference.0&&hex(&whole256.finalize())==reference.1,"fixture final identity differs");
            Ok((started.elapsed().as_nanos(),input.capacity()+output.capacity(),3*SIZE))
        };
        // Alternate phase order. Report only actual timing, logical local
        // reads, and tracked scratch capacity; no network/OS peak inference.
        for round in 0..3{
            let (a,b)=if round%2==0{(baseline().unwrap(),streaming().unwrap())}else{let b=streaming().unwrap();(baseline().unwrap(),b)};
            println!("WPS_LOCAL_BENCH {}",json!({"round":round,"file_bytes":SIZE,
              "baseline_ns":a.0,"baseline_tracked_scratch":a.1,"baseline_logical_read_bytes":a.2,
              "stream_ns":b.0,"stream_tracked_scratch":b.1,"stream_logical_read_bytes":b.2,
              "exact_hash_equal":true,"network":false}));
        }
        dir.close().unwrap();assert!(fs::read_dir(&root).unwrap().next().is_none());
    }
    #[test]
    fn block_receipt_append_records_each_part_once_without_quadratic_history(){
        let scope=json!({"group_id":1,"parent_id":2,"name":"synthetic","size":1024});
        let session=json!({"store":"synthetic","key":"object","upload_id":"opaque"});
        let mut parts=Vec::new();let mut seq=0;
        for phase in ["create-armed","created"]{
            let line=block_journal_record(seq,phase,&scope,&session,&parts,None).unwrap();
            let value:Value=serde_json::from_slice(&line).unwrap();
            assert_eq!(value.get("scope").is_some(),seq==0);assert_eq!(value.get("session").is_some(),seq==1);seq+=1;
        }
        let mut total=0usize;
        for i in 1..=1024u64{
            for phase in ["part-ticket-armed","part-send-armed"]{
                let line=block_journal_record(seq,phase,&scope,&session,&parts,None).unwrap();total+=line.len();seq+=1;
                let value:Value=serde_json::from_slice(&line).unwrap();assert!(value.get("part").is_none());assert_eq!(value["next_part"],json!(i));
            }
            parts.push(json!({"part_number":i,"etag":"opaque","md5":"synthetic"}));
            let line=block_journal_record(seq,"part-observed",&scope,&session,&parts,Some(17)).unwrap();total+=line.len();seq+=1;
            let value:Value=serde_json::from_slice(&line).unwrap();assert_eq!(value["part"]["part_number"],json!(i));assert_eq!(value["part_size"],json!(17));
            assert!(value.get("part_infos").is_none()&&value.get("scope").is_none()&&value.get("session").is_none());
        }
        assert!(total<1024*512);
        assert!(block_journal_record(seq,"part-observed",&scope,&session,&parts,None).is_err());
        assert!(block_journal_record(seq,"unknown",&scope,&session,&parts,None).is_err());
    }
    #[test]
    fn upload_prehash_md5_is_optional_without_weakening_held_identity() {
        use std::io::Write;
        let bytes = vec![42u8; 65537];
        let mut held = tempfile::NamedTempFile::new().unwrap();
        let file = held.as_file_mut();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
        let size = bytes.len() as u64;
        let sha1 = hex(&protocol_digest::Sha1::digest(&bytes));
        let b3 = blake3::hash(&bytes).to_hex().to_string();
        for (need_md5, need_sha256) in [(false,false),(false,true),(true,true)] {
            let got = hash_held_file_for_upload(file, size, Some((&b3, &sha1)), need_md5, need_sha256).unwrap();
            assert_eq!(got.0, sha1);
            assert_eq!(got.1, need_sha256.then(|| hex(&protocol_digest::Sha256::digest(&bytes))));
            assert_eq!(got.3.to_hex().as_str(),b3);
            assert_eq!(got.2, need_md5.then(|| hex(&protocol_digest::Md5::digest(&bytes))));
            assert!(hash_held_file_for_upload(file, size, Some((&"0".repeat(64), &sha1)), need_md5, need_sha256).is_err());
            assert!(hash_held_file_for_upload(file, size, Some((&b3, &"0".repeat(40))), need_md5, need_sha256).is_err());
            assert!(hash_held_file_for_upload(file, size-1, None, need_md5, need_sha256).is_err());
            assert!(hash_held_file_for_upload(file, size+1, None, need_md5, need_sha256).is_err());
        }
    }
    #[test]
    fn held_direct_prehash_scratch_preserves_exact_digests_and_excess_probe(){
        use std::io::{Seek,SeekFrom,Write};
        assert_eq!(held_direct_prehash_scratch_len(0),1);
        assert_eq!(held_direct_prehash_scratch_len(1),2);
        assert_eq!(held_direct_prehash_scratch_len(4096),4097);
        assert_eq!(held_direct_prehash_scratch_len(65535),65536);
        assert_eq!(held_direct_prehash_scratch_len(u64::MAX),65536);
        for n in [0usize,1,4096,65535,65536,65537,131073]{
            let bytes:Vec<u8>=(0..n).map(|i|((i*31+i/251)%256) as u8).collect();
            let mut held=tempfile::NamedTempFile::new().unwrap();
            let mut stage=held.as_file_mut();
            stage.write_all(&bytes).unwrap();stage.sync_all().unwrap();
            let b3=blake3::hash(&bytes).to_hex().to_string();
            let sha1=hex(&protocol_digest::Sha1::digest(&bytes));let sha256=hex(&protocol_digest::Sha256::digest(&bytes));let md5=hex(&protocol_digest::Md5::digest(&bytes));
            assert_eq!(hash_held_direct_file_exact(&mut stage,n as u64,Some((&b3,&sha1))).unwrap(),(sha1.clone(),sha256,md5));
            assert_eq!(stage.stream_position().unwrap(),0);
            assert!(hash_held_direct_file_exact(&mut stage,n as u64+1,None).is_err_and(|e|e.to_string().contains("WPS direct source length changed")));
            if n>0{assert!(hash_held_direct_file_exact(&mut stage,n as u64-1,None).is_err_and(|e|e.to_string().contains("WPS direct source exceeds size")));}
            stage.seek(SeekFrom::Start(0)).unwrap();
        }
    }
    #[test]
    fn ordinary_qualified_held_stage_checks_plain_identity_before_transform_or_upload(){
        let dir=tempfile::tempdir().unwrap();
        let mut owned=tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        let plain=b"CloudSync ordinary owned stage synthetic bytes\n".repeat(4096);
        owned.write_all(&plain).unwrap();owned.flush().unwrap();owned.as_file().sync_all().unwrap();
        let size=plain.len() as u64;let hash=blake3::hash(&plain).to_hex().to_string();let sha1=hex(&protocol_digest::Sha1::digest(&plain));
        #[cfg(windows)]
        assert!(ordinary_direct_source(owned.path(),size).is_err());
        let mut held=ordinary_held_upload_source(owned.as_file(),size,false).unwrap();
        assert_eq!(hash_held_direct_file_exact(&mut held,size,Some((&hash,&sha1))).unwrap().0,sha1);
        assert_eq!(held.stream_position().unwrap(),0);
        assert!(hash_held_direct_file_exact(&mut held,size,Some((&"0".repeat(64),&sha1))).is_err());
        assert!(hash_held_direct_file_exact(&mut held,size,Some((&hash,&"0".repeat(40)))).is_err());
        drop(held);
        let transform=TransformV2::new(TransformConfigV2{compress:crate::transform::CompressModeV2::Gzip,..TransformConfigV2::default()}).unwrap();
        let (stored,stored_size)=stage_qualified_held_transform(&transform,owned.as_file(),size,&hash,&sha1,dir.path()).unwrap();
        let mut stored_file=ordinary_held_upload_source(stored.as_file(),stored_size,false).unwrap();
        let digests=hash_held_direct_file(&mut stored_file,stored_size).unwrap();
        let mut bytes=Vec::new();stored_file.read_to_end(&mut bytes).unwrap();
        assert_eq!(digests.0,hex(&protocol_digest::Sha1::digest(&bytes)));
        assert_eq!(transform.decode_bytes(&bytes).unwrap(),plain);
        assert!(stage_qualified_held_transform(&transform,owned.as_file(),size,&"0".repeat(64),&sha1,dir.path()).is_err());
        assert!(stage_qualified_held_transform(&transform,owned.as_file(),size-1,&hash,&sha1,dir.path()).is_err());
        drop(stored_file);drop(stored);drop(owned);dir.close().unwrap();
    }
    #[test]
    fn transformed_upload_outcome_uses_held_stored_digest_without_remote_claim(){
        // Real local gzip stage, not an upload or provider simulation.
        let dir=tempfile::tempdir().unwrap();
        let source=dir.path().join("plain.bin");
        let plain=b"CloudSync synthetic transformed digest fixture\n".repeat(4096);
        fs::write(&source,&plain).unwrap();
        let transform=TransformV2::new(TransformConfigV2{compress:crate::transform::CompressModeV2::Gzip,..TransformConfigV2::default()}).unwrap();
        let (stage,stored_size)=transform.encode_to_temp(&source,dir.path()).unwrap();
        #[cfg(windows)]
        assert!(ordinary_direct_source(stage.path(),stored_size).is_err(),"old path reopen unexpectedly accepted retained write handle");
        let mut held=ordinary_held_upload_source(stage.as_file(),stored_size,false).unwrap();
        let (stored_sha1,stored_sha256,stored_md5)=hash_held_direct_file(&mut held,stored_size).unwrap();
        assert_eq!(held.stream_position().unwrap(),0);
        let mut stored=Vec::new();held.read_to_end(&mut stored).unwrap();
        assert_eq!(stored.len() as u64,stored_size);
        assert_eq!(stored_sha1,hex(&protocol_digest::Sha1::digest(&stored)));
        assert_eq!(stored_sha256,hex(&protocol_digest::Sha256::digest(&stored)));
        assert_eq!(stored_md5,hex(&protocol_digest::Md5::digest(&stored)));
        assert_ne!(stored_sha1,hex(&protocol_digest::Sha1::digest(&plain)));
        let out=upload_outcome_from_held_digest(None,None,stored_size,stored_sha1.clone(),true);
        assert_eq!(out.stored_size,stored_size);assert_eq!(out.stored_sha1,stored_sha1);
        assert!(out.file.is_none()&&out.commit_identity_hint.is_none());
        let plain_contract=upload_outcome_from_held_digest(None,None,plain.len() as u64,hex(&protocol_digest::Sha1::digest(&plain)),false);
        assert_eq!(plain_contract.stored_size,plain.len() as u64);assert!(plain_contract.stored_sha1.is_empty());
        assert!(plain_contract.file.is_none()&&plain_contract.commit_identity_hint.is_none());
        let old:UploadOutcome=plain_contract.into_legacy();
        let UploadOutcome{file,stored_size,stored_sha1}=old;
        assert!(file.is_none()&&stored_size==plain.len() as u64&&stored_sha1.is_empty());
        drop(held);drop(stage);dir.close().unwrap();
    }
    #[test]
    fn block_journal_session_materialization_preserves_exact_record_bytes(){
        let key="k".repeat(8192);let store="s".repeat(8192);let upload_id="u".repeat(8192);
        let scope=json!({"group_id":1,"parent_id":2,"name":"synthetic"});
        let old=json!({"key":key,"store":store,"upload_id":upload_id});
        let parts=[json!({"part_number":1,"etag":"opaque","md5":"synthetic"})];
        let empty:&[Value]=&[];
        for (sequence,phase,observed,len) in [
            (0,"create-armed",empty,None),(1,"created",empty,None),
            (2,"parts-armed",empty,Some(2)),
            (3,"part-ticket-armed",empty,None),(4,"part-send-armed",empty,None),
            (5,"part-observed",&parts[..],Some(17)),
            (6,"part-ticket-armed",&parts[..],None),(7,"part-send-armed",&parts[..],None),
            (8,"merge-ticket-armed",&parts[..],None),(9,"merge-send-armed",&parts[..],None),
            (10,"commit-armed",&parts[..],None),(11,"commit-response-seen",&parts[..],None),
        ]{
            let current=block_journal_session_for_phase(phase,&key,&store,&upload_id);
            if phase=="created"{assert_eq!(current,old);}else{assert!(current.is_null());}
            assert_eq!(block_journal_record(sequence,phase,&scope,&current,observed,len).unwrap(),
                block_journal_record(sequence,phase,&scope,&old,observed,len).unwrap());
        }
        assert!(block_journal_record(12,"unknown",&scope,&block_journal_session_for_phase("unknown",&key,&store,&upload_id),&parts,None).is_err());
    }
    #[test]
    fn block_journal_typed_commit_and_part_metadata_budget_are_exact(){
        let empty=json!({});
        let part=json!({"part_number":1,"etag":"opaque","md5":"synthetic"});
        let seen=block_journal_record(5,"commit-response-seen",&empty,&empty,&[part.clone()],None).unwrap();
        let seen:Value=serde_json::from_slice(&seen).unwrap();
        assert!(seen.get("file_id").is_none()&&seen.get("version").is_none());
        let observed=block_journal_identity_record(6,1,12,3).unwrap();
        let observed:Value=serde_json::from_slice(&observed).unwrap();
        assert_eq!(observed["phase"],json!("commit-identity-observed"));
        assert_eq!(observed["file_id"],json!(12));assert_eq!(observed["version"],json!(3));
        assert!(block_journal_identity_record(6,1,0,3).is_err());
        assert!(block_journal_identity_record(6,1,12,0).is_err());
        assert!(block_journal_identity_record(6,0,12,3).is_err());
        let mut bytes=2usize;let mut parts=Vec::new();
        for n in 1..=1000u64{
            let p=json!({"part_number":n,"etag":format!("{n:032x}"),"md5":format!("{n:032x}")});
            bytes=block_next_metadata_bytes(bytes,parts.len(),&p).unwrap();parts.push(p);
        }
        assert_eq!(bytes,serde_json::to_vec(&parts).unwrap().len());
        let extra=serde_json::to_vec(&part).unwrap().len()+1;
        assert_eq!(block_next_metadata_bytes(WPS_BLOCK_PART_METADATA_BUDGET-extra,1,&part).unwrap(),WPS_BLOCK_PART_METADATA_BUDGET);
        assert!(block_next_metadata_bytes(WPS_BLOCK_PART_METADATA_BUDGET-extra+1,1,&part).is_err());
        assert!(block_next_metadata_bytes(usize::MAX,1,&part).is_err());
        assert!(block_next_metadata_bytes(2,10_000,&part).is_err());
    }
    #[test]
    #[ignore = "owner-qualified local journal performance fixture; no service/account"]
    fn wps_block_journal_append_vs_rewrite_performance_fixture(){
        let root=std::env::var_os("CLOUDSYNC_WPS_JOURNAL_BENCH_ROOT").map(PathBuf::from).expect("owner journal benchmark root");
        let meta=fs::symlink_metadata(&root).unwrap();
        assert!(root.is_absolute()&&meta.is_dir()&&!meta.file_type().is_symlink()&&fs::read_dir(&root).unwrap().next().is_none());
        #[cfg(windows)]{
            use std::os::windows::fs::MetadataExt;
            assert_eq!(meta.file_attributes()&0x400,0);
        }
        let dir=tempfile::tempdir_in(&root).unwrap();
        let run=|count:u64,append:bool,round:u64|->Result<(u128,u64,u64,u64)>{
            let path=dir.path().join(format!("journal-{count}-{round}-{}",if append{"append"}else{"rewrite"}));
            let mut opts=fs::OpenOptions::new();opts.create_new(true).read(true).write(true);
            if append{opts.append(true);}
            let mut file=opts.open(&path)?;
            let scope=json!({"group_id":1,"parent_id":2,"name":"synthetic","size":count*10*1024*1024,
                "sha1":"a".repeat(40),"blake3":"b".repeat(64)});
            let session=json!({"key":"synthetic-object","store":"synthetic-store","upload_id":"synthetic-session"});
            let mut parts=Vec::<Value>::new();let mut seq=0u64;let mut logical_bytes=0u64;let mut writes=0u64;
            let started=Instant::now();
            let mut record=|file:&mut File,phase:&str,parts:&[Value],part_size:Option<u64>|->Result<()>{
                let bytes=if append{
                    block_journal_record(seq,phase,&scope,&session,parts,part_size)?
                }else{
                    // Exact older serialization pattern: full scope/session
                    // and accumulated part_infos at every durable boundary.
                    serde_json::to_vec(&json!({"phase":phase,"group_id":1,"parent_id":2,"name":"synthetic",
                        "size":count*10*1024*1024,"sha1":"a".repeat(40),"blake3":"b".repeat(64),
                        "key":"synthetic-object","store":"synthetic-store","upload_id":"synthetic-session","part_infos":parts}))?
                };
                if !append{file.seek(SeekFrom::Start(0))?;file.set_len(0)?;}
                file.write_all(&bytes)?;file.flush()?;file.sync_all()?;
                logical_bytes=logical_bytes.checked_add(bytes.len() as u64).context("journal byte total overflow")?;
                writes+=1;seq+=1;Ok(())
            };
            record(&mut file,"create-armed",&parts,None)?;record(&mut file,"created",&parts,None)?;
            for number in 1..=count{
                record(&mut file,"part-ticket-armed",&parts,None)?;
                record(&mut file,"part-send-armed",&parts,None)?;
                parts.push(json!({"part_number":number,"etag":format!("{number:032x}"),"md5":format!("{number:032x}")}));
                record(&mut file,"part-observed",&parts,Some(10*1024*1024))?;
            }
            for phase in ["merge-ticket-armed","merge-send-armed","commit-armed","commit-response-seen"]{record(&mut file,phase,&parts,None)?;}
            drop(record);
            let elapsed=started.elapsed().as_nanos();let final_len=file.metadata()?.len();
            ensure!(writes==3*count+6,"journal boundary count differs");
            file.seek(SeekFrom::Start(0))?;
            if append{
                use std::io::BufRead;
                let mut seen=0u64;let mut observed=0u64;let mut last=Value::Null;
                for line in std::io::BufReader::new(&mut file).lines(){
                    let value:Value=serde_json::from_str(&line?)?;
                    ensure!(value.get("sequence").and_then(Value::as_u64)==Some(seen),"journal sequence differs");
                    if value.get("phase").and_then(Value::as_str)==Some("part-observed"){
                        observed+=1;ensure!(value.pointer("/part/part_number").and_then(Value::as_u64)==Some(observed),"journal part ordinal differs");
                    }
                    seen+=1;last=value;
                }
                ensure!(seen==writes&&observed==count&&last.get("phase").and_then(Value::as_str)==Some("commit-response-seen")&&final_len==logical_bytes,"append journal readback differs");
            }else{
                let value:Value=serde_json::from_reader(&mut file)?;
                ensure!(value.get("phase").and_then(Value::as_str)==Some("commit-response-seen")&&
                    value.get("part_infos").and_then(Value::as_array).is_some_and(|v|v.len() as u64==count),
                    "rewrite journal readback differs");
            }
            drop(file);fs::remove_file(path)?;
            Ok((elapsed,logical_bytes,writes,final_len))
        };
        for count in [100u64,1000]{
            for round in 0..2{
                let (old,new)=if round==0{(run(count,false,round).unwrap(),run(count,true,round).unwrap())}
                    else{let new=run(count,true,round).unwrap();(run(count,false,round).unwrap(),new)};
                assert_eq!(old.2,new.2);assert!(new.1<old.1);
                println!("WPS_LOCAL_JOURNAL_BENCH {}",json!({"parts":count,"round":round,
                    "rewrite_ns":old.0,"rewrite_logical_written_bytes":old.1,"rewrite_syncs":old.2,"rewrite_final_bytes":old.3,
                    "append_ns":new.0,"append_logical_written_bytes":new.1,"append_syncs":new.2,"append_final_bytes":new.3,
                    "readback_verified":true,"network":false}));
            }
        }
        dir.close().unwrap();assert!(fs::read_dir(&root).unwrap().next().is_none());
    }
    #[test]
    fn saved_seed_only_provider_storage_fault_is_typed_and_redacted(){
        let all=[SeedOnlyStorageFault::UrlUnqualified,SeedOnlyStorageFault::TicketUnsupported,SeedOnlyStorageFault::AddressUnqualified,
            SeedOnlyStorageFault::ConnectionUnavailable,SeedOnlyStorageFault::Timeout,SeedOnlyStorageFault::RequestFailed,SeedOnlyStorageFault::HttpRejected,
            SeedOnlyStorageFault::BytesUnverified,SeedOnlyStorageFault::TicketInitUnverified,SeedOnlyStorageFault::DownloadUrlUnverified,
            SeedOnlyStorageFault::StorageResponseUnverified,SeedOnlyStorageFault::CommitRequestUnverified,SeedOnlyStorageFault::CommitResponseIdentityUnverified,SeedOnlyStorageFault::LocalSourceUnverified,SeedOnlyStorageFault::SessionUnverified];
        let mut keys=BTreeSet::new();
        for fault in all{
            let e=seed_only_dynamic_check(false,fault).unwrap_err();
            assert_eq!(e.downcast_ref::<SeedOnlyStorageFault>(),Some(&fault));assert_eq!(e.to_string(),fault.key());
            assert!(keys.insert(fault.key()));
        }
        let error=seed_only_dynamic_api_error(anyhow!("synthetic secret-shaped error"),SeedOnlyStorageFault::TicketInitUnverified);
        assert_eq!(error.to_string(),"ticket-init-unverified");
        let bad=seed_only_provider_public_addresses(&["127.0.0.1:443".parse().unwrap()]).unwrap_err();
        assert_eq!(bad.downcast_ref::<SeedOnlyStorageFault>(),Some(&SeedOnlyStorageFault::AddressUnqualified));
    }
    #[test]
    fn saved_seed_only_provider_signed_ticket_is_url_only_without_credential_fields(){
        use base64::{engine::general_purpose::STANDARD,Engine as _};
        let bytes=b"synthetic";let size=bytes.len() as u64;let md5=STANDARD.encode(protocol_digest::Md5::digest(bytes));
        let mut ticket=UploadTicket{method:"PUT".into(),url:"https://fixture.invalid/synthetic".into(),..Default::default()};
        assert!(!check_seed_only_provider_signed_ticket(&ticket,"PUT",size,&md5).unwrap());
        ticket.request.headers.insert("Content-Type".into(),"application/octet-stream".into());
        ticket.request.headers.insert("content-length".into(),size.to_string());
        ticket.request.headers.insert("Content-MD5".into(),md5.clone());
        assert!(check_seed_only_provider_signed_ticket(&ticket,"PUT",size,&md5).unwrap());
        ticket.request.headers.insert("content-length".into(),"0".into());
        assert!(check_seed_only_provider_signed_ticket(&ticket,"PUT",size,&md5).is_err());
        ticket.request.headers.insert("content-length".into(),size.to_string());
        ticket.request.headers.insert("Content-MD5".into(),"unrelated".into());
        assert!(check_seed_only_provider_signed_ticket(&ticket,"PUT",size,&md5).is_err());
        ticket.request.headers.clear();
        ticket.request.headers.insert("X-Fixture-Token".into(),"synthetic".into());
        assert!(check_seed_only_provider_signed_ticket(&ticket,"PUT",size,&md5).is_err());
        ticket.request.headers.clear();
        ticket.request.form_data.insert("policy".into(),"synthetic".into());
        assert!(check_seed_only_provider_signed_ticket(&ticket,"PUT",size,&md5).is_err());
        ticket.request.form_data.clear();
        ticket.method="POST".into();assert!(check_seed_only_provider_signed_ticket(&ticket,"POST",size,&md5).is_err());
        ticket.method="PUT".into();ticket.url="x".repeat(16385);
        assert!(check_seed_only_provider_signed_ticket(&ticket,"PUT",size,&md5).is_err());
    }
    #[test]
    fn saved_seed_only_provider_signed_policy_and_public_pin_are_closed(){
        assert!(seed_only_provider_signed_policy(&[],true).is_ok());
        assert!(seed_only_provider_signed_policy(&["fixture.invalid".into()],true).is_err());
        assert!(seed_only_provider_signed_policy(&["fixture.invalid".into()],false).is_ok());
        let parse=|s:&str|s.parse::<std::net::SocketAddr>().unwrap();
        // These are literal data to the pure address checker, never connections.
        assert!(seed_only_provider_public_addresses(&[]).is_err());
        assert!(seed_only_provider_public_addresses(&[parse("8.8.8.8:443")]).is_ok());
        assert!(seed_only_provider_public_addresses(&[parse("8.8.8.8:443"),parse("127.0.0.1:443")]).is_err());
        for s in ["8.8.8.8:444","10.0.0.1:443","169.254.1.1:443","100.64.0.1:443","192.88.99.1:443","[::1]:443","[::ffff:8.8.8.8]:443","[2001:db8::1]:443","[2002::1]:443","[3fff::1]:443"]{
            assert!(seed_only_provider_public_addresses(&[parse(s)]).is_err());
        }
        assert!(seed_only_provider_public_addresses(&vec![parse("8.8.8.8:443");33]).is_err());
        for url in ["http://fixture.invalid/","https://fixture.invalid:444/","https://user@fixture.invalid/","https://fixture.invalid/#part","https://127.0.0.1/"]{
            assert!(seed_only_storage_host(url).is_err());
        }
    }
    #[test]
    fn saved_seed_only_upload_payload_and_ticket_shape_are_bounded(){
        use std::io::Cursor;
        let data=b"owned synthetic";let hash=blake3::hash(data).to_hex().to_string();
        assert_eq!(read_seed_only_upload_payload(Cursor::new(data.as_slice()),data.len() as u64,&hash).unwrap().as_slice(),data.as_slice());
        assert!(read_seed_only_upload_payload(Cursor::new(data.as_slice()),data.len() as u64,&"0".repeat(64)).is_err());
        let mut over=Cursor::new(b"owned synthetic extra");assert!(read_seed_only_upload_payload(&mut over,data.len() as u64,&hash).is_err());assert_eq!(over.position(),data.len() as u64+1);
        assert!(read_seed_only_upload_payload(Cursor::new(data.as_slice()),SEED_ONLY_MAX_UPLOAD_BYTES,&hash).is_err());
        let mut ticket=UploadTicket{method:"PUT".into(),url:"https://fixture.invalid/only".into(),..Default::default()};
        ticket.request.headers.insert("X-Fixture-Tag".into(),"synthetic".into());
        assert!(check_seed_only_upload_ticket(&ticket,"PUT").is_ok());
        for name in ["Host","Cookie","Authorization","Proxy-Authorization","X-Forwarded-Host","Transfer-Encoding","Content-Type","Content-Length","User-Agent"]{
            ticket.request.headers.insert(name.into(),"synthetic".into());assert!(check_seed_only_upload_ticket(&ticket,"PUT").is_err());ticket.request.headers.remove(name);
        }
        ticket.request.headers.insert("x-fixture-tag".into(),"synthetic".into());
        assert!(check_seed_only_upload_ticket(&ticket,"PUT").is_err());ticket.request.headers.remove("x-fixture-tag");
        ticket.method="POST".into();ticket.request.form_data.insert("policy".into(),"synthetic".into());
        assert!(check_seed_only_upload_ticket(&ticket,"POST").is_ok());
        ticket.request.form_data.insert("FiLe".into(),"forbidden".into());assert!(check_seed_only_upload_ticket(&ticket,"POST").is_err());
        ticket.request.form_data.remove("FiLe");ticket.request.form_data.insert("Policy".into(),"duplicate".into());
        assert!(check_seed_only_upload_ticket(&ticket,"POST").is_err());
    }
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[test]
    fn bound_policy_account_read_uses_only_current_cookie_get_and_refuses_foreign()->Result<()>{
        use std::io::{BufRead,BufReader,Write};
        let listener=std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let client=WpsClient::from_owned_loopback_fixture(&listener)?;
        // No admitted witness: refuse before any network traffic.
        assert!(client.observe_bound_sync_account_ids().is_err());
        let owned=listener.try_clone()?;
        let worker=std::thread::spawn(move||->Result<()>{
            let deadline=std::time::Instant::now()+Duration::from_secs(8);
            for user in [5,5,6]{
                let (mut stream,_)=loop{
                    match owned.accept(){
                        Ok(pair)=>break pair,
                        Err(e)if e.kind()==std::io::ErrorKind::WouldBlock&&std::time::Instant::now()<deadline=>
                            std::thread::sleep(Duration::from_millis(5)),
                        Err(e)=>return Err(e.into()),
                    }
                };
                // On Windows the accepted connection inherits the mode of the listener.
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                let mut reader=BufReader::new(&stream);let mut line=String::new();reader.read_line(&mut line)?;
                ensure!(line.starts_with("GET /api/v3/islogin "),"unexpected policy account method or target");
                let mut has_cookie=false;
                loop{line.clear();reader.read_line(&mut line)?;if line=="\r\n"||line.is_empty(){break}
                    if line.to_ascii_lowercase().starts_with("cookie:"){has_cookie=line.contains("kso_sid=fixture-fixed");}
                }
                ensure!(has_cookie,"actual fixture account cookie absent");drop(reader);
                let body=serde_json::json!({"result":"ok","userid":user,"companyid":7,"is_company_account":true}).to_string();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body)?;
                stream.flush()?;
            }
            Ok(())
        });
        // Fixture startup bypasses bound production authentication; use the
        // identical strict actual account observation to establish its witness.
        let admitted=client.observe_sync_account(&client.cookie_header())?;
        *client.sync_account.lock().unwrap()=Some(admitted);
        let before=client.cookie_header();
        assert_eq!(client.observe_bound_sync_account_ids()?,(5,7));
        assert!(client.observe_bound_sync_account_ids().is_err());
        assert!(client.check_bound_sync_session().is_err());
        assert!(client.observe_bound_sync_account_ids().is_err());
        assert_eq!(client.cookie_header(),before);
        worker.join().expect("owned policy account fixture")?;
        assert!(matches!(listener.accept(),Err(e)if e.kind()==std::io::ErrorKind::WouldBlock));
        Ok(())
    }

    #[test]
    fn sync_account_witness_rejects_default_duplicate_or_wrong_identity() {
        let good=qualified_sync_account(br#"{"result":"ok","userid":5,"companyid":7,"is_company_account":true}"#).unwrap();
        let mut old=LoginInfo{userid:5,companyid:7,is_company_account:true,..Default::default()};
        assert!(good.matches(&old));
        old.userid=6; assert!(!good.matches(&old)); old.userid=5;
        old.companyid=0; assert!(!good.matches(&old));
        old.companyid=7; old.is_company_account=false; assert!(!good.matches(&old));
        for bad in [
            br#"{"result":"ok","companyid":7,"is_company_account":true}"#.as_slice(),
            br#"{"result":"ok","userid":0,"companyid":7,"is_company_account":true}"#,
            br#"{"result":"ok","userid":5,"userid":6,"companyid":7,"is_company_account":true}"#,
            br#"{"result":"ok","userid":5,"companyid":0,"is_company_account":true}"#,
            br#"{"result":"ok","userid":5,"companyid":7}"#,
            br#"{"result":"userNotLogin","userid":5,"companyid":7,"is_company_account":true}"#,
        ] { assert!(qualified_sync_account(bad).is_err()); }
        assert!(qualified_sync_account(br#"{"result":"ok","userid":5,"companyid":0,"is_company_account":false}"#).is_ok());
    }

    #[test]
    fn saved_seed_only_metadata_response_is_bounded_and_complete(){
        use std::io::Cursor;
        let exact=b"{\"result\":\"ok\"}";
        assert_eq!(read_seed_only_metadata_body(Cursor::new(exact.as_slice()),Some(exact.len() as u64)).unwrap().as_slice(),exact.as_slice());
        assert_eq!(read_seed_only_metadata_body(Cursor::new(exact.as_slice()),None).unwrap().as_slice(),exact.as_slice());
        assert!(read_seed_only_metadata_body(Cursor::new(exact.as_slice()),Some(exact.len() as u64+1)).is_err());
        assert!(read_seed_only_metadata_body(Cursor::new(exact.as_slice()),Some(1)).is_err());
        assert!(read_seed_only_metadata_body(Cursor::new(exact.as_slice()),Some(SEED_ONLY_MAX_METADATA_BYTES+1)).is_err());
        let bytes=vec![b'x';SEED_ONLY_MAX_METADATA_BYTES as usize+1];
        let mut cursor=Cursor::new(bytes);
        assert!(read_seed_only_metadata_body(&mut cursor,None).is_err());
        assert_eq!(cursor.position(),SEED_ONLY_MAX_METADATA_BYTES+1);
        let mut exact_cap=Cursor::new(vec![b'x';SEED_ONLY_MAX_METADATA_BYTES as usize]);
        assert_eq!(read_seed_only_metadata_body(&mut exact_cap,Some(SEED_ONLY_MAX_METADATA_BYTES)).unwrap().len() as u64,SEED_ONLY_MAX_METADATA_BYTES);
        struct Interrupted;
        impl Read for Interrupted{
            fn read(&mut self,_:&mut [u8])->std::io::Result<usize>{Err(std::io::Error::other("synthetic secret-shaped text must not escape"))}
        }
        let failure=read_seed_only_metadata_body(Interrupted,None).unwrap_err();
        assert_eq!(failure.to_string(),"saved-seed metadata response read failed");
        let auth=seed_only_safe_api_error(401,"TokenExpired");
        assert_eq!((auth.status,auth.result.as_str(),auth.message.as_str()),(401,"TokenExpired",""));
        let unknown=seed_only_safe_api_error(403,"synthetic secret-shaped result");
        assert_eq!((unknown.status,unknown.result.as_str(),unknown.message.as_str()),(403,"HTTP 403",""));
    }
    #[test]
    fn saved_seed_only_transform_check_never_reads_dormant_key_sources(){
        struct ModeOnly{compress:bool,rules:bool}
        impl WpsConfig for ModeOnly{
            fn backend(&self)->&str{"wps"}
            fn option(&self,key:&str)->Option<&str>{
                match key{
                    "transform_encrypt"=>Some("false"),
                    "transform_compress"=>if self.compress{Some("gzip")}else{None},
                    "transform_compress_level"=>None,
                    "transform_rules"=>if self.rules{Some(r#"[{"kind":"directory","path":"Vault","patch":{"compress":"gzip"}}]"#)}else{None},
                    _=>panic!("seed-only transform check accessed unrelated option: {key}"),
                }
            }
            fn credential(&self,_:&str)->Option<&str>{panic!("seed-only transform check accessed a credential getter")}
        }
        assert!(ensure_seed_only_transform_disabled(&ModeOnly{compress:false,rules:false}).is_ok());
        assert!(ensure_seed_only_transform_disabled(&ModeOnly{compress:true,rules:false}).is_err());
        assert!(ensure_seed_only_transform_disabled(&ModeOnly{compress:false,rules:true}).is_err());
    }
    #[test]
    fn saved_seed_only_storage_authority_is_closed_without_exact_approval(){
        assert_eq!(seed_only_storage_host("https://fixture.invalid:443/path?synthetic=1").unwrap(),"fixture.invalid");
        for url in ["http://fixture.invalid/path","https://fixture.invalid:444/path","https://user@fixture.invalid/path",
            "https://fixture.invalid/path#fragment","https://127.0.0.1/path","https://localhost/path"]{
            assert!(seed_only_storage_host(url).is_err());
        }
        assert!(seed_only_approved_authorities(&[]).unwrap().is_empty());
        assert!(seed_only_approved_authorities(&["fixture.invalid".into(),"fixture.invalid".into()]).is_err());
        for invalid in ["fixture.invalid:443","fixture.invalid/path","Fixture.invalid","127.0.0.1"]{
            assert!(seed_only_approved_authorities(&[invalid.into()]).is_err());
        }
        assert!(!seed_only_public_address("127.0.0.1".parse().unwrap()));
        assert!(!seed_only_public_address("10.0.0.1".parse().unwrap()));
        assert!(!seed_only_public_address("::1".parse().unwrap()));
        assert!(!seed_only_public_address("fc00::1".parse().unwrap()));
    }
    #[test]
    fn saved_seed_only_ephemeral_never_adopts_or_writes_plaintext_cache_or_fallback(){
        let dir=tempfile::tempdir().unwrap();
        let reference=format!("CLOUDSYNC_UI_STORAGE_{}","a".repeat(32));
        let config=crate::Config::wps().with_cookie_env(&reference)
            .with_option("wps_email","fixture@example.test")
            .with_option("wps_password","synthetic-not-a-real-password");
        let seed="wps_sid=synthetic-seed; kso_sid=synthetic-kso";
        let cache=dir.path().join("wps-session.json");
        let previous=serde_json::to_vec(&serde_json::json!({"source_hash":blake3::hash(seed.as_bytes()).to_hex().to_string(),
            "cookie":"wps_sid=synthetic-old-cache"})).unwrap();
        fs::write(&cache,&previous).unwrap();
        let client=WpsClient::from_config_policy(&config,Some(dir.path()),true,|name|{
            assert_eq!(name,reference);Ok(seed.to_owned())
        }).unwrap();
        assert_eq!(client.cookie_header(),seed);
        assert!(client.wps_email.is_none()&&client.nwafu.is_none()&&client.seed_only_ephemeral);
        assert_eq!(client.state_path.as_ref(),Some(&cache));
        client.save_session("wps_sid=synthetic-rotation").unwrap();
        assert_eq!(fs::read(&cache).unwrap(),previous);
        assert!(client.refresh_session().is_err());
        *client.next_refresh.lock().unwrap()=std::time::UNIX_EPOCH;
        assert!(client.ensure_fresh().is_err());
        assert!(WpsClient::from_config_policy(&config,Some(dir.path()),true,|_|Ok(" ".into())).is_err());
        assert!(WpsClient::from_config_policy(&config,Some(dir.path()),true,|_|Err(anyhow!("synthetic missing"))).is_err());
        let absent=crate::Config::wps().with_option("wps_email","fixture@example.test").with_option("wps_password","synthetic");
        assert!(WpsClient::from_config_policy(&absent,Some(dir.path()),true,|_|panic!("no managed seed must not use reader")).is_err());
        let inline=config.clone().with_option("cookie","synthetic-inline");
        assert!(WpsClient::from_config_policy(&inline,Some(dir.path()),true,|_|panic!("inline must not use reader")).is_err());
        let override_endpoint=config.clone().with_option("drive_base","https://fixture.invalid");
        assert!(WpsClient::from_config_policy(&override_endpoint,Some(dir.path()),true,|_|panic!("alternate endpoint must not read seed")).is_err());
        assert_eq!(fs::read(&cache).unwrap(),previous);
        let empty=tempfile::tempdir().unwrap();
        let other=WpsClient::from_config_policy(&config,Some(empty.path()),true,|_|Ok(seed.to_owned())).unwrap();
        other.save_session("synthetic").unwrap();assert!(!empty.path().join("wps-session.json").exists());
    }

    #[test]
    fn nwafu_credential_mode_reuses_persisted_session_without_login() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::Config::wps()
            .with_option("nwafu_username", "20260001")
            .with_option("nwafu_password", "pw")
            .with_option("nwafu_totp_secret", "BASE32SECRET");
        let source = format!("nwafu-login-v1:20260001:{DEFAULT_ACCOUNT}");
        let source_hash = blake3::hash(source.as_bytes()).to_hex().to_string();
        fs::write(dir.path().join("wps-session.json"), serde_json::json!({
            "source_hash": source_hash,
            "cookie": "wps_sid=persisted-cookie; kso_sid=persisted-kso",
        }).to_string()).unwrap();
        let client=WpsClient::from_config_policy_with_login(&config,Some(dir.path()),false,|_|panic!("unexpected configured seed"),|_,_|panic!("legacy matched cache must not call login")).unwrap();
        assert_eq!(client.cookie_header(), "wps_sid=persisted-cookie; kso_sid=persisted-kso");
    }

    #[test]
    fn wps_email_credential_mode_reuses_persisted_session_without_login() {
        let dir = tempfile::tempdir().unwrap();
        let missing_helper = dir.path().join("missing-helper.mjs");
        let config = crate::Config::wps()
            .with_option("wps_email", "User@Example.Test")
            .with_option("wps_password", "pw")
            .with_option("wps_email_helper", missing_helper.to_string_lossy().as_ref());
        let source = format!("wps-email-login-v1:user@example.test:{DEFAULT_ACCOUNT}");
        let source_hash = blake3::hash(source.as_bytes()).to_hex().to_string();
        fs::write(
            dir.path().join("wps-session.json"),
            serde_json::json!({
                "source_hash": source_hash,
                "cookie": "wps_sid=persisted-email-cookie; kso_sid=persisted-email-kso",
            })
            .to_string(),
        )
        .unwrap();
        let client=WpsClient::from_config_policy_with_login(&config,Some(dir.path()),false,|_|panic!("unexpected configured seed"),|_,_|panic!("legacy matched cache must not call login")).unwrap();
        assert_eq!(client.cookie_header(), "wps_sid=persisted-email-cookie; kso_sid=persisted-email-kso");

        // A session persisted for another email is not reused: the helper is
        // invoked (and here fails because the explicit path is missing).
        let other = crate::Config::wps()
            .with_option("wps_email", "other@example.test")
            .with_option("wps_password", "pw-UNIQUE")
            .with_option("wps_email_helper", missing_helper.to_string_lossy().as_ref());
        let error=WpsClient::from_config_policy_with_login(&other,Some(dir.path()),false,|_|panic!("unexpected configured seed"),|email,nwafu|{
            assert!(email.is_some()&&nwafu.is_none());
            Err(anyhow!("initial WPS native email/password login failed"))
        }).err().expect("different email must not reuse the session");
        let message = format!("{error:#}");
        assert!(message.contains("initial WPS native email/password login failed"), "{message}");
        assert!(!message.contains("pw-UNIQUE"), "{message}");
    }

    #[test]
    fn legacy_rapid_lookup_unsupported_endpoint_retains_error_text_without_request(){
        // Inert inline fake seed, no state path, no environment credential,
        // no login: unsupported custom endpoint fails before client/request.
        let config=crate::Config::wps().with_option("cookie","wps_sid=synthetic-rapid-gate")
            .with_option("drive_base","https://fixture.invalid");
        let client=WpsClient::from_config_policy_with_login(&config,None,false,
            |_|panic!("unexpected seed reader"),|_,_|panic!("unexpected login")).unwrap();
        assert!(!client.is_owned_loopback_fixture());
        assert!(client.state_path.is_none());
        let error=match client.rapid_upload_lookup(1,"","",""){
            Err(error)=>error,Ok(_)=>panic!("unsupported endpoint was not rejected"),
        };
        assert_eq!(error.to_string(),"WPS rapid lookup endpoint unavailable");
    }
    #[test]
    fn checked_client_defers_synthetic_login_persistence_until_binding_is_accepted(){
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("wps-session.json");
        let original=br#"{"source_hash":"other","cookie":"synthetic-prior"}"#;
        fs::write(&path,original).unwrap();
        let config=crate::Config::wps().with_option("wps_email","synthetic@example.test")
            .with_option("wps_password","synthetic");
        let open=|accept:bool|WpsClient::open_with_session_check(&config,Some(dir.path()),false,
            |_|panic!("unexpected seed"),|_,_|Ok("synthetic-replacement".into()),|client|{
                assert!(client.state_path.is_none());
                client.save_session("not-yet-verified")?;
                assert_eq!(fs::read(&path)?,original);
                ensure!(accept,"fixture binding rejected");
                Ok(())
            });
        assert!(open(false).is_err());
        assert_eq!(fs::read(&path).unwrap(),original);
        let client=open(true).unwrap();
        assert_eq!(client.state_path.as_ref(),Some(&path));
        let stored:SessionFile=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored.cookie,"synthetic-replacement");
        assert_eq!(stored.source_hash,client.source_hash);
    }
    #[test]
    fn legacy_explicit_state_dir_persists_and_reuses_same_fake_json_shape(){
        let dir=tempfile::tempdir().unwrap();
        let config=crate::Config::wps().with_option("cookie","wps_sid=synthetic-original-seed");
        let fresh=WpsClient::from_config_policy_with_login(&config,Some(dir.path()),false,|_|panic!("unexpected seed"),|_,_|panic!("configured cookie must win")).unwrap();
        assert_eq!(fresh.cookie_header(),"wps_sid=synthetic-original-seed");
        // Simulate a successful renewal with an inert fake rotated token.
        fresh.set_cookie("wps_sid=synthetic-rotated".into());
        fresh.save_session("wps_sid=synthetic-rotated").unwrap();
        drop(fresh);
        let json:Value=serde_json::from_slice(&fs::read(dir.path().join("wps-session.json")).unwrap()).unwrap();
        assert_eq!(json.as_object().unwrap().len(),2);
        assert_eq!(json["source_hash"].as_str(),Some(blake3::hash(b"wps_sid=synthetic-original-seed").to_hex().as_str()));
        assert_eq!(json["cookie"].as_str(),Some("wps_sid=synthetic-rotated"));
        let reopened=WpsClient::from_config_policy_with_login(&config,Some(dir.path()),false,|_|panic!("unexpected seed"),|_,_|panic!("matching cache must not call login")).unwrap();
        assert_eq!(reopened.cookie_header(),"wps_sid=synthetic-rotated");
        assert!(!WpsClient::from_config_policy_with_login(&config,None,false,|_|panic!("unexpected seed"),|_,_|panic!("configured cookie must win")).unwrap().state_path.is_some());
    }
    #[test]
    fn readonly_session_cache_uses_actual_matching_cache_without_persisting_or_login(){
        let d=tempfile::tempdir().unwrap();
        let path=d.path().join("wps-session.json");
        let configured="wps_sid=synthetic-original";
        let config=crate::Config::wps().with_option("cookie",configured);
        let cache=SessionFile{source_hash:blake3::hash(configured.as_bytes()).to_hex().to_string(),cookie:"wps_sid=synthetic-rotated".into()};
        let original=serde_json::to_vec(&cache).unwrap();fs::write(&path,&original).unwrap();
        let client=WpsClient::from_config_with_readonly_session_cache_and_secret_resolver(&config,d.path(),|_,_|Ok(None)).unwrap();
        assert_eq!(client.cookie_header(),"wps_sid=synthetic-rotated");assert!(client.state_path.is_none());
        client.save_session("wps_sid=synthetic-never-persist").unwrap();
        assert_eq!(fs::read(&path).unwrap(),original);
        assert_eq!(fs::read_dir(d.path()).unwrap().count(),1);
        let foreign=SessionFile{source_hash:"foreign".into(),cookie:"wps_sid=foreign".into()};
        let foreign_bytes=serde_json::to_vec(&foreign).unwrap();fs::write(&path,&foreign_bytes).unwrap();
        assert!(WpsClient::from_config_with_readonly_session_cache_and_secret_resolver(&config,d.path(),|_,_|Ok(None)).is_err());
        assert_eq!(fs::read(&path).unwrap(),foreign_bytes);
        fs::remove_file(&path).unwrap();
        let empty=crate::Config::wps().with_option("wps_email","fixture@example.invalid").with_option("wps_password","synthetic");
        let absent=WpsClient::open_with_session_cache_policy(&empty,Some(d.path()),false,|_|panic!("seed"),|_,_|panic!("readonly must not login"),|_,_|Ok(None),|_|Ok(()),false);
        assert!(absent.is_err());assert!(fs::read_dir(d.path()).unwrap().next().is_none());
    }

    #[test]
    fn from_config_with_secret_resolver_resolves_cookie_without_env() {
        let env_name = "CLOUDSYNC_UI_STORAGE_UNIT_TEST_MISSING_COOKIE_ENV";
        let config = crate::Config::wps().with_cookie_env(env_name);
        let client = WpsClient::from_config_with_secret_resolver(&config, None, |key, name| {
            if key == "cookie" && name == env_name {
                Ok(Some("wps_sid=resolver-cookie-ok".into()))
            } else {
                Ok(None)
            }
        })
        .expect("custom resolver must supply credentials.cookie without env var");
        assert_eq!(client.cookie_header(), "wps_sid=resolver-cookie-ok");
    }

    #[test]
    fn explicit_cookie_wins_over_wps_email_credentials() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::Config::wps()
            .with_option("cookie", "wps_sid=explicit-cookie; kso_sid=explicit-kso")
            .with_option("wps_email", "user@example.test")
            .with_option("wps_password", "pw")
            .with_option("wps_email_helper", dir.path().join("missing-helper.mjs").to_string_lossy().as_ref());
        let client = WpsClient::from_config(&config, None).unwrap();
        assert_eq!(client.cookie_header(), "wps_sid=explicit-cookie; kso_sid=explicit-kso");
    }

    #[test]
    fn auth_source_resolution_ignores_partial_lower_modes_and_keeps_explicit_cookie_errors() {
        // Parallel email tests change the fallback variables. Run these assertions
        // alone so a partial configuration stays partial throughout the test.
        const CHILD: &str = "CLOUDSYNC_TEST_AUTH_RESOLUTION_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let module = module_path!().split_once("::").unwrap().1;
            let name = format!("{module}::auth_source_resolution_ignores_partial_lower_modes_and_keeps_explicit_cookie_errors");
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--format", "pretty"])
                .env(CHILD, "1")
                .env_remove("CLOUDSYNC_WPS_COOKIE")
                .env_remove("CLOUDSYNC_TEST_MISSING_COOKIE_ENV_7f3a")
                .env_remove("WPS_EMAIL")
                .env_remove("WPS_PASSWORD")
                .env_remove("CLOUDSYNC_WPS_EMAIL_HELPER")
                .env_remove("CLOUDSYNC_WPS_EMAIL_HEADLESS")
                .env_remove("CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS")
                .env_remove("NWAFU_USERNAME")
                .env_remove("NWAFU_PASSWORD")
                .env_remove("NWAFU_TOTP_SECRET")
                .output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success() && stdout.contains("1 passed"),
                "{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
            return;
        }

        // A selected cookie ignores partial email and partial NWAFU leftovers.
        let cookie_with_partials = crate::Config::wps()
            .with_option("cookie", "wps_sid=explicit-cookie; kso_sid=explicit-kso")
            .with_option("wps_email", "user@example.test")
            .with_option("nwafu_username", "student");
        let sources = resolve_auth_sources(&cookie_with_partials).unwrap();
        assert_eq!(sources.configured_cookie.as_deref(), Some("wps_sid=explicit-cookie; kso_sid=explicit-kso"));
        assert!(sources.wps_email.is_none() && sources.nwafu.is_none());

        // Complete email ignores a partial NWAFU leftover.
        let email_with_partial_nwafu = crate::Config::wps()
            .with_option("wps_email", "user@example.test")
            .with_option("wps_password", "pw")
            .with_option("nwafu_username", "student");
        let sources = resolve_auth_sources(&email_with_partial_nwafu).unwrap();
        assert!(sources.configured_cookie.is_none());
        assert_eq!(sources.wps_email.as_ref().map(|request| request.email.as_str()), Some("user@example.test"));
        assert!(sources.nwafu.is_none());

        // Partial email does not mask a complete NWAFU mode (Go-compatible).
        let nwafu_with_partial_email = crate::Config::wps()
            .with_option("wps_email", "user@example.test")
            .with_option("nwafu_username", "student")
            .with_option("nwafu_password", "pw")
            .with_option("nwafu_totp_secret", "BASE32SECRET");
        let sources = resolve_auth_sources(&nwafu_with_partial_email).unwrap();
        assert!(sources.wps_email.is_none());
        assert_eq!(sources.nwafu.as_ref().map(|request| request.username.as_str()), Some("student"));

        // A missing explicit cookie env var errors instead of falling through.
        let missing_cookie_env = crate::Config::wps()
            .with_option("wps_email", "user@example.test")
            .with_option("wps_password", "pw")
            .with_cookie_env("CLOUDSYNC_TEST_MISSING_COOKIE_ENV_7f3a");
        let error = resolve_auth_sources(&missing_cookie_env).err().expect("missing explicit cookie env must error");
        let message = format!("{error:#}");
        assert!(message.contains("missing WPS credential environment variable CLOUDSYNC_TEST_MISSING_COOKIE_ENV_7f3a"), "{message}");

        // No cookie and no complete credential set: report the partial error.
        let partial_email = crate::Config::wps().with_option("wps_email", "user@example.test");
        assert!(resolve_auth_sources(&partial_email).unwrap_err().to_string().contains("wps_password"));
        let partial_nwafu = crate::Config::wps().with_option("nwafu_username", "student");
        assert!(resolve_auth_sources(&partial_nwafu).unwrap_err().to_string().contains("nwafu_password"));
    }
}


#[cfg(test)]
mod strict_directory_collector_tests {
    use super::StrictDirectoryCollector;
    use serde_json::json;
    // The wizard's folder-only result is not a raw-directory emptiness observation.
    #[test]
    fn collector_distinguishes_folder_only_view_from_terminal_all_entry_counts(){
        let file=json!({"id":101,"groupid":7,"parentid":8,"fname":"synthetic.bin","ftype":"file","fsize":3,"fver":2,"deleted":false});
        let folder=json!({"id":102,"groupid":7,"parentid":8,"fname":"synthetic-folder","ftype":"folder","fsize":0,"fver":0,"deleted":false});
        let counts=|files:&[super::WpsFile]| {
            let folders=files.iter().filter(|entry|entry.is_folder()).count();
            (files.len()-folders,folders)
        };
        let mut file_only=StrictDirectoryCollector::new(7,8).unwrap();
        assert_eq!(file_only.ingest(0,&json!({"files":[file.clone()],"next_offset":-1})).unwrap(),None);
        let file_only=file_only.finish().unwrap();
        assert_eq!(counts(&file_only.files),(1,0));
        assert!(!file_only.files.is_empty());
        let mut mixed=StrictDirectoryCollector::new(7,8).unwrap();
        assert_eq!(mixed.ingest(0,&json!({"files":[folder.clone()],"next_offset":200})).unwrap(),Some(200));
        assert_eq!(mixed.ingest(200,&json!({"files":[file.clone()],"next_offset":-1})).unwrap(),None);
        let mixed=mixed.finish().unwrap();
        assert_eq!((mixed.group_id,mixed.parent_id),(7,8));
        assert_eq!(counts(&mixed.files),(1,1));
        let mut incomplete=StrictDirectoryCollector::new(7,8).unwrap();
        assert_eq!(incomplete.ingest(0,&json!({"files":[folder],"next_offset":200})).unwrap(),Some(200));
        assert!(incomplete.finish().is_err());
        let mut empty=StrictDirectoryCollector::new(7,8).unwrap();
        assert_eq!(empty.ingest(0,&json!({"files":[],"next_offset":-1})).unwrap(),None);
        assert_eq!(counts(&empty.finish().unwrap().files),(0,0));
    }

    #[test]
    fn collector_accepts_only_complete_raw_parent_bound_directory_observations(){
        let file=|id|json!({"id":id,"groupid":7,"parentid":8,"fname":"synthetic","ftype":"file","fsize":3,"fver":2,"deleted":false});
        let c=StrictDirectoryCollector::new(7,8).unwrap();
        assert!(c.finish().is_err());
        let mut ok=StrictDirectoryCollector::new(7,8).unwrap();
        assert_eq!(ok.ingest(0,&json!({"files":[file(1)],"next_offset":40})).unwrap(),Some(40));
        assert_eq!(ok.ingest(40,&json!({"files":[file(2)],"next_offset":-1})).unwrap(),None);
        let observed=ok.finish().unwrap();
        assert_eq!((observed.group_id,observed.parent_id),(7,8));
        assert_eq!(observed.files.iter().map(|f|(f.id,f.fver)).collect::<Vec<_>>(),vec![(1,2),(2,2)]);
        for key in ["groupid","parentid","fver","fsize","deleted"] {
            let mut item=file(1);item.as_object_mut().unwrap().remove(key);
            let mut bad=StrictDirectoryCollector::new(7,8).unwrap();
            assert!(bad.ingest(0,&json!({"files":[item],"next_offset":-1})).is_err());
            assert!(bad.finish().is_err());
        }
        for page in [
            json!({"next_offset":-1}),
            json!({"files":[]}),
            json!({"files":[],"next_offset":40}),
            json!({"files":[file(1),file(1)],"next_offset":-1}),
            json!({"files":[file(1)],"next_offset":0}),
            json!({"files":[],"next_offset":-2}),
        ]{
            let mut bad=StrictDirectoryCollector::new(7,8).unwrap();
            assert!(bad.ingest(0,&page).is_err());
            assert!(bad.finish().is_err());
        }
        let mut wrong=file(1);wrong["parentid"]=json!(9);
        let mut bad=StrictDirectoryCollector::new(7,8).unwrap();
        assert!(bad.ingest(0,&json!({"files":[wrong],"next_offset":-1})).is_err());
        assert!(bad.finish().is_err());
        let mut dup=StrictDirectoryCollector::new(7,8).unwrap();
        assert!(dup.ingest(0,&json!({"files":[file(1)],"next_offset":40})).is_ok());
        assert!(dup.ingest(40,&json!({"files":[file(1)],"next_offset":-1})).is_err());
        assert!(dup.finish().is_err());
        let mut empty=StrictDirectoryCollector::new(7,8).unwrap();
        assert_eq!(empty.ingest(0,&json!({"files":[],"next_offset":-1})).unwrap(),None);
        assert!(empty.finish().unwrap().files.is_empty());
    }
}

#[cfg(test)]
mod clear_history_stream_budget_tests{
 use super::*;
 use std::io::Cursor;
 #[test]
 fn clear_history_stream_rejects_extra_truncated_wrong_digest_and_preserves_target(){
  let bytes=b"synthetic historical bytes";
  let digest=hex(&protocol_digest::Sha1::digest(bytes));
  let budget=HistoryDownloadBudget::untransformed(bytes.len() as u64);
  let mut out=Vec::new();
  copy_history_stored(Cursor::new(bytes),&mut out,bytes.len() as u64,&digest,budget).unwrap();
  assert_eq!(out,bytes);
  out.clear();
  assert!(copy_history_stored(Cursor::new(bytes),&mut out,bytes.len() as u64-1,&digest,budget).is_err());
  assert_eq!(out.len(),bytes.len()-1);
  out.clear();
  assert!(copy_history_stored(Cursor::new(&bytes[..bytes.len()-1]),&mut out,bytes.len() as u64,&digest,budget).is_err());
  assert!(copy_history_stored(Cursor::new(bytes),&mut Vec::new(),bytes.len() as u64,&"0".repeat(40),budget).is_err());
  let mut never=Cursor::new(bytes);out.clear();
  assert!(copy_history_stored(&mut never,&mut out,bytes.len() as u64,&digest,HistoryDownloadBudget::untransformed(0)).is_err());
  assert_eq!(never.position(),0);assert!(out.is_empty());
  assert!(budget.clear_len(-1,&digest).is_err());assert!(budget.clear_len(0,"").is_err());
  let root=tempfile::tempdir().unwrap();let target=root.path().join("existing");
  fs::write(&target,b"original").unwrap();
  let mut staged=tempfile::NamedTempFile::new_in(root.path()).unwrap();
  copy_history_stored(Cursor::new(bytes),staged.as_file_mut(),bytes.len() as u64,&digest,budget).unwrap();
  staged.as_file().sync_all().unwrap();assert!(staged.persist_noclobber(&target).is_err());
  assert_eq!(fs::read(&target).unwrap(),b"original");
 }
}

#[cfg(test)]
mod complete_download_no_spool_tests {
    use super::*;
    #[test]
    fn actual_64mib_wire_to_single_final_logical_file()->Result<()>{actual_wire_to_single_final_logical_file_at_size(64)}
    #[test]
    #[ignore = "explicit production-scale 512 MiB acceptance; excluded from routine unit tests"]
    fn actual_512mib_wire_to_single_final_logical_file()->Result<()>{actual_wire_to_single_final_logical_file_at_size(512)}
    fn actual_wire_to_single_final_logical_file_at_size(mib:u64)->Result<()>{
        let dir=tempfile::tempdir()?;let source=dir.path().join("source.bin");
        let out=dir.path().join("final");fs::create_dir(&out)?;
        let n=mib*1024*1024;let mut building=File::create(&source)?;
        let mut h=blake3::Hasher::new();let mut block=vec![0u8;1024*1024];
        for i in 0..n/block.len() as u64{block[..8].copy_from_slice(&i.to_le_bytes());building.write_all(&block)?;h.update(&block);}
        building.sync_all()?;drop(building);let expected=h.finalize();
        let tx=TransformV2::new(TransformConfigV2{compress:crate::transform::CompressModeV2::Gzip,encrypt:true,crypt_password:"synthetic-full-download".into(),crypt_password2:None,gzip_level:1})?;
        let held=std::sync::Arc::new(cloudsync_transfer_io::source::StableSource::open(&source)?);
        let open=held.clone();
        let plan=tx.plan_streaming_upload(Some("source.bin"),n,expected.to_hex().as_str(),move||Ok(open.open_reader()?))?.context("synthetic transform plan")?;
        let prepared=plan.prepare_replay(true,false)?;let wire_len=prepared.wire_len();let wire_sha1=prepared.wire_sha1().to_owned();
        let wire=prepared.start()?;
        // Absent transport length is valid chunked framing. The producer
        // supplies an exact wire EOF and independent planned SHA1 oracle.
        let (download,codec)=consume_complete_download_b3_body(wire,None,None,&out,None,|r,w|{
            decode_complete_download(r,None,w,Some("source.bin"),None,Some(&tx),None)
        }).map_err(|e|match e{CompleteDownloadAttemptError::Retry(e)|CompleteDownloadAttemptError::Terminal(e)=>e})?;
        assert_eq!(codec,"gzip+crypt");assert_eq!(download.size,n);assert_eq!(download.hash,expected.to_hex().as_str());
        assert_eq!(download.stored_size,wire_len);assert_eq!(download.stored_sha1,wire_sha1);
        assert_eq!(out.read_dir()?.count(),1);assert_eq!(dir.path().read_dir()?.count(),2);
        println!("logical={n} wire={wire_len} source_B3={expected} final={:?} no_extra_wire_files=0",download.file.path());
        Ok(())
    }
    #[test]
    fn complete_download_truncated_or_wrong_codec_does_not_leave_file()->Result<()>{
        let dir=tempfile::tempdir()?;
        let result=consume_complete_download_body(&b"short"[..],Some(7),None,dir.path(),None,|r,w|{
            decode_complete_download(r,Some(7),w,None,None,None,None)
        });
        assert!(matches!(result,Err(CompleteDownloadAttemptError::Retry(_))));assert_eq!(dir.path().read_dir()?.count(),0);
        let tx=TransformV2::new(TransformConfigV2{compress:crate::transform::CompressModeV2::Gzip,encrypt:false,crypt_password:String::new(),crypt_password2:None,gzip_level:1})?;
        let result=consume_complete_download_body(&b"raw!"[..],Some(4),None,dir.path(),None,|r,w|{
            decode_complete_download(r,Some(4),w,None,None,Some(&tx),None)
        });
        assert!(matches!(result,Err(CompleteDownloadAttemptError::Terminal(_))));assert_eq!(dir.path().read_dir()?.count(),0);Ok(())
    }
}

#[cfg(test)]
mod transformed_history_single_stage_tests{
    use super::*;
    use std::cell::Cell;
    /// Synthetic local owner for SDK dataflow tests. Actual product owner ACL,
    /// held file ID, directory identity and no-clobber are a separate host test.
    struct Owner{root:PathBuf,output:PathBuf,created:Cell<usize>,published:Cell<usize>,race:bool}
    impl Owner{
        fn new(root:&Path,name:&str,race:bool)->Result<Self>{
            let private=root.join(format!("{name}-private"));fs::create_dir(&private)?;
            Ok(Self{root:private,output:root.join(name),created:Cell::new(0),published:Cell::new(0),race})
        }
    }
    impl HistoryPrivateStage for Owner{
        fn checkpoint(&self,output:&Path,_remaining:u64)->Result<()>{ensure!(output==self.output,"fixture output differs");Ok(())}
        fn create(&self)->Result<tempfile::NamedTempFile>{
            self.created.set(self.created.get()+1);
            ensure!(self.created.get()==1,"a history operation created an additional payload stage");
            Ok(tempfile::NamedTempFile::new_in(&self.root)?)
        }
        fn verify(&self,file:&tempfile::NamedTempFile)->Result<()>{
            ensure!(file.path().parent()==Some(self.root.as_path())&&file.as_file().metadata()?.is_file(),"fixture stage outside local private directory");Ok(())
        }
        fn discard(&self,file:&tempfile::NamedTempFile)->Result<()>{self.verify(file)?;fs::remove_file(file.path())?;Ok(())}
        fn publish(&self,file:tempfile::NamedTempFile,output:&Path)->Result<()>{
            self.verify(&file)?;self.checkpoint(output,0)?;
            if self.race{let mut f=fs::OpenOptions::new().create_new(true).write(true).open(output)?;f.write_all(b"concurrent sentinel")?;f.sync_all()?;}
            match file.persist_noclobber(output){
                Ok(f)=>{drop(f);self.published.set(self.published.get()+1);Ok(())}
                Err(e)=>{self.discard(&e.file)?;Err(e.error.into())}
            }
        }
    }
    #[test]
    fn actual_64mib_transformed_history_one_final_stage()->Result<()>{actual_transformed_history_one_final_stage_at_size(64,25)}
    #[test]
    #[ignore = "explicit production-scale 512 MiB acceptance; excluded from routine unit tests"]
    fn actual_512mib_transformed_history_one_final_stage()->Result<()>{actual_transformed_history_one_final_stage_at_size(512,200)}
    fn actual_transformed_history_one_final_stage_at_size(mib:u64,min_wire_mib:u64)->Result<()>{
        let dir=tempfile::tempdir()?;let source=dir.path().join("source.bin");
        let n=mib*1024*1024;let mut f=File::create(&source)?;
        let mut h=blake3::Hasher::new();let mut block=vec![0;1024*1024];let mut rng=0x92de8472f19b792du64;
        // Half high-entropy material + half compressible blocks: a sizeable wire
        // at either scale, not a tiny repetitive fixture.
        for i in 0..n/block.len() as u64{
            if i%2==0{for chunk in block.chunks_exact_mut(8){rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;chunk.copy_from_slice(&rng.to_le_bytes());}}
            else{block.fill(0);block[..8].copy_from_slice(&i.to_le_bytes());}
            f.write_all(&block)?;h.update(&block);
        }
        f.sync_all()?;drop(f);let expected=h.finalize();
        let tx=TransformV2::new(TransformConfigV2{compress:crate::transform::CompressModeV2::Gzip,encrypt:true,crypt_password:"synthetic-history-no-spool".into(),crypt_password2:None,gzip_level:1})?;
        let held=std::sync::Arc::new(cloudsync_transfer_io::source::StableSource::open(&source)?);
        let open=held.clone();
        let plan=tx.plan_streaming_upload(Some("source.bin"),n,expected.to_hex().as_str(),move||Ok(open.open_reader()?))?.context("history fixture plan")?;
        let prepared=plan.prepare_replay(true,false)?;let wire=prepared.wire_len();let sha=prepared.wire_sha1().to_owned();
        ensure!(wire>min_wire_mib*1024*1024&&wire<n,"history fixture wire magnitude");
        let owner=Owner::new(dir.path(),"final.bin",false)?;
        let budget=HistoryDownloadBudget{max_stored_bytes:wire,max_logical_bytes:n,max_intermediate_bytes:wire,
            max_peak_bytes:wire+n,max_zstd_window_log:27};
        publish_history_copy_from_declared_stream_v2(prepared.start()?,wire as i64,&sha,Some(&tx),&owner.output,budget,&owner)?;
        assert_eq!(owner.created.get(),1);assert_eq!(owner.published.get(),1);assert_eq!(owner.root.read_dir()?.count(),0);
        let actual=hash_file_blake3(&File::open(&owner.output)?)?;
        assert_eq!(actual.0,n);assert_eq!(actual.1,expected.to_hex().as_str());
        println!("history logical={n} actual_wire={wire} original_B3={expected} final_stage_count=1 wire_spill_count=0");
        Ok(())
    }
    #[test]
    fn bad_sha_short_wrong_key_capacity_race_all_no_publication()->Result<()>{
        let dir=tempfile::tempdir()?;let body=b"synthetic history exact digest".repeat(30000);
        let tx=TransformV2::new(TransformConfigV2{compress:crate::transform::CompressModeV2::Gzip,encrypt:true,crypt_password:"synthetic-history".into(),crypt_password2:None,gzip_level:1})?;
        let wrong=TransformV2::new(TransformConfigV2{crypt_password:"wrong".into(),..tx.config().clone()})?;
        let wire=tx.encode_bytes(&body)?;let digest=hex(&protocol_digest::Sha1::digest(&wire));
        let budget=HistoryDownloadBudget::from_peak(8*1024*1024);
        for (i,bytes,sha,codec,limit,race) in [
            (0,&wire[..],"0".repeat(40),&tx,budget,false),
            (1,&wire[..wire.len()-1],digest.clone(),&tx,budget,false),
            (2,&wire[..],digest.clone(),&wrong,budget,false),
            (3,&wire[..],digest.clone(),&tx,HistoryDownloadBudget{max_logical_bytes:1,..budget},false),
            (4,&wire[..],digest.clone(),&tx,budget,true),
        ]{
            let owner=Owner::new(dir.path(),&format!("final-{i}"),race)?;
            assert!(publish_history_copy_from_declared_stream_v2(bytes,wire.len() as i64,&sha,Some(codec),&owner.output,limit,&owner).is_err());
            assert_eq!(owner.created.get(),1);assert_eq!(owner.published.get(),0);assert_eq!(owner.root.read_dir()?.count(),0);
            if race{assert_eq!(fs::read(&owner.output)?,b"concurrent sentinel")}else{assert!(!owner.output.exists())}
        }
        Ok(())
    }
}
#[cfg(all(test,windows))]
mod owned_final_download_stage_tests{
    use super::*;
    use cloudsync_transfer_io::file::Exclusive;
    struct Stage{file:Exclusive,id:String,cap:u64}
    impl Stage{
        fn create(path:&Path,cap:u64)->Result<Self>{
            let file=Exclusive::create_temp(path)?;
            let id=cloudsync_transfer_io::source::full_file_identity_handle(&file)?;
            Ok(Self{file,id,cap})
        }
    }
    impl OwnedFinalDownloadStage for Stage{
        fn max_logical_bytes(&self)->u64{self.cap}
        fn writer(&mut self)->std::io::Result<Box<dyn Write+'_>>{Ok(Box::new(self.file.writer()))}
        fn readback(&self)->std::io::Result<Box<dyn Read+'_>>{Ok(Box::new(self.file.reader()))}
        fn sync(&self)->std::io::Result<()>{self.file.sync_all()?;Ok(())}
        fn verify_identity(&self)->std::io::Result<()>{
            let id=cloudsync_transfer_io::source::full_file_identity_handle(&self.file).map_err(|e|std::io::Error::other(e.to_string()))?;
            if id!=self.id{return Err(std::io::Error::other("fixture stage identity changed"))}Ok(())
        }
        fn discard(self)->std::io::Result<()>{self.verify_identity()?;drop(self);Ok(())}
    }
    #[test]
    fn sdk_owned_final_download_64mib_adaptive_legacy_and_strict_owner()->Result<()>{sdk_owned_final_download_at_size(64,31,38)}
    #[test]
    #[ignore = "explicit production-scale 512 MiB acceptance; excluded from routine unit tests"]
    fn sdk_owned_final_download_512mib_adaptive_legacy_and_strict_owner()->Result<()>{sdk_owned_final_download_at_size(512,250,300)}
    fn sdk_owned_final_download_at_size(mib:u64,min_wire_mib:u64,max_wire_mib:u64)->Result<()>{
        use crate::transform::{TransformConfigV2,CompressModeV2};
        let dir=tempfile::tempdir()?;let src=dir.path().join("source.txt");
        let mut file=File::create(&src)?;let mut hash=blake3::Hasher::new();let mut random=0xd1b54a32d192ed03u64;
        let mut block=vec![0u8;1024*1024];let zero=vec![0u8;block.len()];
        let size=mib*1024*1024;
        for i in 0..mib{
            let bytes=if i%2==0{&zero}else{
                for cell in block.chunks_exact_mut(8){random^=random<<13;random^=random>>7;random^=random<<17;cell.copy_from_slice(&random.to_le_bytes());}&block
            };
            file.write_all(bytes)?;hash.update(bytes);
        }
        file.sync_all()?;drop(file);
        let expected=hash.finalize().to_hex().to_string();
        let transform=TransformV2::new(TransformConfigV2{compress:CompressModeV2::Gzip,encrypt:true,
            crypt_password:"synthetic final stage".into(),crypt_password2:None,gzip_level:1})?;
        eprintln!("PHASE adaptive_start");
        let (wire,stored_size,codec)=transform.encode_to_temp_adaptive(Some("source.txt"),&src,dir.path())?.context("compression expected")?;
        assert_eq!(codec,"gzip+crypt");assert!(stored_size>=min_wire_mib*1024*1024&&stored_size<max_wire_mib*1024*1024);
        assert_eq!(fs::read_dir(dir.path())?.count(),2);
        let (_,wire_b3,wire_sha)=hash_file_blake3(wire.as_file())?;
        let wire_path=wire.path().to_owned();
        eprintln!("PHASE decode_owned_start wire={stored_size}");
        let path=dir.path().join("final-owned");
        let stage=Stage::create(&path,size)?;
        let id=stage.id.clone();
        let owned=consume_complete_download_b3_to_owner(payload::Reader::new(wire.as_file(),0)?,Some(stored_size),None,Some(&wire_sha),None,stage,
            |r,w|decode_complete_download(r,Some(stored_size),w,Some("source.txt"),None,Some(&transform),None))
            .map_err(|e|match e{CompleteDownloadAttemptError::Terminal(e)|CompleteDownloadAttemptError::Retry(e)=>e})?;
        assert_eq!((&owned.receipt.hash,&owned.receipt.stored_blake3),(&expected,&wire_b3));
        assert_eq!(owned.receipt.size,size);assert_eq!(owned.stage()?.id,id);
        assert_eq!(fs::read_dir(dir.path())?.count(),3);
        let final_stage=owned.into_stage()?;assert_eq!(final_stage.id,id);final_stage.discard()?;
        assert_eq!(fs::read_dir(dir.path())?.count(),2);
        eprintln!("PHASE explicit_decode_start");
        let output=dir.path().join("final-explicit");
        assert_eq!(transform.decode_file(&wire_path,&output)?,size);
        let file=File::open(&output)?;assert_eq!(hash_file_blake3(&file)?.1,expected);drop(file);fs::remove_file(&output)?;
        eprintln!("PHASE auto_decode_start");
        let key=crate::transform::RcloneCrypt::new("synthetic final stage",None)?;
        assert_eq!(crate::transform::decode_self_describing_file(&wire_path,&output,Some(&key),None)?,(size,"gzip+crypt"));
        let file=File::open(&output)?;assert_eq!(hash_file_blake3(&file)?.1,expected);drop(file);
        assert_eq!(fs::read_dir(dir.path())?.count(),3);eprintln!("PHASE done");
        Ok(())
    }
    #[test]
    fn sdk_owned_b3_stage_keeps_wire_sha_and_independent_physical_b3_readback()->Result<()>{
        struct Corrupt(Stage);
        impl OwnedFinalDownloadStage for Corrupt{
            fn max_logical_bytes(&self)->u64{self.0.max_logical_bytes()}
            fn writer(&mut self)->std::io::Result<Box<dyn Write+'_>>{self.0.writer()}
            fn readback(&self)->std::io::Result<Box<dyn Read+'_>>{self.0.readback()}
            fn sync(&self)->std::io::Result<()>{
                // Same physical stage, changed after actual decoder writes.
                // Independent B3 readback must catch it; no SHA is required.
                let mut writer=self.0.file.writer();writer.write_all(b"x")?;drop(writer);
                self.0.sync()
            }
            fn verify_identity(&self)->std::io::Result<()>{self.0.verify_identity()}
            fn discard(self)->std::io::Result<()>{self.0.discard()}
        }
        let dir=tempfile::tempdir()?;let path=dir.path().join("owned");
        let data=b"actual bytes";let sha=hex(&protocol_digest::Sha1::digest(data));
        let n=data.len() as u64;
        let decoded=consume_decoded_download_mode(data.as_slice(),std::io::sink(),Some(n),None,None,Some(n),false,
            |r,w|Ok((std::io::copy(r,w)?,"plain"))).map_err(download_attempt_error)?;
        assert!(decoded.legacy_logical_sha1.is_none());
        assert_eq!(decoded.b3.stored_sha1,sha);
        let owned=consume_complete_download_b3_to_owner(data.as_slice(),Some(n),None,Some(&sha),None,Stage::create(&path,n)?,
            |r,w|decode_complete_download(r,Some(n),w,None,None,None,None)).map_err(download_attempt_error)?;
        assert_eq!(owned.receipt.hash,blake3::hash(data).to_hex().as_str());
        assert_eq!(owned.receipt.stored_sha1,sha);
        owned.abort()?;assert!(!path.exists());
        let err=consume_complete_download_b3_to_owner(data.as_slice(),Some(n),None,Some(&sha),None,Corrupt(Stage::create(&path,n)?),
            |r,w|decode_complete_download(r,Some(n),w,None,None,None,None)).err().context("corrupt physical output accepted")?;
        assert!(matches!(err,CompleteDownloadAttemptError::Terminal(_)));
        assert!(!path.exists());
        let legacy=consume_complete_download_to_owner(data.as_slice(),Some(n),None,Some(&sha),None,Stage::create(&path,n)?,
            |r,w|decode_complete_download(r,Some(n),w,None,None,None,None)).map_err(download_attempt_error)?;
        assert_eq!(legacy.receipt.sha1,sha);
        legacy.abort()?;assert!(!path.exists());Ok(())
    }
    #[test]
    fn sdk_owned_final_stage_refuses_short_wrong_sha_and_capacity()->Result<()>{
        let dir=tempfile::tempdir()?;let path=dir.path().join("owned");
        let decode=|r:&mut CompleteDownloadReader<'_,&[u8]>,w:&mut CompleteDownloadWriter<Box<dyn Write>>|
            decode_complete_download(r,Some(4),w,None,None,None,None);
        // Inline closure allows owner-specific writer lifetime.
        for (bytes,sha,cap,retry) in [(&b"abc"[..],None,4,true),(&b"abcd"[..],Some("0000000000000000000000000000000000000000"),4,false),(&b"abcd"[..],None,3,false)]{
            let stage=Stage::create(&path,cap)?;
            let err=consume_complete_download_to_owner(bytes,Some(4),None,sha,None,stage,
                |r,w|decode_complete_download(r,Some(4),w,None,None,None,None)).err().context("invalid owned output accepted")?;
            assert_eq!(matches!(err,CompleteDownloadAttemptError::Retry(_)),retry);
            assert!(!path.exists(),"exact owned failed stage not retired");
        }
        let _=decode;
        Ok(())
    }
}
