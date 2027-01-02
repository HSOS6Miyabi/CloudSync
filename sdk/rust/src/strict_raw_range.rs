//! Additive strict raw stored-range adapter for future managed WPS packs.
//! No caller or ordinary hydration change. An expected object/range and
//! approved storage authority must come from a separately authorized
//! managed catalog/owner, not untrusted URL or a path selected by a user
//! entry. A successful read is historical evidence, not remote CAS.
use super::*;
use reqwest::header::{HeaderMap,HeaderName,ACCEPT_ENCODING,CONTENT_ENCODING,TRANSFER_ENCODING};
use std::{net::SocketAddr,time::Instant};

fn lower_hex(s:&str,n:usize)->bool{
    s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub struct ExpectedRawObjectV2{
    pub userid:i64,pub companyid:i64,pub is_company_account:bool,
    pub group:i64,pub parent:i64,pub file:i64,pub version:i64,
    pub name:String,pub stored_bytes:u64,pub stored_sha1:String,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub struct StrictRawRangeReceiptV2{
    pub group:i64,pub parent:i64,pub file:i64,pub version:i64,
    pub offset:u64,pub len:usize,pub stored_bytes:u64,
    pub status:u16,pub content_range:String,pub storage_host:String,pub blake3:String,
}
impl ExpectedRawObjectV2{
    fn validate(&self)->Result<()>{
        ensure!(self.userid>0&&(if self.is_company_account{self.companyid>0}else{self.companyid>=0})
            &&self.group>0&&self.parent>0&&self.file>0&&self.file!=self.parent&&self.version>0
            &&self.stored_bytes>0&&valid_path(&self.name)&&!self.name.contains('/')
            &&lower_hex(&self.stored_sha1,40),"WPS raw immutable object expectation invalid");
        Ok(())
    }
    fn require_login(&self,login:&LoginInfo)->Result<()>{
        ensure!(self.userid==login.userid&&self.companyid==login.companyid&&self.is_company_account==login.is_company_account,
            "WPS raw immutable object account changed");Ok(())
    }
}
/// Exact approved HTTPS DNS authority and already independently qualified
/// public addresses. Caller owns DNS/approval/timeout validation; this
/// adapter pins those addresses and never dynamically resolves a ticket host.
pub struct ApprovedRawStorageV2{
    host:String,
    addresses:Vec<SocketAddr>,
    deadline:Instant,
    storage_client:Client,
    #[cfg(feature="owned-wps-loopback-fixture")]
    loopback_origin:Option<String>,
}
impl ApprovedRawStorageV2{
    pub fn new(host:&str,mut addresses:Vec<SocketAddr>,valid_for:Duration)->Result<Self>{
        ensure!(!valid_for.is_zero()&&valid_for<=Duration::from_secs(300),"WPS raw storage approval duration invalid");
        ensure!(seed_only_approved_authorities(&[host.to_owned()])?==vec![host.to_owned()]
            &&!matches!(host,"account.wps.cn"|"drive.wps.cn"|"365.kdocs.cn"),
            "WPS raw storage authority unqualified");
        ensure!(!addresses.is_empty()&&addresses.len()<=32&&addresses.iter().all(|v|v.port()==443&&seed_only_public_address(v.ip())),
            "WPS raw storage approved addresses unqualified");
        addresses.sort();addresses.dedup();
        let storage_client=Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).retry(reqwest::retry::never())
            .no_gzip().no_brotli().no_deflate().no_zstd()
            .resolve_to_addrs(host,&addresses)
            .connect_timeout(valid_for.min(Duration::from_secs(15)))
            .timeout(valid_for.min(Duration::from_secs(45)))
            .build().map_err(|_|anyhow!("WPS raw storage transport unavailable"))?;
        let deadline=Instant::now().checked_add(valid_for).context("WPS raw storage approval deadline overflow")?;
        Ok(Self{
            host:host.into(),addresses,deadline,storage_client,
            #[cfg(feature="owned-wps-loopback-fixture")]
            loopback_origin:None,
        })
    }
    /// Debug-only loopback fixture storage authority bound to an already-held
    /// IPv4 `127.0.0.1` listener. Never compiled in release builds.
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[doc(hidden)]
    pub fn from_owned_loopback_fixture(listener:&std::net::TcpListener,valid_for:Duration)->Result<Self>{
        ensure!(!valid_for.is_zero()&&valid_for<=Duration::from_secs(300),"WPS loopback storage approval duration invalid");
        let addr=listener.local_addr().context("WPS loopback storage listener address unavailable")?;
        ensure!(addr.is_ipv4()&&addr.ip().is_loopback()&&addr.port()!=0,"WPS loopback storage must bind IPv4 loopback");
        let storage_client=Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).retry(reqwest::retry::never())
            .no_gzip().no_brotli().no_deflate().no_zstd()
            .connect_timeout(valid_for.min(Duration::from_secs(15)))
            .timeout(valid_for.min(Duration::from_secs(45)))
            .build().map_err(|_|anyhow!("WPS loopback storage transport unavailable"))?;
        let deadline=Instant::now().checked_add(valid_for).context("WPS loopback storage deadline overflow")?;
        Ok(Self{
            host:format!("{}:{}",addr.ip(),addr.port()),
            addresses:vec![addr],
            deadline,
            storage_client,
            loopback_origin:Some(format!("http://{addr}")),
        })
    }
    pub fn host(&self)->&str{&self.host}
    pub fn addresses(&self)->&[SocketAddr]{&self.addresses}
    pub fn is_live(&self)->bool{self.remaining_at(Instant::now()).is_ok()}
    fn remaining_at(&self,now:Instant)->Result<Duration>{
        self.deadline.checked_duration_since(now).filter(|v|!v.is_zero()).context("WPS raw storage approval expired")
    }
    fn require_live_at(&self,now:Instant)->Result<()>{self.remaining_at(now).map(|_|())}
    fn qualify_ticket(&self,raw:&str)->Result<reqwest::Url>{
        self.require_live_at(Instant::now())?;
        ensure!(raw.len()<=16384,"WPS raw storage ticket exceeds length bound");
        #[cfg(feature="owned-wps-loopback-fixture")]
        if let Some(origin)=&self.loopback_origin{
            let url=reqwest::Url::parse(raw).map_err(|_|anyhow!("WPS loopback storage ticket invalid"))?;
            ensure!(url.scheme()=="http"&&url.username().is_empty()&&url.password().is_none()&&url.fragment().is_none()
                &&format!("http://{}:{}",url.host_str().unwrap_or(""),url.port().unwrap_or(0))==*origin,
                "WPS loopback storage ticket authority changed");
            return Ok(url);
        }
        ensure!(seed_only_storage_host(raw)?==self.host,"WPS raw storage ticket authority changed");
        reqwest::Url::parse(raw).map_err(|_|anyhow!("WPS raw storage ticket invalid"))
    }
}
/// Expected range from the authenticated immutable pack manifest, not the
/// storage server. Merely constructing a value does not create authority.
pub struct StrictRawRangeGrantV2{object:ExpectedRawObjectV2,offset:u64,len:usize,digest:String,used:std::sync::atomic::AtomicBool}
impl StrictRawRangeGrantV2{
    pub fn new(object:ExpectedRawObjectV2,offset:u64,len:usize,expected_blake3:&str)->Result<Self>{
        object.validate()?;
        ensure!(len>0&&len<=4*1024*1024&&offset.checked_add(len as u64).is_some_and(|end|end<=object.stored_bytes)
            &&lower_hex(expected_blake3,64),"WPS exact bounded raw range invalid");
        Ok(Self{object,offset,len,digest:expected_blake3.into(),used:std::sync::atomic::AtomicBool::new(false)})
    }
    fn end(&self)->u64{self.offset+self.len as u64}
    fn verify_bytes(&self,body:&[u8])->Result<()>{
        ensure!(body.len()==self.len&&blake3::hash(body).to_hex().as_str()==self.digest,"WPS raw range digest/extent differs");
        Ok(())
    }
}

/// Deliberately exact one-layer canonical metadata only. No WpsFile
/// serde defaults, aliases/wrapper conflict or provider-derived path guess.
fn strict_raw_object(raw:&Value,expected:&ExpectedRawObjectV2)->Result<()>{
    ensure!(raw.get("result").is_none_or(|v|v.as_str()==Some("ok")),"WPS raw object metadata result unqualified");
    let body=match(raw.get("fileinfo"),raw.get("data")){
        (Some(one),None)=>one,
        (None,Some(one)) if one.get("fileinfo").is_none()&&one.get("data").is_none()=>one,
        (None,None)=>raw,
        _=>bail!("WPS raw object metadata wrapper ambiguous"),
    };
    let canonical=["id","groupid","parentid","fver","fname","ftype","deleted","fsize","fsha"];
    let aliases=["Id","fileid","fileId","FileId","file_id","groupId","GroupId","group_id",
        "parentId","ParentId","parent_id","version","Version","filetype","type","Type","name","Name",
        "file_name","Deleted","size","Size","sha1","hex_sha1","HexSha1","file_sha1"];
    if !std::ptr::eq(raw,body){
        ensure!(!canonical.iter().chain(aliases.iter()).any(|key|raw.get(*key).is_some()),
            "WPS raw object competing envelope identity");
    }
    let map=body.as_object().context("WPS raw object metadata body absent")?;
    ensure!(!aliases.iter().any(|key|map.contains_key(*key))&&!map.contains_key("fileinfo")&&!map.contains_key("data")
        &&body.get("result").is_none_or(|v|v.as_str()==Some("ok")),"WPS raw object metadata aliases held");
    ensure!(body.get("id").and_then(Value::as_i64)==Some(expected.file)
        &&body.get("groupid").and_then(Value::as_i64)==Some(expected.group)
        &&body.get("parentid").and_then(Value::as_i64)==Some(expected.parent)
        &&body.get("fver").and_then(Value::as_i64)==Some(expected.version)
        &&body.get("fname").and_then(Value::as_str)==Some(expected.name.as_str())
        &&body.get("ftype").and_then(Value::as_str)==Some("file")
        &&body.get("deleted").and_then(Value::as_bool)==Some(false)
        &&body.get("fsize").and_then(Value::as_u64)==Some(expected.stored_bytes)
        &&body.get("fsha").and_then(Value::as_str)==Some(expected.stored_sha1.as_str()),
        "WPS raw immutable object identity/extent/version differs");
    Ok(())
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum RawControl{Login,Metadata(i64),ParentList{group:i64,parent:i64,offset:i64},Ticket{group:i64,file:i64}}
impl RawControl{
    #[allow(dead_code)]
    fn fixed_request(self)->(String,Vec<(String,String)>){
        self.fixed_request_with_base(None)
    }
    fn fixed_request_with_base(self, base: Option<&str>)->(String,Vec<(String,String)>){
        let account = base.unwrap_or(DEFAULT_ACCOUNT);
        let drive = base.unwrap_or(DEFAULT_DRIVE);
        match self{
            Self::Login=>(format!("{account}/api/v3/islogin"),vec![]),
            Self::Metadata(file)=>(format!("{drive}/api/v5/files/{file}/metadata"),
                vec![("include".into(),"group".into())]),
            Self::ParentList{group,parent,offset}=>(format!("{drive}/api/v5/groups/{group}/files"),
                vec![("parentid".into(),parent.to_string()),("offset".into(),offset.to_string()),("count".into(),"200".into())]),
            Self::Ticket{group,file}=>(format!("{drive}/api/v5/groups/{group}/files/{file}/download"),
                vec![("support_checksums".into(),"sha1".into())]),
        }
    }
}
/// Live WPS v5 `/api/v5/files/{id}/metadata?include=group` returns `fileid`
/// (instead of `id`) and omits `deleted`. When `strict_raw_object` does not
/// match directly, accept only a clean single-envelope v5 `fileinfo` with no
/// conflicting aliases and corroborate live `deleted == false` + exact SHA-1
/// against a complete terminal parent directory listing.
fn verify_raw_object_with_live_corroboration(raw:&Value,expected:&ExpectedRawObjectV2,
    control:&mut impl FnMut(RawControl)->Result<Value>)->Result<()>{
    if strict_raw_object(raw,expected).is_ok(){return Ok(())}
    ensure!(raw.get("result").is_none_or(|v|v.as_str()==Some("ok")),"WPS raw object metadata result unqualified");
    let body=match(raw.get("fileinfo"),raw.get("data")){
        (Some(one),None)=>one,
        (None,Some(one)) if one.get("fileinfo").is_none()&&one.get("data").is_none()=>one,
        (None,None)=>raw,
        _=>bail!("WPS raw object metadata wrapper ambiguous"),
    };
    let canonical=["id","fileid","groupid","parentid","fver","fname","ftype","deleted","fsize","fsha"];
    let forbidden=["Id","fileId","FileId","file_id","groupId","GroupId","group_id",
        "parentId","ParentId","parent_id","version","Version","filetype","type","Type","name","Name",
        "file_name","Deleted","size","Size","sha1","hex_sha1","HexSha1","file_sha1"];
    if !std::ptr::eq(raw,body){
        ensure!(!canonical.iter().chain(forbidden.iter()).any(|key|raw.get(*key).is_some()),
            "WPS raw object competing envelope identity");
    }
    let map=body.as_object().context("WPS raw object metadata body absent")?;
    ensure!(!forbidden.iter().any(|key|map.contains_key(*key))&&!map.contains_key("fileinfo")&&!map.contains_key("data")
        &&!(map.contains_key("id")&&map.contains_key("fileid"))
        &&body.get("result").is_none_or(|v|v.as_str()==Some("ok")),"WPS raw object metadata aliases held");
    let file_id=body.get("id").or_else(||body.get("fileid")).and_then(wps_identity_decimal).context("WPS raw object id absent")?;
    let group_id=body.get("groupid").and_then(wps_identity_decimal).context("WPS raw object group absent")?;
    let parent_id=body.get("parentid").and_then(wps_identity_decimal).context("WPS raw object parent absent")?;
    let version=body.get("fver").and_then(wps_identity_decimal).context("WPS raw object version absent")?;
    let size=body.get("fsize").and_then(wps_identity_decimal).and_then(|n|u64::try_from(n).ok()).context("WPS raw object size absent")?;
    ensure!(file_id==expected.file&&group_id==expected.group&&parent_id==expected.parent
        &&version==expected.version&&size==expected.stored_bytes
        &&body.get("fname").and_then(Value::as_str)==Some(expected.name.as_str())
        &&body.get("ftype").and_then(Value::as_str)==Some("file")
        &&body.get("deleted").is_none_or(|v|v.as_bool()==Some(false))
        &&body.get("fsha").is_none_or(|v|v.as_str().is_some_and(|s|s.is_empty()||s.eq_ignore_ascii_case(&expected.stored_sha1))),
        "WPS raw immutable object identity/extent/version differs");
    let mut collector=StrictDirectoryCollector::new(expected.group,expected.parent)?;
    let mut offset=0i64;
    loop{
        let page=control(RawControl::ParentList{group:expected.group,parent:expected.parent,offset})?;
        match collector.ingest(offset,&page)?{
            Some(next)=>offset=next,
            None=>break,
        }
    }
    let listing=collector.finish()?;
    let mut matches=listing.files.iter().filter(|r|r.id==expected.file||r.fname.eq_ignore_ascii_case(&expected.name));
    let row=matches.next().context("WPS raw immutable object missing from live parent listing")?;
    ensure!(matches.next().is_none()&&!row.deleted&&row.id==expected.file&&row.groupid==expected.group
        &&row.parentid==expected.parent&&row.fver==expected.version&&row.fname==expected.name
        &&row.ftype=="file"&&u64::try_from(row.fsize).ok()==Some(expected.stored_bytes)
        &&row.fsha.len()==40&&row.fsha.eq_ignore_ascii_case(&expected.stored_sha1),
        "WPS raw immutable object live parent listing differs");
    Ok(())
}
fn one<'h>(headers:&'h HeaderMap,name:HeaderName)->Result<Option<&'h str>>{
    let all=headers.get_all(name);let mut values=all.iter();
    let first=values.next().map(|v|v.to_str().map_err(|_|anyhow!("WPS raw range response header invalid"))).transpose()?;
    ensure!(values.next().is_none(),"WPS raw range response header duplicate");Ok(first)
}
fn allowed_raw_range_content_type(raw:Option<&str>)->bool{
    let Some(ct)=raw else{return true};
    let media=ct.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("application/octet-stream")
        ||media.eq_ignore_ascii_case("binary/octet-stream")
        ||media.eq_ignore_ascii_case("application/json")
}
// Only the strict HTTP verifier can construct this owned proof. The storage
// callback cannot return a bare Vec or change the verified bytes before the
// post-request metadata/account fence. Grant identity is checked without
// hashing the same immutable buffer a second time.
mod verified_range {
    use super::*;

    pub(super) struct VerifiedRawRange<'grant>{
        grant:&'grant StrictRawRangeGrantV2,
        bytes:Vec<u8>,
    }

    impl VerifiedRawRange<'_>{
        pub(super) fn require_same_grant(&self,grant:&StrictRawRangeGrantV2)->Result<()>{
            ensure!(std::ptr::eq(self.grant,grant),"WPS raw range proof belongs to a different grant");
            Ok(())
        }
        pub(super) fn into_bytes(self)->Vec<u8>{self.bytes}
    }

    /// 206 only, exact unique Content-Range/Length, no content/transfer
    /// transformation and bounded exact+1 body. No 200/full-file fallback.
    pub(super) fn verify_range<'grant>(grant:&'grant StrictRawRangeGrantV2,status:reqwest::StatusCode,headers:&HeaderMap,body:impl Read)->Result<VerifiedRawRange<'grant>>{
        ensure!(status==reqwest::StatusCode::PARTIAL_CONTENT,"WPS raw range requires exact 206");
        let range=format!("bytes {}-{}/{}",grant.offset,grant.end()-1,grant.object.stored_bytes);
        ensure!(one(headers,CONTENT_RANGE)?==Some(range.as_str()),"WPS raw range Content-Range differs");
        let len=grant.len.to_string();
        ensure!(one(headers,CONTENT_LENGTH)?==Some(len.as_str()),"WPS raw range Content-Length differs");
        ensure!(allowed_raw_range_content_type(one(headers,CONTENT_TYPE)?)
            &&one(headers,CONTENT_ENCODING)?.is_none_or(|v|v=="identity")&&one(headers,TRANSFER_ENCODING)?.is_none(),
            "WPS raw range representation/transfer encoding unqualified");
        let mut bytes=Vec::with_capacity(grant.len);
        body.take(grant.len as u64+1).read_to_end(&mut bytes).map_err(|_|anyhow!("WPS raw range bounded body unavailable"))?;
        grant.verify_bytes(&bytes)?;
        Ok(VerifiedRawRange{grant,bytes})
    }
}
use verified_range::{verify_range,VerifiedRawRange};
fn verify_raw_ticket_envelope<'a>(ticket:&'a Value,expected:&ExpectedRawObjectV2)->Result<&'a str>{
    ensure!(ticket.get("result").is_none_or(|v|v.as_str()==Some("ok"))&&ticket.get("data").is_none()
        &&ticket.get("fileinfo").is_none(),"WPS raw ticket envelope unqualified");
    // The ordinary ticket may contain only a URL; any supplied identity or
    // checksum evidence must not contradict the exact requested object.
    for (key,want) in [("groupid",expected.group),("group_id",expected.group),
        ("id",expected.file),("fileid",expected.file),("file_id",expected.file),
        ("parentid",expected.parent),("parent_id",expected.parent),("fver",expected.version)]{
        ensure!(ticket.get(key).is_none_or(|v|wps_identity_decimal(v)==Some(want)),"WPS raw ticket identity differs");
    }
    for key in ["fsha","sha1"]{
        ensure!(ticket.get(key).is_none_or(|v|v.as_str().is_some_and(|s|s.eq_ignore_ascii_case(&expected.stored_sha1))),
            "WPS raw ticket checksum differs");
    }
    for key in ["fsize","size"]{
        ensure!(ticket.get(key).is_none_or(|v|wps_identity_decimal(v).and_then(|n|u64::try_from(n).ok())==Some(expected.stored_bytes)),
            "WPS raw ticket extent differs");
    }
    for key in ["fname","name"]{
        ensure!(ticket.get(key).is_none_or(|v|v.as_str()==Some(expected.name.as_str())),
            "WPS raw ticket name differs");
    }
    ensure!(ticket.get("ftype").is_none_or(|v|v.as_str()==Some("file"))
        &&ticket.get("deleted").is_none_or(|v|v.as_bool()==Some(false)),"WPS raw ticket type/live state differs");
    ensure!(!["Id","fileId","FileId","groupId","GroupId","parentId","ParentId","version","Version","Size","HexSha1","hex_sha1","file_sha1","file_name","Name","type","Type","Deleted","filetype"]
        .iter().any(|key|ticket.get(*key).is_some()),"WPS raw ticket aliases held");
    ticket.get("url").and_then(Value::as_str).context("WPS raw object ticket absent")
}
fn qualified_read<'grant>(grant:&'grant StrictRawRangeGrantV2,authority:&ApprovedRawStorageV2,
    mut control:impl FnMut(RawControl)->Result<Value>,
    storage:impl FnOnce(reqwest::Url,&'grant StrictRawRangeGrantV2)->Result<VerifiedRawRange<'grant>>)->Result<Vec<u8>>{
    grant.object.validate()?;authority.require_live_at(Instant::now())?;
    ensure!(grant.used.compare_exchange(false,true,std::sync::atomic::Ordering::AcqRel,
        std::sync::atomic::Ordering::Acquire).is_ok(),"WPS raw range grant already consumed; no replay");
    grant.object.require_login(&fresh_codec_login(&control(RawControl::Login)?)?)?;
    let meta_before=control(RawControl::Metadata(grant.object.file))?;
    verify_raw_object_with_live_corroboration(&meta_before,&grant.object,&mut control)?;
    let ticket=control(RawControl::Ticket{group:grant.object.group,file:grant.object.file})?;
    let raw=verify_raw_ticket_envelope(&ticket,&grant.object)?;
    let url=authority.qualify_ticket(raw)?;
    let verified=storage(url,grant)?;
    verified.require_same_grant(grant)?;
    let meta_after=control(RawControl::Metadata(grant.object.file))?;
    verify_raw_object_with_live_corroboration(&meta_after,&grant.object,&mut control)?;
    grant.object.require_login(&fresh_codec_login(&control(RawControl::Login)?)?)?;
    authority.require_live_at(Instant::now())?;
    // Only now may the exact already-verified owned buffer leave this owner.
    Ok(verified.into_bytes())
}

impl FreshCodecReadOnlyOwnerV2{
    /// Debug-only loopback fixture read-only owner bound to an already-held
    /// IPv4 `127.0.0.1` listener. Never compiled in release builds.
    #[cfg(feature="owned-wps-loopback-fixture")]
    #[doc(hidden)]
    pub fn from_owned_loopback_fixture(listener:&std::net::TcpListener,saved_cookie:&str)->Result<Self>{
        let addr=listener.local_addr().context("WPS loopback readonly listener address unavailable")?;
        ensure!(addr.is_ipv4()&&addr.ip().is_loopback()&&addr.port()!=0,"WPS loopback readonly must bind IPv4 loopback");
        ensure!(!saved_cookie.is_empty()&&saved_cookie.len()<=32768,"WPS loopback cookie invalid");
        let mut cookie=reqwest::header::HeaderValue::from_str(saved_cookie).map_err(|_|anyhow!("WPS loopback cookie header invalid"))?;
        cookie.set_sensitive(true);
        let http=Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).retry(reqwest::retry::never())
            .no_gzip().no_brotli().no_deflate().no_zstd()
            .connect_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(45)).user_agent(DEFAULT_UA)
            .build().map_err(|_|anyhow!("WPS loopback readonly transport unavailable"))?;
        Ok(Self{
            http,
            cookie,
            loopback_base:Some(format!("http://{addr}")),
            owned_fixture_listener:Some(listener.try_clone()?),
        })
    }
    fn raw_control(&self,step:RawControl,authority:&ApprovedRawStorageV2)->Result<Value>{
        #[cfg(feature="owned-wps-loopback-fixture")]
        let (url,query)=step.fixed_request_with_base(self.loopback_base.as_deref());
        #[cfg(not(feature="owned-wps-loopback-fixture"))]
        let (url,query)=step.fixed_request();
        let timeout=authority.remaining_at(Instant::now())?.min(Duration::from_secs(45));
        let response=self.http.get(url).header(COOKIE,self.cookie.clone())
            .header(ACCEPT,"application/json").header(ACCEPT_ENCODING,"identity")
            .query(&query).timeout(timeout).send_io().map_err(|_|anyhow!("WPS raw readonly control unavailable"))?;
        ensure!(response.status().is_success(),"WPS raw readonly control not accepted");
        let advertised=WpsClient::parse_single_content_length(response.headers(),"WPS raw control")
            .map_err(|_|anyhow!("WPS raw control length unqualified"))?;
        let body=read_seed_only_metadata_body(response,advertised).map_err(|_|anyhow!("WPS raw bounded control unavailable"))?;
        let raw=parse_strict_unique_json(&body).map_err(|_|anyhow!("WPS raw control evidence unqualified"))?;
        ensure!(raw.get("result").is_none_or(|v|v.as_str()==Some("ok")),"WPS raw control not accepted");
        Ok(raw)
    }
    /// Same strict raw range read as [`Self::read_strict_raw_range_v2`], plus
    /// a non-secret HTTP 206 telemetry receipt for auditing exact range counts.
    pub fn read_strict_raw_range_observed_v2(&self,grant:&StrictRawRangeGrantV2,authority:&ApprovedRawStorageV2)->Result<(Vec<u8>,StrictRawRangeReceiptV2)>{
        let content_range=format!("bytes {}-{}/{}",grant.offset,grant.end()-1,grant.object.stored_bytes);
        let bytes=qualified_read(grant,authority,|step|self.raw_control(step,authority),|url,grant|{
            let timeout=authority.remaining_at(Instant::now())?.min(Duration::from_secs(45));
            let response=authority.storage_client.get(url).timeout(timeout)
                .header(RANGE,format!("bytes={}-{}",grant.offset,grant.end()-1))
                .header(ACCEPT,"application/octet-stream").header(ACCEPT_ENCODING,"identity")
                .send_io().map_err(|_|anyhow!("WPS raw storage read failed"))?;
            let status=response.status();let headers=response.headers().clone();
            verify_range(grant,status,&headers,response)
        })?;
        let receipt=StrictRawRangeReceiptV2{
            group:grant.object.group,parent:grant.object.parent,file:grant.object.file,version:grant.object.version,
            offset:grant.offset,len:grant.len,stored_bytes:grant.object.stored_bytes,
            status:206,content_range,storage_host:authority.host.clone(),blake3:grant.digest.clone(),
        };
        Ok((bytes,receipt))
    }
    /// Independent opt-in raw pack range using the managed saved-session
    /// owner. Never use legacy hydration, transparent decode, automatic
    /// fallback/retry, arbitrary URL, ambient proxy or credentials at storage.
    /// Caller must separately hold/requalify current catalog and key grant.
    pub fn read_strict_raw_range_v2(&self,grant:&StrictRawRangeGrantV2,authority:&ApprovedRawStorageV2)->Result<Vec<u8>>{
        self.read_strict_raw_range_observed_v2(grant,authority).map(|(bytes,_)|bytes)
    }
    /// Strict HTTP 206 envelope read for append-only `head-<32hex>.json`
    /// (`<= 64 KiB`), bracketed by account + metadata + terminal parent listing
    /// corroboration and exact stored SHA-1 verification.
    pub fn read_strict_head_envelope_v2(&self,expected:&ExpectedRawObjectV2,authority:&ApprovedRawStorageV2)->Result<(Vec<u8>,StrictRawRangeReceiptV2)>{
        use protocol_digest::{Digest,Sha1};
        expected.validate()?;
        authority.require_live_at(Instant::now())?;
        let suffix=expected.name.strip_prefix("head-").and_then(|s|s.strip_suffix(".json"))
            .context("WPS strict head reader permits only head-<32hex>.json")?;
        ensure!(lower_hex(suffix,32)&&expected.stored_bytes<=64*1024,
            "WPS strict head reader requires head-<32hex>.json <= 64 KiB");
        let len=usize::try_from(expected.stored_bytes)?;
        let mut control=|step:RawControl|self.raw_control(step,authority);
        expected.require_login(&fresh_codec_login(&control(RawControl::Login)?)?)?;
        let meta_before=control(RawControl::Metadata(expected.file))?;
        verify_raw_object_with_live_corroboration(&meta_before,expected,&mut control)?;
        let ticket=control(RawControl::Ticket{group:expected.group,file:expected.file})?;
        let raw=verify_raw_ticket_envelope(&ticket,expected)?;
        let url=authority.qualify_ticket(raw)?;
        let timeout=authority.remaining_at(Instant::now())?.min(Duration::from_secs(45));
        let response=authority.storage_client.get(url).timeout(timeout)
            .header(RANGE,format!("bytes=0-{}",len-1))
            .header(ACCEPT,"application/octet-stream").header(ACCEPT_ENCODING,"identity")
            .send_io().map_err(|_|anyhow!("WPS head storage read failed"))?;
        ensure!(response.status()==reqwest::StatusCode::PARTIAL_CONTENT,"WPS head read requires exact 206");
        let headers=response.headers().clone();
        let content_range=format!("bytes 0-{}/{}",len-1,expected.stored_bytes);
        ensure!(one(&headers,CONTENT_RANGE)?==Some(content_range.as_str())
            &&one(&headers,CONTENT_LENGTH)?==Some(len.to_string().as_str())
            &&allowed_raw_range_content_type(one(&headers,CONTENT_TYPE)?)
            &&one(&headers,CONTENT_ENCODING)?.is_none_or(|v|v=="identity")
            &&one(&headers,TRANSFER_ENCODING)?.is_none(),
            "WPS head 206 response headers unqualified");
        let mut bytes=Vec::with_capacity(len);
        response.take(len as u64+1).read_to_end(&mut bytes).map_err(|_|anyhow!("WPS head body read failed"))?;
        ensure!(bytes.len()==len&&::hex::encode(Sha1::digest(&bytes))==expected.stored_sha1,
            "WPS head 206 body SHA-1 or extent differs");
        let meta_after=control(RawControl::Metadata(expected.file))?;
        verify_raw_object_with_live_corroboration(&meta_after,expected,&mut control)?;
        expected.require_login(&fresh_codec_login(&control(RawControl::Login)?)?)?;
        authority.require_live_at(Instant::now())?;
        let b3=blake3::hash(&bytes).to_hex().to_string();
        let receipt=StrictRawRangeReceiptV2{
            group:expected.group,parent:expected.parent,file:expected.file,version:expected.version,
            offset:0,len,stored_bytes:expected.stored_bytes,status:206,content_range,
            storage_host:authority.host.clone(),blake3:b3,
        };
        Ok((bytes,receipt))
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use reqwest::header::HeaderValue;
    fn headers(range:&str,len:&str)->HeaderMap{
        let mut h=HeaderMap::new();h.insert(CONTENT_RANGE,HeaderValue::from_str(range).unwrap());
        h.insert(CONTENT_LENGTH,HeaderValue::from_str(len).unwrap());h
    }
    #[test]
    fn strict_raw_range_verifies_identity_headers_digest_and_no_fallback()->Result<()>{
        let payload=b"synthetic-range";
        let expected=ExpectedRawObjectV2{userid:9,companyid:0,is_company_account:false,group:7,parent:6,file:8,
            version:3,name:"immutable.pack".into(),stored_bytes:1024,stored_sha1:"a".repeat(40)};
        let make_grant=||StrictRawRangeGrantV2::new(expected.clone(),10,payload.len(),blake3::hash(payload).to_hex().as_str());
        let grant=make_grant()?;
        let approval=ApprovedRawStorageV2::new("storage.example.test",vec!["93.184.216.34:443".parse()?],Duration::from_secs(60))?;
        assert!(ApprovedRawStorageV2::new("storage.example.test",vec!["127.0.0.1:443".parse()?],Duration::from_secs(60)).is_err());
        assert!(approval.require_live_at(approval.deadline).is_err());
        assert!(approval.qualify_ticket("https://storage.example.test.evil.test/object?sig=x").is_err());
        assert!(approval.qualify_ticket("https://user@storage.example.test/object").is_err());
        let h=headers(&format!("bytes 10-{}/1024",grant.end()-1),&payload.len().to_string());
        assert_eq!(verify_range(&grant,reqwest::StatusCode::PARTIAL_CONTENT,&h,&payload[..])?.into_bytes(),payload);
        assert!(verify_range(&grant,reqwest::StatusCode::OK,&h,&payload[..]).is_err());
        assert!(verify_range(&grant,reqwest::StatusCode::RANGE_NOT_SATISFIABLE,&h,&payload[..]).is_err());
        assert!(verify_range(&grant,reqwest::StatusCode::FOUND,&h,&payload[..]).is_err());
        let mut duplicate=h.clone();duplicate.append(CONTENT_RANGE,HeaderValue::from_static("bytes 10-24/1024"));
        assert!(verify_range(&grant,reqwest::StatusCode::PARTIAL_CONTENT,&duplicate,&payload[..]).is_err());
        // Ticket envelope validation must reject mismatched identity, nested wrappers, and forbidden aliases.
        assert_eq!(verify_raw_ticket_envelope(&json!({"result":"ok","url":"https://storage.example.test/x"}),&expected)?,"https://storage.example.test/x");
        assert!(verify_raw_ticket_envelope(&json!({"result":"ok","url":"https://storage.example.test/x","id":999}),&expected).is_err());
        assert!(verify_raw_ticket_envelope(&json!({"result":"ok","url":"https://storage.example.test/x","fileinfo":{}}),&expected).is_err());
        assert!(verify_raw_ticket_envelope(&json!({"result":"ok","url":"https://storage.example.test/x","fileId":8}),&expected).is_err());
        assert!(verify_raw_ticket_envelope(&json!({"result":"error","url":"https://storage.example.test/x"}),&expected).is_err());
        let mut duplicate_len=h.clone();duplicate_len.append(CONTENT_LENGTH,HeaderValue::from_str(&payload.len().to_string())?);
        assert!(verify_range(&grant,reqwest::StatusCode::PARTIAL_CONTENT,&duplicate_len,&payload[..]).is_err());
        let wrong=headers("bytes 10-24/1025",&payload.len().to_string());
        assert!(verify_range(&grant,reqwest::StatusCode::PARTIAL_CONTENT,&wrong,&payload[..]).is_err());
        let mut encoding=h.clone();encoding.insert(CONTENT_ENCODING,HeaderValue::from_static("gzip"));
        assert!(verify_range(&grant,reqwest::StatusCode::PARTIAL_CONTENT,&encoding,&payload[..]).is_err());
        let mut multipart=h.clone();multipart.insert(CONTENT_TYPE,HeaderValue::from_static("multipart/byteranges"));
        assert!(verify_range(&grant,reqwest::StatusCode::PARTIAL_CONTENT,&multipart,&payload[..]).is_err());
        let mut extra=payload.to_vec();extra.push(0);
        assert!(verify_range(&grant,reqwest::StatusCode::PARTIAL_CONTENT,&h,&extra[..]).is_err());
        assert!(verify_range(&grant,reqwest::StatusCode::PARTIAL_CONTENT,&h,&payload[..payload.len()-1]).is_err());
        let mut corrupt=payload.to_vec();corrupt[0]^=1;
        assert!(verify_range(&grant,reqwest::StatusCode::PARTIAL_CONTENT,&h,&corrupt[..]).is_err());
        let login=json!({"result":"ok","userid":9,"companyid":0,"is_company_account":false});
        let meta=json!({"result":"ok","fileinfo":{"id":8,"groupid":7,"parentid":6,"fver":3,"fname":"immutable.pack","ftype":"file","deleted":false,"fsize":1024,"fsha":"a".repeat(40)}});
        let ticket=json!({"result":"ok","url":"https://storage.example.test/object?sig=synthetic"});
        let mut steps=Vec::new();
        let observed=qualified_read(&grant,&approval,|step|{
            steps.push(step);Ok(match step{RawControl::Login=>login.clone(),RawControl::Metadata(_)=>meta.clone(),RawControl::Ticket{..}=>ticket.clone(),RawControl::ParentList{..}=>unreachable!("strict metadata needs no parent list")})
        },|url,grant|{
            assert_eq!(url.host_str(),Some("storage.example.test"));
            verify_range(grant,reqwest::StatusCode::PARTIAL_CONTENT,&h,&payload[..])
        })?;
        assert_eq!(observed.as_slice(),payload);
        assert_eq!(steps,vec![RawControl::Login,RawControl::Metadata(8),RawControl::Ticket{group:7,file:8},RawControl::Metadata(8),RawControl::Login]);
        // A verified body for a distinct grant is not authority, even with
        // otherwise identical object, range, extent and expected BLAKE3.
        let foreign_grant=make_grant()?;
        let target_grant=make_grant()?;
        let foreign_proof=verify_range(&foreign_grant,reqwest::StatusCode::PARTIAL_CONTENT,&h,&payload[..])?;
        let mut foreign_steps=Vec::new();
        let foreign=qualified_read(&target_grant,&approval,|step|{
            foreign_steps.push(step);Ok(match step{RawControl::Login=>login.clone(),RawControl::Metadata(_)=>meta.clone(),RawControl::Ticket{..}=>ticket.clone(),RawControl::ParentList{..}=>unreachable!()})
        },|_,_|Ok(foreign_proof)).expect_err("proof from a different grant must not be released");
        assert!(foreign.to_string().contains("different grant"));
        assert_eq!(foreign_steps,vec![RawControl::Login,RawControl::Metadata(8),RawControl::Ticket{group:7,file:8}]);
        assert!(qualified_read(&grant,&approval,|_|panic!("no control on consumed range"),|_,_|panic!("no replay")).is_err());
        let mut stale=meta.clone();stale["fileinfo"]["fver"]=json!(4);
        assert!(qualified_read(&make_grant()?,&approval,|step|Ok(match step{RawControl::Login=>login.clone(),_=>stale.clone()}),
            |_,_|panic!("no storage read on stale identity")).is_err());
        let wrong_ticket=json!({"result":"ok","url":"https://storage.example.test/object","fileid":9});
        assert!(qualified_read(&make_grant()?,&approval,|step|Ok(match step{RawControl::Login=>login.clone(),
            RawControl::Metadata(_)=>meta.clone(),RawControl::Ticket{..}=>wrong_ticket.clone(),RawControl::ParentList{..}=>unreachable!()}),
            |_,_|panic!("no storage on contradictory ticket metadata")).is_err());
        for contradiction in [json!({"parent_id":9}),json!({"type":"folder"})]{
            let mut hostile=ticket.clone();
            for (key,value) in contradiction.as_object().unwrap(){hostile[key]=value.clone();}
            assert!(qualified_read(&make_grant()?,&approval,|step|Ok(match step{RawControl::Login=>login.clone(),
                RawControl::Metadata(_)=>meta.clone(),RawControl::Ticket{..}=>hostile.clone(),RawControl::ParentList{..}=>unreachable!()}),
                |_,_|panic!("no storage on contradictory ticket alias")).is_err());
        }
        let bad_ticket=json!({"result":"ok","url":"https://storage.example.test.evil.test/object"});
        assert!(qualified_read(&make_grant()?,&approval,|step|Ok(match step{RawControl::Login=>login.clone(),
            RawControl::Metadata(_)=>meta.clone(),RawControl::Ticket{..}=>bad_ticket.clone(),RawControl::ParentList{..}=>unreachable!()}),
            |_,_|panic!("no storage request on unapproved ticket")).is_err());
        let mut reads=0;
        assert!(qualified_read(&make_grant()?,&approval,|step|{
            reads+=1;Ok(match step{RawControl::Login=>login.clone(),RawControl::Metadata(_) if reads==4=>stale.clone(),
                RawControl::Metadata(_)=>meta.clone(),RawControl::Ticket{..}=>ticket.clone(),RawControl::ParentList{..}=>unreachable!()})
        },|_,grant|verify_range(grant,reqwest::StatusCode::PARTIAL_CONTENT,&h,&payload[..])).is_err());
        let mut reads=0;
        assert!(qualified_read(&make_grant()?,&approval,|step|{
            reads+=1;Ok(match step{RawControl::Login if reads==5=>json!({"result":"ok","userid":10,"companyid":0,"is_company_account":false}),
                RawControl::Login=>login.clone(),RawControl::Metadata(_)=>meta.clone(),RawControl::Ticket{..}=>ticket.clone(),RawControl::ParentList{..}=>unreachable!()})
        },|_,grant|verify_range(grant,reqwest::StatusCode::PARTIAL_CONTENT,&h,&payload[..])).is_err());
        Ok(())
    }

    #[test]
    fn live_v5_fileid_and_omitted_deleted_corroborate_via_parent_listing()->Result<()>{
        let payload=b"live-wps-ks3-encrypted-preview-slice";
        let sha="0123456789abcdef0123456789abcdef01234567";
        let expected=ExpectedRawObjectV2{userid:1662033382,companyid:619603640,is_company_account:true,
            group:2522670793,parent:605162642054,file:605999000111,version:1,
            name:"pack-01.pack".into(),stored_bytes:2048,stored_sha1:sha.into()};
        let make_grant=||StrictRawRangeGrantV2::new(expected.clone(),64,payload.len(),blake3::hash(payload).to_hex().as_str());
        let approval=ApprovedRawStorageV2::new("ks3-cn-beijing.ksyuncs.com",vec!["93.184.216.34:443".parse()?],Duration::from_secs(60))?;
        let h=headers(&format!("bytes 64-{}/2048",64+payload.len()-1),&payload.len().to_string());
        let login=json!({"result":"ok","userid":1662033382,"companyid":619603640,"is_company_account":true});
        // Real drive.wps.cn v5 metadata shape: uses `fileid`, omits `deleted` and `fsha`.
        let live_meta=json!({"result":"ok","fileinfo":{"ctime":1766900000,"fileid":605999000111i64,"fname":"pack-01.pack",
            "fsize":2048,"ftype":"file","fver":1,"groupid":2522670793i64,"mtime":1766900000,"parentid":605162642054i64}});
        let parent_page=json!({"result":"ok","next_offset":-1,"files":[{
            "id":605999000111i64,"groupid":2522670793i64,"parentid":605162642054i64,"fname":"pack-01.pack",
            "ftype":"file","fver":1,"fsize":2048,"fsha":sha,"deleted":false,"ctime":1766900000,"mtime":1766900000
        }]});
        let ticket=json!({"result":"ok","url":"https://ks3-cn-beijing.ksyuncs.com/kdocs/obj?sig=1"});
        assert!(strict_raw_object(&live_meta,&expected).is_err());
        let mut steps=Vec::new();
        let out=qualified_read(&make_grant()?,&approval,|step|{
            steps.push(step);
            Ok(match step{
                RawControl::Login=>login.clone(),
                RawControl::Metadata(_)=>live_meta.clone(),
                RawControl::ParentList{offset:0,..}=>parent_page.clone(),
                RawControl::Ticket{..}=>ticket.clone(),
                _=>unreachable!(),
            })
        },|_,g|verify_range(g,reqwest::StatusCode::PARTIAL_CONTENT,&h,&payload[..]))?;
        assert_eq!(out.as_slice(),payload);
        assert!(steps.contains(&RawControl::ParentList{group:2522670793,parent:605162642054,offset:0}));
        let mut deleted_page=parent_page.clone();
        deleted_page["files"][0]["deleted"]=json!(true);
        assert!(qualified_read(&make_grant()?,&approval,|step|Ok(match step{
            RawControl::Login=>login.clone(),
            RawControl::Metadata(_)=>live_meta.clone(),
            RawControl::ParentList{..}=>deleted_page.clone(),
            RawControl::Ticket{..}=>ticket.clone(),
        }),|_,_|panic!("deleted object in parent listing must refuse")).is_err());
        Ok(())
    }
}
