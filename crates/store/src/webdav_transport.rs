//! WebDAV explicit protocol options and actual wire-version reporting.
//! Non-WebDAV stores retain the pre-feature-unification HTTP/1 pool.
use anyhow::{Context,Result,bail,ensure};
use axum::http;
use opendal::{Buffer,HttpBody,HttpTransport,HttpTransporter,OperationContext,Operator};
use opendal_http_transport_reqwest::ReqwestTransport;
use std::{collections::HashMap,sync::{Arc,OnceLock,atomic::{AtomicU8,Ordering}},time::Duration};
use tokio::sync::OnceCell;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) struct Prefs{http2:bool,http3:bool,strict:bool}
impl Default for Prefs{fn default()->Self{Self{http2:true,http3:false,strict:false}}}
fn take_bool(options:&mut HashMap<String,String>,key:&str,default:bool)->Result<bool>{
    match options.remove(key).as_deref(){None=>Ok(default),Some("true")=>Ok(true),Some("false")=>Ok(false),Some(_)=>bail!("invalid WebDAV protocol option {key}: expected true or false")}
}
impl Prefs{
    pub(super) fn take(options:&mut HashMap<String,String>)->Result<Self>{
        let p=Self{http2:take_bool(options,"http2_enabled",true)?,http3:take_bool(options,"http3_enabled",false)?,strict:take_bool(options,"http_strict",false)?};
        if p.http3&&!cfg!(feature="webdav-http3"){bail!("WebDAV HTTP/3 is unavailable in this build")}
        Ok(p)
    }
    fn tcp(self)->Mode{if !self.http2{Mode::H1}else if self.strict{Mode::StrictH2}else{Mode::PreferH2}}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Mode{H1,PreferH2,StrictH2,#[cfg(feature="webdav-http3")]H3}
impl Mode{
    fn apply_version(self,req:&mut http::Request<Buffer>){
        #[cfg(feature="webdav-http3")]
        if self==Self::H3{*req.version_mut()=http::Version::HTTP_3;}
        #[cfg(not(feature="webdav-http3"))]
        let _=req;
    }
    fn request_version(self,req:reqwest013::RequestBuilder)->reqwest013::RequestBuilder{
        #[cfg(feature="webdav-http3")]
        if self==Self::H3{return req.version(http::Version::HTTP_3)}
        req
    }
    fn allows_response_version(self,v:http::Version)->bool{
        match self{
            Self::H1=>matches!(v,http::Version::HTTP_10|http::Version::HTTP_11),
            Self::PreferH2=>matches!(v,http::Version::HTTP_10|http::Version::HTTP_11|http::Version::HTTP_2),
            Self::StrictH2=>v==http::Version::HTTP_2,
            #[cfg(feature="webdav-http3")]
            Self::H3=>v==http::Version::HTTP_3,
        }
    }
}
use cloudsync_base::trust_binding::TrustSnapshot;
use cloudsync_transfer_io::{connection_security::ConnectionSecurity,http_security::{is_redirect_status,redirect_hop}};
#[cfg(test)]
const MAX_CA_BYTES:usize=1024*1024;
fn transport_certificates(trust:&TrustSnapshot)->Result<Vec<reqwest013::Certificate>>{
    trust.certificates().iter().map(|der|reqwest013::Certificate::from_der(der).context("invalid WebDAV CA certificate")).collect()
}
#[cfg(test)]
fn parse_ca(bytes:&[u8])->Result<Vec<reqwest013::Certificate>>{transport_certificates(&TrustSnapshot::from_bytes(bytes)?)}
#[cfg(test)]
fn load_ca(path:Option<&str>)->Result<Vec<reqwest013::Certificate>>{transport_certificates(&TrustSnapshot::load(path)?)}
/// Reqwest 0.13 counterpart of transfer-io's reqwest12_builder. Do not add
/// credentials or cookie storage to the client itself; they belong to hops.
#[doc(hidden)] pub fn reqwest13_builder(security:ConnectionSecurity)->reqwest013::ClientBuilder{
    reqwest013::Client::builder()
        .redirect(reqwest013::redirect::Policy::none())
        .referer(false)
        .retry(reqwest013::retry::never())
        .tls_danger_accept_invalid_certs(security.ignore_tls_certificate_errors)
}
fn make_client(mode:Mode,isolated:bool,extra_ca:&[reqwest013::Certificate],security:ConnectionSecurity)->Result<reqwest013::Client>{
    let mut builder=reqwest13_builder(security);
    if !extra_ca.is_empty(){builder=builder.tls_certs_merge(extra_ca.iter().cloned());}
    if isolated{builder=builder.no_proxy();}
    builder=match mode{
        Mode::H1=>builder.http1_only(),
        Mode::PreferH2=>builder,
        Mode::StrictH2=>builder.http2_prior_knowledge(),
        #[cfg(feature="webdav-http3")]
        Mode::H3=>builder.http3_prior_knowledge().no_proxy().redirect(reqwest013::redirect::Policy::none()).retry(reqwest013::retry::never()).tls_early_data(false),
    };
    builder.build().context("initialize HTTP storage transport")
}
fn shared_client(mode:Mode)->Result<reqwest013::Client>{
    // Preserve the existing shared pools when H3 is not requested.
    static H1:OnceLock<Result<reqwest013::Client,String>>=OnceLock::new();
    static H2:OnceLock<Result<reqwest013::Client,String>>=OnceLock::new();
    static STRICT_H2:OnceLock<Result<reqwest013::Client,String>>=OnceLock::new();
    let cache=match mode{
        Mode::H1=>&H1,Mode::PreferH2=>&H2,Mode::StrictH2=>&STRICT_H2,
        #[cfg(feature="webdav-http3")]
        Mode::H3=>return make_client(mode,false,&[],ConnectionSecurity::default()),
    };
    cache.get_or_init(||make_client(mode,false,&[],ConnectionSecurity::default()).map_err(|e|e.to_string())).as_ref().cloned().map_err(|_|anyhow::anyhow!("initialize HTTP storage transport"))
}
#[derive(Clone)]
pub(super) struct ProtocolPlan{
    prefs:Prefs,security:ConnectionSecurity,endpoint:reqwest013::Url,extra_ca:Arc<Vec<reqwest013::Certificate>>,trust_marker:String,explicit_ca:bool,choice:Arc<OnceCell<Mode>>,last:Arc<AtomicU8>,
    ordinary:Arc<OnceCell<reqwest013::Client>>,isolated:Arc<OnceCell<reqwest013::Client>>,preview:Arc<OnceCell<reqwest013::Client>>,staged_put:Arc<OnceCell<reqwest013::Client>>,
}
impl ProtocolPlan{
        pub(super) fn new(prefs:Prefs,endpoint:&str)->Result<Self>{Self::new_with_ca(prefs,endpoint,None)}
    pub(super) fn new_with_ca(prefs:Prefs,endpoint:&str,ca_file:Option<&str>)->Result<Self>{
        Self::new_with_security(prefs,endpoint,ca_file,ConnectionSecurity::default())
    }
    pub(super) fn new_with_security(prefs:Prefs,endpoint:&str,ca_file:Option<&str>,security:ConnectionSecurity)->Result<Self>{
        let endpoint=reqwest013::Url::parse(endpoint).context("invalid WebDAV endpoint")?;
        ensure!(matches!(endpoint.scheme(),"https"|"http")&&endpoint.host_str().is_some()&&endpoint.username().is_empty()&&endpoint.password().is_none()&&endpoint.query().is_none()&&endpoint.fragment().is_none(),"invalid WebDAV endpoint");
        ensure!(!prefs.http3||endpoint.scheme()=="https","WebDAV HTTP/3 requires HTTPS");
        ensure!(!ca_file.is_some_and(|s|!s.trim().is_empty())||endpoint.scheme()=="https","WebDAV CA certificate requires HTTPS");
        let trust=TrustSnapshot::load(ca_file)?;
        Ok(Self{prefs,security,endpoint,extra_ca:Arc::new(transport_certificates(&trust)?),trust_marker:trust.identity_for_connection_security(security),explicit_ca:trust.has_explicit_roots()||security.ignore_tls_certificate_errors,choice:Arc::new(OnceCell::new()),last:Arc::new(AtomicU8::new(0)),ordinary:Arc::new(OnceCell::new()),isolated:Arc::new(OnceCell::new()),preview:Arc::new(OnceCell::new()),staged_put:Arc::new(OnceCell::new())})
    }
    /// A service-issued temporary HTTPS URL is an independent anonymous
    /// handoff, never permission to attach original DAV credentials. Its
    /// actual HTTP redirect must still consult the shared redirect policy.
    pub(super) fn permits_redirect_handoff(&self)->bool{self.security.follow_redirects}
    pub(super) fn anonymous_redirect_target(&self,response:&reqwest013::Response)->Option<reqwest013::Url>{
        redirect_hop(self.security,response.url(),&http::HeaderMap::new(),response.headers(),&[],0).map(|hop|hop.url)
    }
    pub(super) fn trust_binding(&self)->(&str,bool){(&self.trust_marker,self.explicit_ca)}
    pub(super) fn https_trust_binding(&self)->Option<(String,bool)>{
        (self.endpoint.scheme()=="https").then(||(self.trust_marker.clone(),self.explicit_ca))
    }
    fn check_origin(&self,target:&reqwest013::Url)->Result<()>{
        ensure!(target.scheme()==self.endpoint.scheme()&&target.host_str()==self.endpoint.host_str()&&target.port_or_known_default()==self.endpoint.port_or_known_default()&&target.username().is_empty()&&target.password().is_none(),"WebDAV transport origin mismatch");
        Ok(())
    }
    async fn mode(&self)->Result<Mode>{
        if !self.prefs.http3{return Ok(self.prefs.tcp())}
        #[cfg(not(feature="webdav-http3"))]
        {bail!("WebDAV HTTP/3 is unavailable in this build")}
        #[cfg(feature="webdav-http3")]
        {
            // Probe only the configured endpoint, once per current operator. No auth,
            // no redirects, no body or real file accesses; response status is not authorization.
            let mode=self.choice.get_or_try_init(||async{
                let probe=make_client(Mode::H3,true,&self.extra_ca,self.security)?;
                let result=probe.request(reqwest013::Method::OPTIONS,self.endpoint.clone())
                    .version(http::Version::HTTP_3).timeout(Duration::from_secs(3)).send().await;
                if result.is_ok_and(|r|r.version()==http::Version::HTTP_3){return Ok::<_,anyhow::Error>(Mode::H3)}
                if self.prefs.strict&&!self.prefs.http2{bail!("WebDAV HTTP/3 could not be established")}
                // Safe fallback occurs before dispatching any real request in this plan.
                Ok(self.prefs.tcp())
            }).await?;
            Ok(*mode)
        }
    }
    async fn ordinary_client(&self,mode:Mode)->Result<reqwest013::Client>{
        if !self.prefs.http3&&self.extra_ca.is_empty()&&self.security==ConnectionSecurity::default(){return shared_client(mode)}
        Ok(self.ordinary.get_or_try_init(||async{make_client(mode,false,&self.extra_ca,self.security)}).await?.clone())
    }
    pub(super) async fn isolated_request(&self,method:reqwest013::Method,url:reqwest013::Url)->Result<reqwest013::RequestBuilder>{
        self.check_origin(&url)?;
        let mode=self.mode().await?;
        // The isolated empty-collection transport also carries a custom mutation.
        // Never replay it automatically, including H1/H2.
        let client=self.isolated.get_or_try_init(||async{make_client(mode,true,&self.extra_ca,self.security)}).await?;
        Ok(mode.request_version(client.request(method,url)))
    }
    // Large ordinary PUTs must never use the potentially retryable transport
    // or follow a redirect carrying the authenticated streamed file. This is
    // a distinct client, even when an isolated empty-collection client exists.
    pub(super) async fn staged_put_request(&self,url:reqwest013::Url)->Result<reqwest013::RequestBuilder>{
        self.staged_mutation_request(reqwest013::Method::PUT,url).await
    }
    pub(super) async fn staged_mutation_request(&self,method:reqwest013::Method,url:reqwest013::Url)->Result<reqwest013::RequestBuilder>{
        self.check_origin(&url)?;
        let mode=self.mode().await?;
        // Match ordinary H1/H2 proxy behavior while explicitly disabling
        // redirects and retries. H3 itself always disables the proxy.
        let client=self.staged_put.get_or_try_init(||async{make_client(mode,false,&self.extra_ca,self.security)}).await?;
        Ok(mode.request_version(client.request(method,url)))
    }
    pub(super) fn staged_put_response_version_ok(&self,v:http::Version)->bool{
        // A staged PUT has already selected the same protocol as ordinary
        // requests; do not start a second negotiation on response.
        self.preview_response_version_ok(v)
    }
    // Preview requires an already negotiated protocol choice. Never perform
    // the H3 OPTIONS probe as a side effect of a thumbnail read.
    fn preview_mode(&self)->Result<Mode>{
        if self.prefs.http3{self.choice.get().copied().context("WebDAV preview protocol has not been qualified")}
        else{Ok(self.prefs.tcp())}
    }
    pub(super) fn preview_response_version_ok(&self,v:http::Version)->bool{
        self.preview_mode().is_ok_and(|m|m.allows_response_version(v))
    }
    pub(super) async fn strict_preview_request(&self,method:reqwest013::Method,url:reqwest013::Url)->Result<reqwest013::RequestBuilder>{
        self.check_origin(&url)?;
        #[cfg(test)] let scheme=url.scheme()=="https"||(url.scheme()=="http"&&url.host_str()==Some("127.0.0.1")&&url.port().is_some());
        #[cfg(not(test))] let scheme=url.scheme()=="https";
        ensure!(method==reqwest013::Method::GET&&scheme&&url.query().is_none()&&url.fragment().is_none(),"unqualified WebDAV preview request");
        let mode=self.preview_mode()?;
        let client=self.preview.get_or_try_init(||async{
            let mut builder=reqwest13_builder(self.security).no_proxy()
                .no_gzip().no_brotli().no_deflate().no_zstd().connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(30));
            if !self.extra_ca.is_empty(){builder=builder.tls_certs_merge(self.extra_ca.iter().cloned());}
            builder=match mode{
                Mode::H1=>builder.http1_only(),
                Mode::PreferH2=>builder,
                Mode::StrictH2=>builder.http2_prior_knowledge(),
                #[cfg(feature="webdav-http3")]
                Mode::H3=>builder.http3_prior_knowledge().tls_early_data(false),
            };
            builder.build().map_err(|_|anyhow::anyhow!("WebDAV strict preview client unavailable"))
        }).await?;
        Ok(mode.request_version(client.request(method,url)))
    }
    pub(super) fn observed_protocol(&self,v:http::Version)->(&'static str,bool){
        let (_,actual)=protocol(v);
        let fallback=if self.prefs.http3{actual!="h3"}else{self.prefs.http2&&actual!="h2"};
        (actual,fallback)
    }
    pub(super) fn observe(&self,v:http::Version){
        let (id,_)=protocol(v);
        if self.last.swap(id,Ordering::Relaxed)!=id{
            let (actual,fallback)=self.observed_protocol(v);
            println!("WEBDAV HTTP {{\"http2_enabled\":{},\"http3_enabled\":{},\"actual\":\"{}\",\"fallback\":{}}}",self.prefs.http2,self.prefs.http3,actual,fallback);
        }
    }
}
/// The actual OpenDAL dependency can carry a cached HttpRedirect extension.
/// Do not reuse it: each hop must be independently evaluated and authorized,
/// and a later ordinary operation must never regain old redirect credentials.
#[derive(Clone,Copy,PartialEq,Eq)]
enum StorageHttpKind{S3,Webdav}
#[derive(Clone)]
struct StorageHttpTransport{client:reqwest013::Client,security:ConnectionSecurity,kind:StorageHttpKind}
impl HttpTransport for StorageHttpTransport{
    async fn fetch(&self,req:http::Request<Buffer>)->opendal::Result<http::Response<HttpBody>>{
        fetch_policy(&self.client,req,self.security,self.kind,&[]).await
    }
}
/// Strict Direct routes share the user's TLS choice, but the signed identity,
/// conditional range/commit and unknown-commit contract forbids HTTP replay.
/// This wrapper also rejects cached redirect-target substitution.
pub(super) fn strict_s3_transport(client:reqwest013::Client,security:ConnectionSecurity)->HttpTransporter{
    HttpTransporter::new(StorageHttpTransport{
        client,kind:StorageHttpKind::S3,
        security:ConnectionSecurity{follow_redirects:false,..security},
    })
}
fn qualified_url(request:&http::Request<Buffer>)->opendal::Result<reqwest013::Url>{
    let url=reqwest013::Url::parse(&request.uri().to_string()).map_err(|_|safe_error("invalid storage HTTP request URL"))?;
    if !matches!(url.scheme(),"http"|"https")||!url.has_host()||!url.username().is_empty()||url.password().is_some()||url.fragment().is_some(){
        return Err(safe_error("unqualified storage HTTP request URL"))
    }
    Ok(url)
}
fn signed_s3_request(url:&reqwest013::Url,headers:&http::HeaderMap)->bool{
    // SigV4 and legacy S3 signatures bind host/path/query/method; neither
    // copying an old signature nor signing an arbitrary Location is allowed.
    headers.contains_key(http::header::AUTHORIZATION)
        ||headers.keys().any(|name|matches!(name.as_str(),"x-amz-security-token"|"x-amz-credential"|"x-amz-signature"|"x-amz-server-side-encryption-customer-key"|"x-amz-copy-source"))
        ||url.query_pairs().any(|(name,_)|name.eq_ignore_ascii_case("x-amz-signature")||name.eq_ignore_ascii_case("x-amz-credential")||name.eq_ignore_ascii_case("x-amz-security-token")||name.eq_ignore_ascii_case("awsaccesskeyid")||name.eq_ignore_ascii_case("signature"))
}
fn replayable_read(kind:StorageHttpKind,request:&http::Request<Buffer>)->bool{
    let method=request.method().as_str();
    if matches!(method,"GET"|"HEAD"|"OPTIONS"){return request.body().is_empty()}
    // OpenDAL's only read body is its fixed, noncredential DAV listing
    // document. Do not replay arbitrary body-bearing extension requests.
    const PROPFIND:&[u8]=br#"<?xml version="1.0" encoding="utf-8" ?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#;
    kind==StorageHttpKind::Webdav&&method=="PROPFIND"&&request.body().len()==PROPFIND.len()&&request.body().to_bytes().as_ref()==PROPFIND
}
async fn fetch_policy(
    client:&reqwest013::Client,mut req:http::Request<Buffer>,security:ConnectionSecurity,kind:StorageHttpKind,
    credential_headers:&[http::HeaderName],
)->opendal::Result<http::Response<HttpBody>>{
    // The underlying reqwest transport honors HttpRedirect before checking
    // policy. Remove it before the very first dispatch, not only later hops.
    req.extensions_mut().remove::<opendal::HttpRedirect>();
    let first=qualified_url(&req)?;
    let signed=kind==StorageHttpKind::S3&&signed_s3_request(&first,req.headers());
    let replayable=replayable_read(kind,&req)&&!signed;
    let uncertain_write=!read_only(req.method());
    let original_uri=req.uri().clone();
    let mut completed_hops=0;
    let transport=ReqwestTransport::new(client.clone());
    loop{
        let current=qualified_url(&req)?;
        let method=req.method().clone();
        let version=req.version();
        let current_headers=replayable.then(||req.headers().clone());
        // Buffer clone shares underlying bytes; replayable bodies are only
        // empty or fixed tiny PROPFIND XML. Never clone a mutation payload.
        let read_body=replayable.then(||req.body().clone());
        let reply=match transport.fetch(req).await{
            Ok(reply)=>reply,
            Err(_) if uncertain_write=>return Err(safe_error("storage write outcome requires verification; no automatic replay")),
            Err(_) if completed_hops>0=>return Err(safe_error("storage redirect target request failed; do not reattach credentials")),
            Err(e)=>return Err(e),
        };
        let status=reply.status();
        if uncertain_write&&(status.is_server_error()||status.is_redirection()||matches!(status,http::StatusCode::REQUEST_TIMEOUT|http::StatusCode::TOO_MANY_REQUESTS)){
            return Err(safe_error("storage write outcome requires verification; no automatic replay"))
        }
        if !is_redirect_status(status.as_u16()){
            let mut reply=reply;
            // Never cache a credential-dependent redirect as a later target.
            reply.extensions_mut().remove::<opendal::HttpRedirect>();
            reply.extensions_mut().insert(original_uri);
            return Ok(reply)
        }
        if !security.follow_redirects{return Ok(reply)}
        if signed{return Err(safe_error("S3 signed request redirect requires a separately qualified signature route"))}
        if !replayable||status==http::StatusCode::SEE_OTHER&&!matches!(method.as_str(),"GET"|"HEAD"){
            return Ok(reply)
        }
        let Some(hop)=redirect_hop(security,&current,current_headers.as_ref().expect("read has headers"),reply.headers(),credential_headers,completed_hops)else{return Ok(reply)};
        let target=hop.url.as_str().parse::<http::Uri>().map_err(|_|safe_error("unqualified storage HTTP redirect target"))?;
        let mut next=http::Request::builder().method(method).uri(target).version(version)
            .body(read_body.expect("read has bounded body")).map_err(|_|safe_error("invalid storage HTTP redirect request"))?;
        *next.headers_mut()=hop.headers;
        drop(reply);
        req=next;
        completed_hops+=1;
    }
}
#[derive(Clone)]
struct ObservedTransport{plan:ProtocolPlan}
fn protocol(v:http::Version)->(u8,&'static str){
    match v{http::Version::HTTP_10=>(1,"http/1.0"),http::Version::HTTP_11=>(2,"http/1.1"),http::Version::HTTP_2=>(3,"h2"),http::Version::HTTP_3=>(4,"h3"),_=>(5,"unknown")}
}
fn read_only(method:&http::Method)->bool{matches!(method.as_str(),"GET"|"HEAD"|"OPTIONS"|"PROPFIND")}
fn safe_error(message:&'static str)->opendal::Error{opendal::Error::new(opendal::ErrorKind::Unexpected,message).set_permanent()}
// OpenDAL can normalize a WebDAV listing 404 to a successful empty list.
// Preserve the actual response for this one listing, not a later racing stat.
tokio::task_local!{static LIST_NOT_FOUND:std::cell::Cell<bool>;}
pub(super) async fn list_existing(op:&Operator,path:&str)->opendal::Result<Vec<opendal::Entry>>{
    LIST_NOT_FOUND.scope(std::cell::Cell::new(false),async{
        let entries=op.list(path).await?;
        if LIST_NOT_FOUND.with(|missing|missing.get()){
            return Err(opendal::Error::new(opendal::ErrorKind::NotFound,"WebDAV collection not found"))
        }
        Ok(entries)
    }).await
}
impl HttpTransport for ObservedTransport{
    async fn fetch(&self,mut req:http::Request<Buffer>)->opendal::Result<http::Response<HttpBody>>{
        let mode=self.plan.mode().await.map_err(|_|safe_error("WebDAV configured protocol could not be established"))?;
        let url=qualified_url(&req)?;
        self.plan.check_origin(&url).map_err(|_|safe_error("WebDAV transport origin mismatch"))?;
        let uncertain_write=self.plan.prefs.http3&&!read_only(req.method());
        let client=self.plan.ordinary_client(mode).await.map_err(|_|safe_error("initialize WebDAV HTTP transport"))?;
        mode.apply_version(&mut req);
        let response=fetch_policy(&client,req,self.plan.security,StorageHttpKind::Webdav,&[]).await;
        let reply=match response{Ok(r)=>r,Err(e) if uncertain_write=>return Err(e.set_permanent()),Err(e)=>return Err(e)};
        self.plan.observe(reply.version());
        if !mode.allows_response_version(reply.version()){
            return Err(safe_error("WebDAV response protocol did not match negotiated transport mode"))
        }
        if uncertain_write&&(reply.status().is_server_error()||reply.status().is_redirection()||matches!(reply.status(),http::StatusCode::REQUEST_TIMEOUT|http::StatusCode::TOO_MANY_REQUESTS)){
            return Err(safe_error("WebDAV write outcome requires verification; no automatic replay"))
        }
        if reply.status()==http::StatusCode::NOT_FOUND{
            let _=LIST_NOT_FOUND.try_with(|missing|missing.set(true));
        }
        Ok(reply)
    }
}
pub(super) fn attach(op:Operator,plan:Option<ProtocolPlan>,security:ConnectionSecurity)->Result<Operator>{
    let transport=if let Some(plan)=plan{HttpTransporter::new(ObservedTransport{plan})}
    else{
        let client=if security==ConnectionSecurity::default(){shared_client(Mode::H1)?}else{make_client(Mode::H1,false,&[],security)?};
        HttpTransporter::new(StorageHttpTransport{client,security,kind:StorageHttpKind::S3})
    };
    Ok(op.with_context(OperationContext::new().with_http_transport(transport)))
}
#[cfg(test)]mod tests{
use super::*;
#[test]fn default_and_consumes_only_protocol_options(){let mut o=HashMap::from([("root".into(),"/own".into())]);assert_eq!(Prefs::take(&mut o).unwrap(),Prefs::default());assert_eq!(o.get("root").unwrap(),"/own");}
#[test]fn explicit_h1_and_strict_h2_only(){let mut o=HashMap::from([("http2_enabled".into(),"false".into()),("http3_enabled".into(),"false".into())]);assert_eq!(Prefs::take(&mut o).unwrap(),Prefs{http2:false,http3:false,strict:false});assert!(o.is_empty());let mut o=HashMap::from([("http_strict".into(),"true".into())]);assert_eq!(Prefs::take(&mut o).unwrap(),Prefs{http2:true,http3:false,strict:true});}
#[test]fn unknown_and_unavailable_not_silent(){let mut o=HashMap::from([("http3_enabled".into(),"true".into())]);let p=Prefs::take(&mut o);if cfg!(feature="webdav-http3"){assert!(p.unwrap().http3);}else{assert!(p.unwrap_err().to_string().contains("unavailable"))}let mut o=HashMap::from([("http2_enabled".into(),"maybe".into())]);assert!(Prefs::take(&mut o).is_err());}
#[test]fn protocol_tuning_does_not_rebind_workspace(){let mut c=super::super::Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"webdav".into(),options:std::collections::BTreeMap::from([("endpoint".into(),"https://fixture.invalid/dav".into()),("root".into(),"/own".into())]),credentials:Default::default()};let original=c.fingerprint().unwrap();let destination=c.destination_fingerprint().unwrap();c.options.insert("http2_enabled".into(),"false".into());c.options.insert("http3_enabled".into(),"false".into());c.options.insert("http_strict".into(),"true".into());assert_eq!(c.fingerprint().unwrap(),original);assert_eq!(c.destination_fingerprint().unwrap(),destination);c.options.insert("root".into(),"/different".into());assert_ne!(c.destination_fingerprint().unwrap(),destination);}
#[test]fn explicit_ca_invalid_and_size_fail_closed(){
    assert!(parse_ca(b"not a certificate").is_err());
    assert!(parse_ca(b"-----BEGIN PRIVATE KEY-----\nYWJj\n-----END PRIVATE KEY-----").is_err());
    assert!(parse_ca(b"").is_err());
    assert!(parse_ca(&vec![0;MAX_CA_BYTES+1]).is_err());
    assert!(load_ca(None).unwrap().is_empty());
    assert!(load_ca(Some("")).unwrap().is_empty());
}
#[test]fn immutable_plan_trust_marker_tracks_der_not_path(){
    let t=tempfile::tempdir().unwrap();let a=t.path().join("a.der");let b=t.path().join("b.der");
    let first=include_bytes!("../../../tests/fixtures/trust-binding-a.der");
    let other=include_bytes!("../../../tests/fixtures/trust-binding-b.der");
    std::fs::write(&a,first).unwrap();std::fs::write(&b,first).unwrap();
    let plan=ProtocolPlan::new_with_ca(Prefs::default(),"https://fixture.invalid/dav",a.to_str()).unwrap();
    let moved=ProtocolPlan::new_with_ca(Prefs::default(),"https://fixture.invalid/dav",b.to_str()).unwrap();
    assert_eq!(plan.trust_binding(),moved.trust_binding());assert!(plan.trust_binding().1);
    let marker=plan.trust_binding().0.to_owned();
    std::fs::write(&a,other).unwrap();
    let changed=ProtocolPlan::new_with_ca(Prefs::default(),"https://fixture.invalid/dav",a.to_str()).unwrap();
    assert_eq!(plan.trust_binding().0,marker);assert_ne!(changed.trust_binding().0,marker);
    let system=ProtocolPlan::new(Prefs::default(),"https://fixture.invalid/dav").unwrap();
    assert!(!system.trust_binding().1);assert_ne!(system.trust_binding().0,marker);
}
#[test]fn actual_version_not_preference(){assert_eq!(protocol(http::Version::HTTP_11).1,"http/1.1");assert_eq!(protocol(http::Version::HTTP_2).1,"h2");assert_eq!(protocol(http::Version::HTTP_3).1,"h3");}
#[test]fn response_version_enforcement_and_fallback_never_counts_as_h3(){
    assert!(Mode::H1.allows_response_version(http::Version::HTTP_11));
    assert!(!Mode::H1.allows_response_version(http::Version::HTTP_2));
    assert!(Mode::PreferH2.allows_response_version(http::Version::HTTP_11));
    assert!(Mode::PreferH2.allows_response_version(http::Version::HTTP_2));
    assert!(!Mode::PreferH2.allows_response_version(http::Version::HTTP_3));
    assert!(Mode::StrictH2.allows_response_version(http::Version::HTTP_2));
    assert!(!Mode::StrictH2.allows_response_version(http::Version::HTTP_11));
    assert!(!Mode::StrictH2.allows_response_version(http::Version::HTTP_3));
    #[cfg(feature="webdav-http3")]
    {
        assert!(Mode::H3.allows_response_version(http::Version::HTTP_3));
        assert!(!Mode::H3.allows_response_version(http::Version::HTTP_2));
        assert!(!Mode::H3.allows_response_version(http::Version::HTTP_11));
    }
    let h2_plan=ProtocolPlan::new(Prefs{http2:true,http3:false,strict:false},"https://fixture.invalid/dav").unwrap();
    assert_eq!(h2_plan.observed_protocol(http::Version::HTTP_2),("h2",false));
    assert_eq!(h2_plan.observed_protocol(http::Version::HTTP_11),("http/1.1",true));
    let h3_plan=ProtocolPlan::new(Prefs{http2:true,http3:true,strict:false},"https://fixture.invalid/dav").unwrap();
    assert_eq!(h3_plan.observed_protocol(http::Version::HTTP_3),("h3",false));
    assert_eq!(h3_plan.observed_protocol(http::Version::HTTP_2),("h2",true));
    assert_eq!(h3_plan.observed_protocol(http::Version::HTTP_11),("http/1.1",true));
}
#[test]fn same_origin_and_write_classification(){let p=ProtocolPlan::new(Prefs::default(),"https://fixture.invalid/dav").unwrap();for invalid in ["http://fixture.invalid/dav","https://fixture.invalid:444/dav","https://other.invalid/dav"]{assert!(p.check_origin(&reqwest013::Url::parse(invalid).unwrap()).is_err())}assert!(p.check_origin(&reqwest013::Url::parse("https://fixture.invalid/dav/sub").unwrap()).is_ok());assert!(read_only(&http::Method::OPTIONS));assert!(!read_only(&http::Method::PUT));assert!(!read_only(&http::Method::from_bytes(b"CLOUDSYNC-REMOVE-EMPTY-COLLECTION").unwrap()));}

#[test]
fn security_trust_marker_separates_relaxed_from_strict(){
    let strict=ConnectionSecurity::default();
    let relaxed=ConnectionSecurity{ignore_tls_certificate_errors:true,..strict};
    let trusted=TrustSnapshot::system_only();
    assert_eq!(trusted.identity(),trusted.identity_for_connection_security(strict));
    assert_ne!(trusted.identity(),trusted.identity_for_connection_security(relaxed));
    let a=ProtocolPlan::new_with_security(Prefs::default(),"https://fixture.invalid/dav",None,strict).unwrap();
    let b=ProtocolPlan::new_with_security(Prefs::default(),"https://fixture.invalid/dav",None,relaxed).unwrap();
    assert_ne!(a.trust_binding(),b.trust_binding());
    assert!(!a.trust_binding().1&&b.trust_binding().1);
}

#[test]
fn ordinary_read_classification_never_replays_signed_or_mutation_payloads(){
    let req=http::Request::builder().method("GET").uri("https://fixture.invalid/source").body(Buffer::new()).unwrap();
    assert!(replayable_read(StorageHttpKind::S3,&req));
    let signed_url=reqwest013::Url::parse("https://fixture.invalid/source?X-Amz-Signature=owned").unwrap();
    assert!(signed_s3_request(&signed_url,req.headers()));
    let mut headers=http::HeaderMap::new();
    headers.insert(http::header::AUTHORIZATION,"AWS4-HMAC-SHA256 Credential=owned".parse().unwrap());
    assert!(signed_s3_request(&qualified_url(&req).unwrap(),&headers));
    let mutation=http::Request::builder().method("PUT").uri("https://fixture.invalid/source").body(Buffer::from(bytes::Bytes::from_static(b"owned"))).unwrap();
    assert!(!replayable_read(StorageHttpKind::Webdav,&mutation));
    let nonportable=http::Request::builder().method("PROPFIND").uri("https://fixture.invalid/source").body(Buffer::from(bytes::Bytes::from_static(b"unknown XML"))).unwrap();
    assert!(!replayable_read(StorageHttpKind::Webdav,&nonportable));
}

/// Owned fixture manifest from the synthetic TLS loopback server only. The
/// optional runner supplies the manifest and expected outcome for each case;
/// ordinary CI does not access network or user credentials.
fn owned_fixture()->(serde_json::Value,ConnectionSecurity,String,bool,String){
    let manifest:serde_json::Value=serde_json::from_slice(&std::fs::read(std::env::var("CS_OWNED_CONNECTION_MANIFEST").unwrap()).unwrap()).unwrap();
    for label in ["a","b","plain"]{
        let u=reqwest013::Url::parse(manifest["origins"][label].as_str().unwrap()).unwrap();
        assert!(matches!(u.host_str(),Some("127.0.0.1"|"localhost"))&&u.port().is_some()&&u.username().is_empty()&&u.password().is_none()&&u.query().is_none()&&u.fragment().is_none());
        assert_eq!(u.scheme(),if label=="plain"{"http"}else{"https"});
    }
    let mut options=std::collections::BTreeMap::new();
    for name in cloudsync_transfer_io::connection_security::CONNECTION_SECURITY_OPTION_KEYS{
        if let Ok(value)=std::env::var(name){options.insert(name.to_string(),value);}
    }
    let policy=ConnectionSecurity::from_options(&options).unwrap();
    let route=std::env::var("CS_OWNED_CONNECTION_ROUTE").unwrap();
    assert!(matches!(route.as_str(),"same"|"cross"|"chain"|"loop"|"downgrade"|"userinfo"|"unknown-write"|"target"));
    let trust=std::env::var("CS_OWNED_CONNECTION_CA").as_deref()==Ok("trust");
    let expected=std::env::var("CS_OWNED_CONNECTION_EXPECT").unwrap();
    (manifest,policy,route,trust,expected)
}
fn owned_request(uri:&str,route:&str,with_cookie:bool,signed:bool)->http::Request<Buffer>{
    let mut r=http::Request::builder().method(if route=="unknown-write"{"PUT"}else{"GET"}).uri(uri);
    if signed{r=r.header("authorization","AWS4-HMAC-SHA256 Credential=owned-dummy");}
    else{r=r.header("authorization","Bearer OWNED-CONNECTION-TEST-DUMMY");}
    if with_cookie{r=r.header("cookie","owned_test=synthetic").header("x-owned-test-credential","fixture-only-marker");}
    let payload=if route=="unknown-write"{Buffer::from(bytes::Bytes::from_static(b"owned synthetic write"))}else{Buffer::new()};
    r.body(payload).unwrap()
}
fn assert_owned_status(reply:opendal::Result<http::Response<HttpBody>>,expected:&str){
    if expected=="ERROR"{assert!(reply.is_err(),"expected isolated rejection")}
    else{assert_eq!(reply.unwrap().status().as_u16(),expected.parse::<u16>().unwrap());}
}
#[tokio::test]
#[ignore="requires per-case owned loopback fixture and manifest, no external network"]
async fn owned_reqwest13_policy_adapter(){
    cloudsync_base::storage_config::initialize_tls();
    let(manifest,policy,route,trust,expected)=owned_fixture();
    let mut builder=reqwest13_builder(policy).no_proxy().http1_only();
    if trust{
        let snapshot=TrustSnapshot::load(manifest["ca"].as_str()).unwrap();
        builder=builder.tls_certs_merge(transport_certificates(&snapshot).unwrap());
    }
    let client=builder.build().unwrap();
    let uri=format!("{}/{}",manifest["origins"]["a"].as_str().unwrap(),route);
    let credential=http::HeaderName::from_static("x-owned-test-credential");
    assert_owned_status(fetch_policy(&client,owned_request(&uri,&route,true,false),policy,StorageHttpKind::Webdav,&[credential]).await,&expected);
}

#[test]
#[ignore="requires per-case owned loopback fixture and manifest, no external network"]
fn owned_configured_opendal_connection(){
    use super::super::{OpenStore,Store};
    let(manifest,policy,route,trust,expected)=owned_fixture();
    let endpoint=manifest["origins"]["a"].as_str().unwrap();
    let backend=std::env::var("CS_OWNED_CONNECTION_BACKEND").unwrap();
    assert!(matches!(backend.as_str(),"s3"|"webdav"));
    let mut config:super::super::Config=serde_json::from_value(serde_json::json!({
        "backend":backend,"processor_family":"cloudsync","options":{"endpoint":endpoint,"root":"/"}
    })).unwrap();
    policy.write_options(&mut config.options);
    if config.backend=="s3"{
        assert!(!trust,"S3 has no WebDAV-specific CA-file option");
        for (k,v) in [("bucket","owned-fixture"),("region","us-east-1"),("allow_anonymous","true"),("disable_config_load","true"),("disable_ec2_metadata","true"),("enable_virtual_host_style","false")]{config.options.insert(k.into(),v.into());}
    }else{
        config.options.insert("http2_enabled".into(),"false".into());
        config.options.insert("token".into(),"OWNED-CONNECTION-TEST-DUMMY".into());
        if trust{config.options.insert("tls_ca_file".into(),manifest["ca"].as_str().unwrap().into());}
    }
    let Store::Remote{op,runtime,..}=config.open().unwrap() else{panic!("remote store expected")};
    let uri=format!("{endpoint}/{route}");
    if std::env::var("CS_OWNED_CONNECTION_MODE").as_deref()==Ok("provider-read"){
        assert_eq!(config.backend,"webdav");
        let body=cloudsync_transfer_io::wait_on(&runtime,op.read(&route));
        if expected=="ERROR"{assert!(body.is_err())}else{assert_eq!(expected,"200");assert_eq!(body.unwrap().to_bytes().as_ref(),b"owned fixture target");}
    }else{
        let signed=std::env::var("CS_OWNED_CONNECTION_MODE").as_deref()==Ok("signed-s3");
        let mut req=owned_request(&uri,&route,false,signed);
        if config.backend=="s3"&&!signed{req.headers_mut().remove(http::header::AUTHORIZATION);}
        let reply=cloudsync_transfer_io::wait_on(&runtime,op.context().http_transport().fetch(req));
        assert_owned_status(reply,&expected);
    }
}
}
