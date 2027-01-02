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
use crate::trust_binding::TrustSnapshot;
#[cfg(test)]
const MAX_CA_BYTES:usize=1024*1024;
fn transport_certificates(trust:&TrustSnapshot)->Result<Vec<reqwest013::Certificate>>{
    trust.certificates().iter().map(|der|reqwest013::Certificate::from_der(der).context("invalid WebDAV CA certificate")).collect()
}
#[cfg(test)]
fn parse_ca(bytes:&[u8])->Result<Vec<reqwest013::Certificate>>{transport_certificates(&TrustSnapshot::from_bytes(bytes)?)}
#[cfg(test)]
fn load_ca(path:Option<&str>)->Result<Vec<reqwest013::Certificate>>{transport_certificates(&TrustSnapshot::load(path)?)}
fn make_client(mode:Mode,isolated:bool,no_retry:bool,extra_ca:&[reqwest013::Certificate])->Result<reqwest013::Client>{
        let mut builder=reqwest013::Client::builder();
    if !extra_ca.is_empty(){builder=builder.tls_certs_merge(extra_ca.iter().cloned());}
    if isolated{builder=builder.no_proxy().redirect(reqwest013::redirect::Policy::none());}
    if no_retry{builder=builder.retry(reqwest013::retry::never()).redirect(reqwest013::redirect::Policy::none());}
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
        Mode::H3=>return make_client(mode,false,true,&[]),
    };
    cache.get_or_init(||make_client(mode,false,false,&[]).map_err(|e|e.to_string())).as_ref().cloned().map_err(|_|anyhow::anyhow!("initialize HTTP storage transport"))
}
#[derive(Clone)]
pub(super) struct ProtocolPlan{
    prefs:Prefs,endpoint:reqwest013::Url,extra_ca:Arc<Vec<reqwest013::Certificate>>,trust_marker:String,explicit_ca:bool,choice:Arc<OnceCell<Mode>>,last:Arc<AtomicU8>,
    ordinary:Arc<OnceCell<reqwest013::Client>>,isolated:Arc<OnceCell<reqwest013::Client>>,preview:Arc<OnceCell<reqwest013::Client>>,staged_put:Arc<OnceCell<reqwest013::Client>>,
}
impl ProtocolPlan{
        pub(super) fn new(prefs:Prefs,endpoint:&str)->Result<Self>{Self::new_with_ca(prefs,endpoint,None)}
    pub(super) fn new_with_ca(prefs:Prefs,endpoint:&str,ca_file:Option<&str>)->Result<Self>{
        let endpoint=reqwest013::Url::parse(endpoint).context("invalid WebDAV endpoint")?;
        ensure!(matches!(endpoint.scheme(),"https"|"http")&&endpoint.host_str().is_some()&&endpoint.username().is_empty()&&endpoint.password().is_none()&&endpoint.query().is_none()&&endpoint.fragment().is_none(),"invalid WebDAV endpoint");
        ensure!(!prefs.http3||endpoint.scheme()=="https","WebDAV HTTP/3 requires HTTPS");
        ensure!(!ca_file.is_some_and(|s|!s.trim().is_empty())||endpoint.scheme()=="https","WebDAV CA certificate requires HTTPS");
        let trust=TrustSnapshot::load(ca_file)?;
        Ok(Self{prefs,endpoint,extra_ca:Arc::new(transport_certificates(&trust)?),trust_marker:trust.identity(),explicit_ca:trust.has_explicit_roots(),choice:Arc::new(OnceCell::new()),last:Arc::new(AtomicU8::new(0)),ordinary:Arc::new(OnceCell::new()),isolated:Arc::new(OnceCell::new()),preview:Arc::new(OnceCell::new()),staged_put:Arc::new(OnceCell::new())})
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
                let probe=make_client(Mode::H3,true,true,&self.extra_ca)?;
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
        if !self.prefs.http3&&self.extra_ca.is_empty(){return shared_client(mode)}
        Ok(self.ordinary.get_or_try_init(||async{make_client(mode,false,self.prefs.http3,&self.extra_ca)}).await?.clone())
    }
    pub(super) async fn isolated_request(&self,method:reqwest013::Method,url:reqwest013::Url)->Result<reqwest013::RequestBuilder>{
        self.check_origin(&url)?;
        let mode=self.mode().await?;
        // The isolated empty-collection transport also carries a custom mutation.
        // Never replay it automatically, including H1/H2.
        let client=self.isolated.get_or_try_init(||async{make_client(mode,true,true,&self.extra_ca)}).await?;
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
        let client=self.staged_put.get_or_try_init(||async{make_client(mode,false,true,&self.extra_ca)}).await?;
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
            let mut builder=reqwest013::Client::builder().no_proxy().redirect(reqwest013::redirect::Policy::none()).retry(reqwest013::retry::never())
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
        if self.plan.prefs.http3{
            let url=reqwest013::Url::parse(&req.uri().to_string()).map_err(|_|safe_error("invalid WebDAV request origin"))?;
            self.plan.check_origin(&url).map_err(|_|safe_error("WebDAV transport origin mismatch"))?;
        }
        let uncertain_write=self.plan.prefs.http3&&!read_only(req.method());
        let client=self.plan.ordinary_client(mode).await.map_err(|_|safe_error("initialize WebDAV HTTP transport"))?;
        mode.apply_version(&mut req);
        let response=ReqwestTransport::new(client).fetch(req).await;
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
pub(super) fn attach(op:Operator,plan:Option<ProtocolPlan>)->Result<Operator>{
    let transport=if let Some(plan)=plan{HttpTransporter::new(ObservedTransport{plan})}
    else{HttpTransporter::new(ReqwestTransport::new(shared_client(Mode::H1)?))};
    Ok(op.with_context(OperationContext::new().with_http_transport(transport)))
}
#[cfg(test)]mod tests{
use super::*;
#[test]fn default_and_consumes_only_protocol_options(){let mut o=HashMap::from([("root".into(),"/own".into())]);assert_eq!(Prefs::take(&mut o).unwrap(),Prefs::default());assert_eq!(o.get("root").unwrap(),"/own");}
#[test]fn explicit_h1_and_strict_h2_only(){let mut o=HashMap::from([("http2_enabled".into(),"false".into()),("http3_enabled".into(),"false".into())]);assert_eq!(Prefs::take(&mut o).unwrap(),Prefs{http2:false,http3:false,strict:false});assert!(o.is_empty());let mut o=HashMap::from([("http_strict".into(),"true".into())]);assert_eq!(Prefs::take(&mut o).unwrap(),Prefs{http2:true,http3:false,strict:true});}
#[test]fn unknown_and_unavailable_not_silent(){let mut o=HashMap::from([("http3_enabled".into(),"true".into())]);let p=Prefs::take(&mut o);if cfg!(feature="webdav-http3"){assert!(p.unwrap().http3);}else{assert!(p.unwrap_err().to_string().contains("unavailable"))}let mut o=HashMap::from([("http2_enabled".into(),"maybe".into())]);assert!(Prefs::take(&mut o).is_err());}
#[test]fn protocol_tuning_does_not_rebind_workspace(){let mut c=super::super::Config{processor_family:crate::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"webdav".into(),options:std::collections::BTreeMap::from([("endpoint".into(),"https://fixture.invalid/dav".into()),("root".into(),"/own".into())]),credentials:Default::default()};let original=c.fingerprint().unwrap();let destination=c.destination_fingerprint().unwrap();c.options.insert("http2_enabled".into(),"false".into());c.options.insert("http3_enabled".into(),"false".into());c.options.insert("http_strict".into(),"true".into());assert_eq!(c.fingerprint().unwrap(),original);assert_eq!(c.destination_fingerprint().unwrap(),destination);c.options.insert("root".into(),"/different".into());assert_ne!(c.destination_fingerprint().unwrap(),destination);}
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
    let first=include_bytes!("../tests/fixtures/trust-binding-a.der");
    let other=include_bytes!("../tests/fixtures/trust-binding-b.der");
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
}
