// Private read-only bridge for an already-authenticated dedicated S3 Operator.
// Existing S3PreviewOwner contract remains the source of namespace/head authority;
// no production implementation is supplied. No configuration or credential load.
use super::*;
use cloudsync_formats::immutable_pack::{RemotePreviewReadTransport,RemotePreviewReadView,ObservedPreviewAuthority,DEFAULT_PREVIEW_HARD};
use axum::http::{self,header};
use opendal::{Buffer,HttpBody,HttpTransport,HttpTransporter,OperationContext};
use opendal::raw::oio::ReadStream;use futures_util::StreamExt;
use opendal_http_transport_reqwest::ReqwestTransport;
use std::sync::atomic::{AtomicUsize,Ordering};

#[derive(Clone,Eq,PartialEq)]
pub(crate) struct S3PreviewReadGrant{
 pub(crate) view:RemotePreviewReadView,
 pub(crate) pack_etag:String,
 // Trusted session must establish the exact effective signed URL base including
 // bucket addressing and dedicated root. Never derive it from a caller URL.
 pub(crate) canonical_base:reqwest013::Url,
}
impl S3PreviewReadGrant{
 fn valid(&self,scope:&S3PreviewNamespace)->bool{
  let Some(head)=scope.head.as_ref()else{return false};
  let b=&self.canonical_base;let p=b.path();
  #[cfg(test)] let scheme=b.scheme()=="https"||(b.scheme()=="http"&&b.host_str()==Some("127.0.0.1")&&b.port().is_some());
  #[cfg(not(test))] let scheme=b.scheme()=="https";
  scope.valid()&&self.view.valid()&&self.view.owner_incarnation==scope.owner_incarnation&&self.view.remote_epoch==scope.remote_epoch&&
   self.view.binding_id==scope.binding_id&&self.view.generation==head.generation&&self.view.manifest_len==head.sealed_len&&
   self.view.manifest_digest==head.sealed_digest&&self.view.pack.len<=DEFAULT_PREVIEW_HARD as u64&&s3_preview_strong_etag(&self.pack_etag)&&
   scheme&&b.host_str().is_some()&&b.username().is_empty()&&b.password().is_none()&&b.query().is_none()&&b.fragment().is_none()&&
   p.ends_with('/')&&p.ends_with(&scope.operator_root)&&!p.contains("//")&&!p.contains('%')&&!p.contains('\\')&&
   p.bytes().all(|v|v.is_ascii_alphanumeric()||matches!(v,b'/'|b'-'|b'_'|b'.'))&&!p.split('/').any(|v|v=="."||v=="..")
 }
}
pub(crate) trait S3PreviewReadOwner:S3PreviewOwner+Send+Sync{
 // Must attest this exact already-authenticated Operator and current grant via
 // the owner's trusted local authority; names/credentials alone grant nothing. The owner must also qualify pre-established signing with no ambient config/metadata/credential refresh outside this request gate.
 fn current_read_grant(&self,_op:&Operator,_scope:&S3PreviewNamespace)->Result<Option<S3PreviewReadGrant>>{Ok(None)}
}
#[derive(Clone,Copy)]
enum Object{Head,Pack}
#[derive(Clone)]
struct Expected{
 path:String,uri:String,host:String,etag:String,range:Option<String>,content_range:Option<String>,status:u16,len:u64,digest:String,
}
impl Expected{
 fn new(scope:&S3PreviewNamespace,grant:&S3PreviewReadGrant,object:Object)->Result<Self>{
  ensure!(grant.valid(scope),"invalid S3 preview read grant");let head=scope.head.as_ref().context("no current head")?;
  let v=&grant.view;
  let (path,etag,range,content_range,status,len,digest)=match object{
   Object::Head=>(format!("preview/{}/head",scope.binding_id),head.etag.clone(),None,None,200,head.sealed_len,head.sealed_digest.clone()),
   Object::Pack=>{
    let end=v.offset.checked_add(v.range_len).context("range overflow")?-1;
    (format!("preview/{}/packs/{}",scope.binding_id,v.pack.id),grant.pack_etag.clone(),Some(format!("bytes={}-{}",v.offset,end)),
     Some(format!("bytes {}-{}/{}",v.offset,end,v.pack.len)),206,v.range_len,v.range_digest.clone())
   }
  };
  let url=grant.canonical_base.join(&path).map_err(|_|anyhow::anyhow!("invalid S3 preview locator"))?;
  let host=url.host_str().context("S3 preview authority")?;
  let host=if let Some(port)=url.port(){format!("{host}:{port}")}else{host.to_owned()};
  Ok(Self{path,uri:url.as_str().to_owned(),host,etag,range,content_range,status,len,digest})
 }
}
fn err(message:&'static str)->opendal::Error{opendal::Error::new(ErrorKind::Unexpected,message).set_permanent()}
fn one<'a>(h:&'a http::HeaderMap,n:http::HeaderName)->opendal::Result<Option<&'a str>>{
 let values=h.get_all(n);let mut it=values.iter();
 let a=it.next().map(|v|v.to_str()).transpose().map_err(|_|err("invalid S3 preview header"))?;
 if it.next().is_some(){return Err(err("duplicate S3 preview header"));}Ok(a)
}
type OwnerCheck=Arc<dyn Fn()->Result<()>+Send+Sync>;
struct Gate<T:HttpTransport>{inner:T,expected:Expected,owner:OwnerCheck,attempts:Arc<AtomicUsize>,sent:Arc<AtomicUsize>}
impl<T:HttpTransport> HttpTransport for Gate<T>{
 async fn fetch(&self,req:http::Request<Buffer>)->opendal::Result<http::Response<HttpBody>>{
  // The original Operator's signer has already produced this request. Fail
  // before forwarding ANY unexpected method/URI/header; no second attempt,
  // even if the first request was denied.
  if self.attempts.fetch_add(1,Ordering::SeqCst)!=0{return Err(err("S3 preview second request refused"));}
  (self.owner)().map_err(|_|err("S3 preview owner changed"))?;
  let e=&self.expected;let h=req.headers();
  if req.method()!=http::Method::GET||req.uri().to_string()!=e.uri||!req.body().is_empty()||
     one(h,header::IF_MATCH)?!=Some(e.etag.as_str())||one(h,header::RANGE)?!=e.range.as_deref()||
     one(h,header::HOST)?.is_some_and(|v|v!=e.host)||one(h,header::ACCEPT_ENCODING)?.is_some_and(|v|v!="identity")||
     one(h,header::IF_NONE_MATCH)?.is_some()||one(h,header::IF_MODIFIED_SINCE)?.is_some()||one(h,header::IF_UNMODIFIED_SINCE)?.is_some()||
     one(h,header::PROXY_AUTHORIZATION)?.is_some()||one(h,header::AUTHORIZATION)?.is_none_or(str::is_empty){
   return Err(err("S3 preview signed request shape mismatch"));
  }
  (self.owner)().map_err(|_|err("S3 preview owner changed"))?;
  self.sent.fetch_add(1,Ordering::SeqCst);
  let response=self.inner.fetch(req).await.map_err(|_|err("S3 preview transport failed"))?;
  let (parts,body)=response.into_parts();let h=&parts.headers;
  if parts.status.as_u16()!=e.status||one(h,header::ETAG)?!=Some(e.etag.as_str())||
    one(h,header::CONTENT_RANGE)?!=e.content_range.as_deref()||one(h,header::CONTENT_ENCODING)?.is_some_and(|v|v!="identity")||
    one(h,header::CONTENT_LENGTH)?.is_some_and(|v|v.parse::<u64>().ok()!=Some(e.len)){
   return Err(err("S3 preview status/range/etag/length mismatch"));
  }
  (self.owner)().map_err(|_|err("S3 preview owner changed"))?;
  // Raw body chunks never go to the OpenDAL reader until all bytes are
  // independently checked. Accumulator never exceeds the exact expected bound;
  // a transport chunk may already contain excess wire bytes, not copied here.
  // HttpBody ReadStream uses empty Buffer as EOF; filter actual empty frames so a later extra byte cannot hide behind a zero-length chunk.
  let mut body=body.map_inner(|stream|Box::new(stream.filter(|v|futures_util::future::ready(v.as_ref().map_or(true,|b|!b.is_empty())))));
  let mut out=Vec::new();let mut digest=blake3::Hasher::new();
  loop{
   let b=body.read().await.map_err(|_|err("S3 preview body failed"))?;
   if b.is_empty(){break}
   if out.len().checked_add(b.len()).is_none_or(|n|n as u64>e.len){return Err(err("S3 preview body exceeds bound"));}
   for chunk in b{digest.update(&chunk);out.extend_from_slice(&chunk);}
  }
  if out.len() as u64!=e.len||digest.finalize().to_hex().as_str()!=e.digest{return Err(err("S3 preview body identity mismatch"));}
  (self.owner)().map_err(|_|err("S3 preview owner changed"))?;
  let stream=futures_util::stream::iter(vec![Ok(Buffer::from(out))]);
  Ok(http::Response::from_parts(parts,HttpBody::new(stream,Some(e.len))))
 }
}
pub(crate) struct S3PreviewReadBridge<A:S3PreviewReadOwner>{
 op:Arc<Operator>,runtime:Arc<tokio::runtime::Runtime>,owner:Arc<A>,scope:S3PreviewNamespace,grant:S3PreviewReadGrant,authority:ObservedPreviewAuthority,security:cloudsync_base::storage_config::ConnectionSecurity,
}
impl<A:S3PreviewReadOwner+'static> S3PreviewReadBridge<A>{
 #[doc(hidden)] pub fn open(op:Arc<Operator>,runtime:Arc<tokio::runtime::Runtime>,owner:Arc<A>)->Result<Self>{
  Self::open_with_security(op,runtime,owner,cloudsync_base::storage_config::ConnectionSecurity::default())
 }
 pub(crate) fn open_with_security(op:Arc<Operator>,runtime:Arc<tokio::runtime::Runtime>,owner:Arc<A>,security:cloudsync_base::storage_config::ConnectionSecurity)->Result<Self>{
  let info=op.info();let cap=info.capability();
  ensure!(info.scheme()=="s3"&&cap.read&&cap.read_with_if_match,"conditional S3 preview read unavailable");
  let scope=owner.current_namespace(&op)?.context("no authenticated preview S3 namespace")?;
  let grant=owner.current_read_grant(&op,&scope)?.context("no authenticated S3 read grant")?;
  ensure!(scope.valid()&&info.name()==scope.operator_name&&info.root()==scope.operator_root&&grant.valid(&scope),"S3 preview read scope invalid");
  let this=Self{op,runtime,owner,scope,grant,authority:ObservedPreviewAuthority::default(),security};this.check()?;Ok(this)
 }
 fn check(&self)->Result<()>{
  ensure!(self.authority.check(||self.owner.current_namespace(&self.op).is_ok_and(|v|v.as_ref()==Some(&self.scope))&&self.owner.current_read_grant(&self.op,&self.scope).is_ok_and(|v|v.as_ref()==Some(&self.grant))),"S3 preview read authority changed or retired");Ok(())
 }
 fn read_through<T:HttpTransport+'static>(&self,v:&RemotePreviewReadView,object:Object,inner:T)->Result<Vec<u8>>{
  self.check()?;ensure!(v==&self.grant.view&&v.valid(),"S3 preview view mismatch");
  let expected=Expected::new(&self.scope,&self.grant,object)?;
  let op=self.op.clone();let owner=self.owner.clone();let scope=self.scope.clone();let grant=self.grant.clone();let authority=self.authority.clone();
  let guard:OwnerCheck=Arc::new(move||{ensure!(authority.check(||owner.current_namespace(&op).is_ok_and(|v|v.as_ref()==Some(&scope))&&owner.current_read_grant(&op,&scope).is_ok_and(|v|v.as_ref()==Some(&grant))),"S3 preview authority changed or retired");Ok(())});
  let attempts=Arc::new(AtomicUsize::new(0));let sent=Arc::new(AtomicUsize::new(0));
  let gate=Gate{inner,expected:expected.clone(),owner:guard,attempts:attempts.clone(),sent:sent.clone()};
  // Use the existing Operator's signer, not Config::read/open or a new
  // credential lookup. Only the clone gets this one-request raw gate/context.
  let bounded=self.op.as_ref().clone().with_context(OperationContext::new().with_http_transport(HttpTransporter::new(gate)));
  let bytes=cloudsync_transfer_io::wait_on(&self.runtime, async{
   match object{
    Object::Head=>bounded.read_with(&expected.path).if_match(&expected.etag).await,
    Object::Pack=>bounded.read_with(&expected.path).if_match(&expected.etag).range(v.offset..v.offset+v.range_len).await,
   }
  }).map_err(|_|anyhow::anyhow!("S3 preview exact object failed"))?;
  ensure!(attempts.load(Ordering::SeqCst)==1&&sent.load(Ordering::SeqCst)==1&&bytes.len() as u64==expected.len,"S3 preview exact request receipt mismatch");
  let bytes=bytes.to_vec();ensure!(blake3::hash(&bytes).to_hex().as_str()==expected.digest,"S3 preview object identity mismatch");
  self.check()?;Ok(bytes)
 }
 /// Confirm the exact head written by the pending conditional publication.
 /// This is a fresh independent read grant for an actual selected preview
 /// record; empty/new unselected manifests still have no receipt route.
 pub(crate) fn confirm_pending_head(&self,pending:S3PreviewPendingHead,codec:&impl cloudsync_formats::immutable_pack::RecordCodec)->Result<S3PreviewHeadReceipt>{
  self.confirm_pending_head_with(pending,codec,||self.strict_read(&self.grant.view,Object::Head))
 }
 fn confirm_pending_head_with<F:FnOnce()->Result<Vec<u8>>>(&self,pending:S3PreviewPendingHead,codec:&impl cloudsync_formats::immutable_pack::RecordCodec,readback:F)->Result<S3PreviewHeadReceipt>{
  self.check()?;ensure!(codec.authenticated_manifest(),"receipt requires authenticated manifest codec");
  let old=&pending.previous;let new=&self.scope;let head=new.head.as_ref().context("receipt has no observed current head")?;
  ensure!(old.valid()&&old.owner_incarnation==new.owner_incarnation&&old.remote_epoch==new.remote_epoch&&
   old.binding_id==new.binding_id&&old.operator_name==new.operator_name&&old.operator_root==new.operator_root&&
   old.head.as_ref().map_or(0,|h|h.generation).checked_add(1)==Some(head.generation)&&
   old.head.as_ref().is_none_or(|h|h.etag!=head.etag&&h.sealed_digest!=head.sealed_digest)&&
   pending.next.generation==head.generation&&pending.next.binding_id==new.binding_id&&
   pending.sealed_digest==head.sealed_digest&&pending.sealed_len==head.sealed_len,
   "pending S3 write does not match freshly observed head");
  cloudsync_formats::immutable_pack::validate_manifest(&pending.next)?;
  // Reuse the existing selected-record authorization predicate; a current
  // grant not represented by this head cannot authorize a receipt.
  let store=cloudsync_formats::immutable_pack::RemotePreviewReadStore::open(self)?;
  let entry=pending.next.entries.get(&format!("preview:{}",self.grant.view.logical_id))
   .context("receipt selected record absent")?;
  let pack=pending.next.packs.get(&entry.pack_id).context("receipt selected pack absent")?;
  ensure!(cloudsync_formats::immutable_pack::PackStore::permits_selected_record_v1(&store,entry,pack),"receipt selected record grant differs");
  ensure!(self.owner.authorizes_manifest_receipt(&self.op,old,new,&pending.next)?,"fresh owner has not authorized receipt graph/pins");
  self.check()?;
  let sealed=readback()?;
  ensure!(sealed.len() as u64==pending.sealed_len&&blake3::hash(&sealed).to_hex().as_str()==pending.sealed_digest,
   "authoritative S3 head bytes differ from pending write");
  let decoded=codec.open_manifest(&sealed,head.generation)?;
  cloudsync_formats::immutable_pack::validate_manifest(&decoded)?;
  ensure!(decoded==pending.next,"authoritative S3 manifest graph differs");
  ensure!(self.owner.authorizes_manifest_receipt(&self.op,old,new,&decoded)?,"fresh owner receipt authorization changed");
  self.check()?;
  Ok(S3PreviewHeadReceipt{previous:pending.previous,current:new.clone()})
 }
 fn strict_read(&self,v:&RemotePreviewReadView,object:Object)->Result<Vec<u8>>{
  self.check()?;
  // Separate strict read client: no proxy, redirects, retry, decoding or
  // arbitrary endpoint selection. Existing operator signs; no credential
  // extraction or custom CA downgrade. Unsupported trust/endpoint stays HOLD.
  let client=crate::remote_store::storage_http_builder(self.security).no_proxy()
   .no_gzip().no_brotli().no_deflate().no_zstd().connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(30))
   .build().map_err(|_|anyhow::anyhow!("S3 preview strict client unavailable"))?;
  self.read_through(v,object,ReqwestTransport::new(client))
 }
}
impl<A:S3PreviewReadOwner+'static> RemotePreviewReadTransport for S3PreviewReadBridge<A>{
 fn current(&self)->Result<Option<RemotePreviewReadView>>{self.check()?;Ok(Some(self.grant.view.clone()))}
 fn sealed_manifest(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{self.strict_read(v,Object::Head)}
 fn immutable_range(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{self.strict_read(v,Object::Pack)}
}

#[cfg(test)]
mod tests{
 use super::*;
 use cloudsync_formats::immutable_pack::{Domain,PackClass,PackInfo};
 use std::sync::atomic::AtomicBool;
 fn opaque(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
 struct Owner{op:Arc<Operator>,scope:S3PreviewNamespace,grant:S3PreviewReadGrant,active:Arc<AtomicBool>}
 impl S3PreviewOwner for Owner{
  fn current_namespace(&self,op:&Operator)->Result<Option<S3PreviewNamespace>>{
   Ok((std::ptr::eq(op,self.op.as_ref())&&self.active.load(Ordering::SeqCst)).then(||self.scope.clone()))
  }
 }
 impl S3PreviewReadOwner for Owner{
  fn current_read_grant(&self,op:&Operator,scope:&S3PreviewNamespace)->Result<Option<S3PreviewReadGrant>>{
   Ok((std::ptr::eq(op,self.op.as_ref())&&scope==&self.scope&&self.active.load(Ordering::SeqCst)).then(||self.grant.clone()))
  }
 }
 #[derive(Clone)]
 struct Fake{expected:Expected,body:Vec<u8>,mode:u8,seen:Arc<Mutex<Vec<(String,String,String)>>>,active:Arc<AtomicBool>}
 impl HttpTransport for Fake{
  async fn fetch(&self,req:http::Request<Buffer>)->opendal::Result<http::Response<HttpBody>>{
   let range=req.headers().get(header::RANGE).and_then(|v|v.to_str().ok()).unwrap_or("").to_owned();
   let etag=req.headers().get(header::IF_MATCH).and_then(|v|v.to_str().ok()).unwrap_or("").to_owned();
   self.seen.lock().unwrap().push((req.uri().to_string(),range,etag));
   let e=&self.expected;let mut status=e.status;let mut etag=e.etag.clone();let mut range=e.content_range.clone();let mut b=self.body.clone();
   match self.mode{1=>status=200,2=>etag="\"wrong\"".into(),3=>range=Some("bytes 1-2/99".into()),4=>{b.pop();},5=>b.push(1),6=>{b[0]^=1;},7=>status=302,8=>self.active.store(false,Ordering::SeqCst),9=>status=206,_=>{}}
   let mut reply=http::Response::builder().status(status).header(header::ETAG,etag);
   if let Some(cr)=range{reply=reply.header(header::CONTENT_RANGE,cr);}if self.mode==10{reply=reply.header(header::CONTENT_RANGE,"bytes 0-1/2");}if self.mode==11{reply=reply.header(header::CONTENT_ENCODING,"gzip");}
   if self.mode!=4&&self.mode!=5&&self.mode!=13{reply=reply.header(header::CONTENT_LENGTH,(b.len()+if self.mode==12{1}else{0}).to_string());}
   if self.mode==7{reply=reply.header(header::LOCATION,"http://127.0.0.1:9/wrong");}
   let chunks=if self.mode==13{vec![Ok(Buffer::from(b)),Ok(Buffer::new()),Ok(Buffer::from(vec![1]))]}else{vec![Ok(Buffer::from(b))]};
   Ok(reply.body(HttpBody::new(futures_util::stream::iter(chunks),None)).unwrap())
  }
 }
 struct RejectNetwork;
 impl HttpTransport for RejectNetwork{
  async fn fetch(&self,_:http::Request<Buffer>)->opendal::Result<http::Response<HttpBody>>{
   Err(err("fixture original context refuses every HTTP request"))
  }
 }
 #[test]
 fn s3_preview_existing_operator_strict_head_and_pack_request_gate()->Result<()>{
  ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"own fixture");
  for n in ["AWS_PROFILE","AWS_SHARED_CREDENTIALS_FILE","AWS_CONFIG_FILE","AWS_SESSION_TOKEN","AWS_WEB_IDENTITY_TOKEN_FILE","AWS_ROLE_ARN","AWS_CONTAINER_CREDENTIALS_RELATIVE_URI","AWS_CONTAINER_CREDENTIALS_FULL_URI","AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY"]{
   ensure!(std::env::var_os(n).is_none(),"ambient fixture credential setting");
  }
  let rt=Arc::new(tokio::runtime::Builder::new_current_thread().enable_all().build()?);
  let op={let _r=rt.enter();Arc::new(Operator::from_iter::<opendal::services::S3>([
   ("endpoint","http://127.0.0.1:9"),("bucket","cs-preview-synthetic"),("root","/dedicated-preview/"),("region","us-east-1"),
   ("access_key_id","synthetic-only"),("secret_access_key","synthetic-only-not-a-real-secret"),("disable_config_load","true"),("disable_ec2_metadata","true"),("enable_virtual_host_style","false")
  ].into_iter().map(|(k,v)|(k.to_owned(),v.to_owned())))?.with_context(OperationContext::new().with_http_transport(HttpTransporter::new(RejectNetwork))))};
  let head=b"synthetic sealed manifest receipt".to_vec();let range=b"synthetic encrypted record".to_vec();
  let binding=opaque(b"binding");let dir=opaque(b"directory");let pack=PackInfo{domain:Domain::Preview,class:PackClass{domain:Domain::Preview,binding_id:binding.clone(),
   parent_id:opaque(b"parent"),directory_id:Some(dir.clone()),policy_revision:1,key_version:Some(1),encrypted:true,temperature:1},id:opaque(b"pack identity"),len:128,payload_len:96};
  let scope=S3PreviewNamespace{owner_incarnation:opaque(b"owner"),remote_epoch:opaque(b"epoch"),binding_id:binding.clone(),operator_name:op.info().name().to_owned(),
   operator_root:op.info().root().to_owned(),head:Some(S3PreviewHead{generation:2,etag:"\"head-etag\"".into(),sealed_digest:opaque(&head),sealed_len:head.len() as u64})};
  let view=RemotePreviewReadView{owner_incarnation:scope.owner_incarnation.clone(),remote_epoch:scope.remote_epoch.clone(),binding_id:binding,directory_id:dir,
   logical_id:opaque(b"logical"),generation:2,manifest_len:head.len() as u64,manifest_digest:opaque(&head),pack,offset:7,range_len:range.len() as u64,range_digest:opaque(&range)};
  let grant=S3PreviewReadGrant{view:view.clone(),pack_etag:"\"pack-etag\"".into(),canonical_base:reqwest013::Url::parse("http://127.0.0.1:9/cs-preview-synthetic/dedicated-preview/")?};
  let active=Arc::new(AtomicBool::new(true));let owner=Arc::new(Owner{op:op.clone(),scope:scope.clone(),grant:grant.clone(),active:active.clone()});
  let bridge=S3PreviewReadBridge::open(op.clone(),rt.clone(),owner.clone())?;
  let seen=Arc::new(Mutex::new(Vec::new()));
  let fake=|object,mode|->Result<Fake>{Ok(Fake{expected:Expected::new(&scope,&grant,object)?,body:match object{Object::Head=>head.clone(),Object::Pack=>range.clone()},mode,seen:seen.clone(),active:active.clone()})};
  ensure!(bridge.read_through(&view,Object::Head,fake(Object::Head,0)?)?==head,"strict head actual OpenDAL dispatch");
  ensure!(bridge.read_through(&view,Object::Pack,fake(Object::Pack,0)?)?==range,"strict pack actual OpenDAL dispatch");
  {let log=seen.lock().unwrap();let h=Expected::new(&scope,&grant,Object::Head)?;let p=Expected::new(&scope,&grant,Object::Pack)?;
   ensure!(log.as_slice()==[(h.uri,String::new(),h.etag),(p.uri,p.range.context("range")?,p.etag)],"exact signed head+pack dispatch set");}
  // Directly challenge the raw gate before the fake transport is reached.
  let e=Expected::new(&scope,&grant,Object::Pack)?;
  let make_req=|mode:u8|->Result<http::Request<Buffer>>{
   let uri=if mode==3{"http://127.0.0.1:1/wrong".to_owned()}else{e.uri.clone()};
   let method=if mode==4{http::Method::HEAD}else{http::Method::GET};
   let mut req=http::Request::builder().method(method).uri(uri).header(header::AUTHORIZATION,"Synthetic only");
   req=req.header(header::IF_MATCH,if mode==1{"\"wrong\""}else{e.etag.as_str()});
   req=req.header(header::RANGE,if mode==2{"bytes=0-0"}else{e.range.as_deref().context("pack range")?});
   if mode==5{req=req.header(header::RANGE,"bytes=0-0");}
   Ok(req.body(Buffer::new())?)
  };
  for mode in 1..=5{
   seen.lock().unwrap().clear();let gate=Gate{inner:fake(Object::Pack,0)?,expected:e.clone(),owner:Arc::new(||Ok(())),attempts:Arc::new(AtomicUsize::new(0)),sent:Arc::new(AtomicUsize::new(0))};
   ensure!(bridge.runtime.block_on(gate.fetch(make_req(mode)?)).is_err()&&gate.sent.load(Ordering::SeqCst)==0&&seen.lock().unwrap().is_empty(),"wrong signed shape reached fake transport");
  }
  seen.lock().unwrap().clear();
  let gate=Gate{inner:fake(Object::Pack,0)?,expected:e.clone(),owner:Arc::new(||Ok(())),attempts:Arc::new(AtomicUsize::new(0)),sent:Arc::new(AtomicUsize::new(0))};
  ensure!(bridge.runtime.block_on(gate.fetch(make_req(0)?)).is_ok(),"direct exact shape refused");
  ensure!(bridge.runtime.block_on(gate.fetch(make_req(0)?)).is_err()&&gate.sent.load(Ordering::SeqCst)==1&&seen.lock().unwrap().len()==1,"raw replay reached fake transport");
  for mode in [1,2,3,4,5,6,7,8,10,11,12,13]{
   seen.lock().unwrap().clear();
   let candidate=S3PreviewReadBridge::open(op.clone(),rt.clone(),owner.clone())?;
   ensure!(candidate.read_through(&view,Object::Pack,fake(Object::Pack,mode)?).is_err(),"invalid raw response accepted");
   ensure!(seen.lock().unwrap().len()==1,"retry/fallback raw dispatch");
   active.store(true,Ordering::SeqCst);
   if mode==8{ensure!(candidate.current().is_err()&&candidate.read_through(&view,Object::Pack,fake(Object::Pack,0)?).is_err()&&seen.lock().unwrap().len()==1,"in-flight revoked S3 lease resurrected");}
  }
  seen.lock().unwrap().clear();ensure!(bridge.read_through(&view,Object::Head,fake(Object::Head,9)?).is_err()&&seen.lock().unwrap().len()==1,"206 head accepted or retried");
  seen.lock().unwrap().clear();let mut wrong=view.clone();wrong.generation+=1;
  ensure!(bridge.read_through(&wrong,Object::Pack,fake(Object::Pack,0)?).is_err()&&seen.lock().unwrap().is_empty(),"wrong view dispatched");
  active.store(false,Ordering::SeqCst);ensure!(bridge.read_through(&view,Object::Head,fake(Object::Head,0)?).is_err()&&seen.lock().unwrap().is_empty(),"revoked owner dispatched");
  active.store(true,Ordering::SeqCst);ensure!(bridge.read_through(&view,Object::Pack,fake(Object::Pack,0)?).is_err()&&bridge.current().is_err()&&seen.lock().unwrap().is_empty(),"revoked S3 lease resurrected");
  let fresh=S3PreviewReadBridge::open(op,rt,owner)?;
  ensure!(fresh.read_through(&view,Object::Pack,fake(Object::Pack,0)?)?==range&&seen.lock().unwrap().len()==1,"fresh granted range failed");
  Ok(())
 }
 // Synthetic HTTP transport for this receipt boundary only. OpenDAL performs
 // the real conditional PUT dispatch; no network endpoint or real credentials.
 #[derive(Clone)]
 struct ReceiptPutFixture{
  uri:String,mode:u8,expected:Vec<u8>,written:Arc<Mutex<Option<Vec<u8>>>>,requests:Arc<AtomicUsize>,
 }
 impl HttpTransport for ReceiptPutFixture{
  async fn fetch(&self,req:http::Request<Buffer>)->opendal::Result<http::Response<HttpBody>>{
   self.requests.fetch_add(1,Ordering::SeqCst);
   if req.method()!=http::Method::PUT||req.uri().to_string()!=self.uri||
      req.headers().get(header::IF_NONE_MATCH).and_then(|v|v.to_str().ok())!=Some("*")||
      !req.headers().contains_key(header::AUTHORIZATION)||req.body().to_vec()!=self.expected{
     return Err(err("unexpected synthetic conditional PUT shape"));
   }
   if self.mode==2{return Err(err("synthetic ambiguous conditional write"))}
   if self.mode==1{
    let body=b"<Error><Code>PreconditionFailed</Code><Message>synthetic conflict</Message></Error>".to_vec();
    return Ok(http::Response::builder().status(412).header(header::CONTENT_TYPE,"application/xml")
      .header(header::CONTENT_LENGTH,body.len().to_string())
      .body(HttpBody::new(futures_util::stream::iter(vec![Ok(Buffer::from(body))]),None)).unwrap());
   }
   *self.written.lock().unwrap()=Some(req.body().to_vec());
   Ok(http::Response::builder().status(200).header(header::ETAG,"\"new-head\"")
     .header(header::CONTENT_LENGTH,"0").body(HttpBody::new(futures_util::stream::empty::<opendal::Result<Buffer>>(),Some(0))).unwrap())
  }
 }
 struct ReceiptPublisher{op:Arc<Operator>,scope:S3PreviewNamespace,next:cloudsync_formats::immutable_pack::Manifest}
 impl S3PreviewOwner for ReceiptPublisher{
  fn current_namespace(&self,op:&Operator)->Result<Option<S3PreviewNamespace>>{
   Ok(std::ptr::eq(op,self.op.as_ref()).then(||self.scope.clone()))
  }
  fn authorizes_manifest_transition(&self,op:&Operator,scope:&S3PreviewNamespace,next:&cloudsync_formats::immutable_pack::Manifest)->Result<bool>{
   Ok(std::ptr::eq(op,self.op.as_ref())&&scope==&self.scope&&next==&self.next)
  }
 }
 struct ReceiptReader{
  op:Arc<Operator>,previous:S3PreviewNamespace,current:S3PreviewNamespace,grant:S3PreviewReadGrant,
  expected:cloudsync_formats::immutable_pack::Manifest,active:Arc<AtomicBool>,pack_and_pins_observed:bool,calls:Arc<AtomicUsize>,
 }
 impl S3PreviewOwner for ReceiptReader{
  fn current_namespace(&self,op:&Operator)->Result<Option<S3PreviewNamespace>>{
   Ok((std::ptr::eq(op,self.op.as_ref())&&self.active.load(Ordering::SeqCst)).then(||self.current.clone()))
  }
  fn authorizes_manifest_receipt(&self,op:&Operator,old:&S3PreviewNamespace,new:&S3PreviewNamespace,m:&cloudsync_formats::immutable_pack::Manifest)->Result<bool>{
   self.calls.fetch_add(1,Ordering::SeqCst);
   Ok(std::ptr::eq(op,self.op.as_ref())&&self.active.load(Ordering::SeqCst)&&self.pack_and_pins_observed&&
     old==&self.previous&&new==&self.current&&m==&self.expected)
  }
 }
 impl S3PreviewReadOwner for ReceiptReader{
  fn current_read_grant(&self,op:&Operator,scope:&S3PreviewNamespace)->Result<Option<S3PreviewReadGrant>>{
   Ok((std::ptr::eq(op,self.op.as_ref())&&self.active.load(Ordering::SeqCst)&&scope==&self.current).then(||self.grant.clone()))
  }
 }

 #[test]
 fn s3_preview_pending_head_requires_fresh_authoritative_receipt()->Result<()>{
  use cloudsync_base::allow_roots::Binding;
  use cloudsync_formats::immutable_pack::{Manifest,PackBuilder,Placement,Format,GroupMode,RecordCodec,prepare_scoped};
  use cloudsync_formats::repository_key_codec::{KeySuite,PublicParameters,pack_binding};
  use std::collections::BTreeMap;
  // This fixture uses synthetic pack bytes and an injected HTTP transport,
  // not a workspace or the USN journal; no environment mode is required.
  for n in ["AWS_PROFILE","AWS_SHARED_CREDENTIALS_FILE","AWS_CONFIG_FILE","AWS_SESSION_TOKEN","AWS_WEB_IDENTITY_TOKEN_FILE","AWS_ROLE_ARN","AWS_CONTAINER_CREDENTIALS_RELATIVE_URI","AWS_CONTAINER_CREDENTIALS_FULL_URI","AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY"]{
   ensure!(std::env::var_os(n).is_none(),"ambient fixture credential setting");
  }
  let rt=Arc::new(tokio::runtime::Builder::new_current_thread().enable_all().build()?);
  let open=|transport:HttpTransporter|->Result<Arc<Operator>>{
   let _r=rt.enter();
   Ok(Arc::new(Operator::from_iter::<opendal::services::S3>([
    ("endpoint","http://127.0.0.1:9"),("bucket","cs-preview-synthetic"),("root","/dedicated-preview/"),("region","us-east-1"),
    ("access_key_id","synthetic-only"),("secret_access_key","synthetic-only-not-a-real-secret"),("disable_config_load","true"),
    ("disable_ec2_metadata","true"),("enable_virtual_host_style","false")
   ].into_iter().map(|(k,v)|(k.to_owned(),v.to_owned())))?.with_context(OperationContext::new().with_http_transport(transport))))
  };
  let binding=Binding::new("managed-local",&opaque(b"receipt repository"),&opaque(b"receipt repository"))
   .map_err(|_|anyhow::anyhow!("synthetic binding unavailable"))?;
  let binding_id=pack_binding(&binding)?;
  let codec=KeySuite::new("synthetic receipt only",&PublicParameters{scheme:1,salt:[7;32],key_version:1},&binding)?;
  let dir=tempfile::tempdir()?;
  let directory_id=opaque(b"receipt directory");let logical=opaque(b"receipt item");
  let encoded=prepare_scoped(logical.clone(),opaque(b"receipt version"),1,1,binding_id.clone(),directory_id.clone(),
   Placement{parent_id:opaque(b"receipt parent"),temperature:1},Domain::Preview,Format::Raw,true,Some(1),b"owned synthetic preview bytes",&codec)?;
  let (stages,entries)=PackBuilder::new(dir.path().to_path_buf(),cloudsync_formats::immutable_pack::DEFAULT_PREVIEW_SOFT)?
   .build(Domain::Preview,&[encoded],GroupMode::Directory,&codec)?;
  ensure!(stages.len()==1&&entries.len()==1,"synthetic pack graph");
  let pack=stages[0].info().clone();let entry=entries[0].clone();
  let manifest=Manifest{generation:1,binding_id:binding_id.clone(),entries:BTreeMap::from([(format!("preview:{logical}"),entry.clone())]),
   packs:BTreeMap::from([(pack.id.clone(),pack.clone())]),tombstones:BTreeMap::new()};
  cloudsync_formats::immutable_pack::validate_manifest(&manifest)?;
  let sealed=codec.seal_manifest(&manifest)?;
  let make_pending=|mode:u8|->Result<(Result<S3PreviewPendingOutcome>,S3PreviewNamespace,Option<Vec<u8>>,usize)>{
   let written=Arc::new(Mutex::new(None));let requests=Arc::new(AtomicUsize::new(0));
   let put=ReceiptPutFixture{uri:format!("http://127.0.0.1:9/cs-preview-synthetic/dedicated-preview/preview/{binding_id}/head"),
    mode,expected:sealed.clone(),written:written.clone(),requests:requests.clone()};
   let op=open(HttpTransporter::new(put))?;
   let previous=S3PreviewNamespace{owner_incarnation:opaque(b"receipt owner"),remote_epoch:opaque(b"receipt epoch"),binding_id:binding_id.clone(),
    operator_name:op.info().name().to_owned(),operator_root:op.info().root().to_owned(),head:None};
   let publisher=ReceiptPublisher{op:op.clone(),scope:previous.clone(),next:manifest.clone()};
   let cas=S3PreviewCas::open(op.as_ref(),rt.as_ref(),&publisher)?;
   let outcome=cas.cas_head_pending(0,&sealed,&codec);
   let observed=written.lock().unwrap().clone();let count=requests.load(Ordering::SeqCst);
   Ok((outcome,previous,observed,count))
  };
  let (conflict,_,written,requests)=make_pending(1)?;
  ensure!(matches!(conflict?,S3PreviewPendingOutcome::Conflict)&&written.is_none()&&requests==1,"conflict must not issue pending receipt");
  let (ambiguous,_,written,requests)=make_pending(2)?;
  ensure!(ambiguous.is_err()&&written.is_none()&&requests==1,"ambiguous write must not issue pending receipt or retry the synthetic transport");
  for variant in 0..=9{
   let (written,previous,observed,requests)=make_pending(0)?;
   ensure!(requests==1,"conditional write dispatch count");
   let S3PreviewPendingOutcome::Written(pending)=written? else{anyhow::bail!("conditional write missing pending token")};
   let observed=observed.context("conditional write receipt unavailable")?;
   ensure!(observed==sealed,"conditional PUT did not write expected sealed bytes");
   // A separate authenticated Operator/owner observes the actual sealed body
   // and its strong ETag. Pending does not manufacture this current grant.
   let op=open(HttpTransporter::new(RejectNetwork))?;
   let mut current=previous.clone();
   current.head=Some(S3PreviewHead{generation:1,etag:"\"new-head\"".into(),sealed_digest:opaque(&observed),sealed_len:observed.len() as u64});
   if variant==1{current.remote_epoch=opaque(b"wrong epoch")}
   if variant==2{current.head.as_mut().unwrap().sealed_digest=opaque(b"wrong head digest")}
   if variant==3{current.head.as_mut().unwrap().generation=2}
   if variant==9{current.owner_incarnation=opaque(b"wrong owner incarnation")}
   let head=current.head.as_ref().unwrap();
   let view=RemotePreviewReadView{owner_incarnation:current.owner_incarnation.clone(),remote_epoch:current.remote_epoch.clone(),
    binding_id:binding_id.clone(),directory_id:directory_id.clone(),logical_id:logical.clone(),generation:head.generation,
    manifest_len:head.sealed_len,manifest_digest:head.sealed_digest.clone(),pack:pack.clone(),offset:entry.offset,range_len:entry.stored_len,range_digest:entry.stored_digest.clone()};
   let grant=S3PreviewReadGrant{view:view.clone(),pack_etag:"\"pack-etag\"".into(),
    canonical_base:reqwest013::Url::parse("http://127.0.0.1:9/cs-preview-synthetic/dedicated-preview/")?};
   let active=Arc::new(AtomicBool::new(true));let calls=Arc::new(AtomicUsize::new(0));
   let seen=Arc::new(Mutex::new(Vec::new()));
   let fake=Fake{expected:Expected::new(&current,&grant,Object::Head)?,body:observed,mode:match variant{5=>6,6=>8,7=>2,_=>0},
    seen:seen.clone(),active:active.clone()};
   // Existing owners that implement only the read grant must continue to
   // deny receipt issuance by default, without dispatching a request.
   if variant==8{
    let owner=Arc::new(Owner{op:op.clone(),scope:current.clone(),grant:grant.clone(),active:active.clone()});
    let bridge=S3PreviewReadBridge::open(op,rt.clone(),owner)?;
    ensure!(bridge.confirm_pending_head_with(pending,&codec,||bridge.read_through(&view,Object::Head,fake)).is_err()
     &&seen.lock().unwrap().is_empty(),"default receipt authorization dispatched");
    continue;
   }
   let owner=Arc::new(ReceiptReader{op:op.clone(),previous:previous.clone(),current:current.clone(),grant:grant.clone(),expected:manifest.clone(),
    active:active.clone(),pack_and_pins_observed:variant!=4,calls:calls.clone()});
   let bridge=S3PreviewReadBridge::open(op,rt.clone(),owner)?;
   let result=bridge.confirm_pending_head_with(pending,&codec,||bridge.read_through(&view,Object::Head,fake));
   if variant==0{
    let receipt=result?;ensure!(receipt.previous_generation()==0&&receipt.current_head()==head&&calls.load(Ordering::SeqCst)==2&&seen.lock().unwrap().len()==1,
     "receipt requires independent owner checks before and after strict head read");
   }else{
    ensure!(result.is_err(),"wrong generation/epoch/digest/pins/revoked/altered readback issued receipt");
    ensure!(seen.lock().unwrap().len()==if variant<=4||variant==9{0}else{1},"invalid receipt request reached transport or retried");
   }
  }
  Ok(())
 }

 #[test]
 #[ignore="requires separately approved owned standard loopback S3 fixture"]
 fn standard_s3_pending_head_authoritative_receipt_and_cold_preview()->Result<()>{
  use cloudsync_base::allow_roots::Binding;
  use cloudsync_formats::immutable_pack::{Manifest,PackBuilder,Placement,Format,GroupMode,RecordCodec,prepare_scoped,RemotePreviewReadStore,read_committed_record};
  use cloudsync_formats::repository_key_codec::{KeySuite,PublicParameters,pack_binding};
  use std::collections::BTreeMap;
  let required=|n:&str|std::env::var(format!("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_{n}")).context("owned loopback fixture input required");
  let endpoint=required("ENDPOINT")?;
  let addr=endpoint.strip_prefix("http://").context("literal loopback only")?.parse::<std::net::SocketAddrV4>()?;
  ensure!(*addr.ip()==std::net::Ipv4Addr::LOCALHOST&&addr.port()!=0&&endpoint==format!("http://{addr}"),"literal loopback only");
  let nonce=required("NONCE")?;
  ensure!(nonce.len()==32&&nonce.bytes().all(|v|v.is_ascii_hexdigit()&&!v.is_ascii_uppercase()),"fixture nonce");
  for n in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy","AWS_PROFILE","AWS_DEFAULT_PROFILE","AWS_SHARED_CREDENTIALS_FILE","AWS_CONFIG_FILE","AWS_SESSION_TOKEN","AWS_SECURITY_TOKEN","AWS_WEB_IDENTITY_TOKEN_FILE","AWS_ROLE_ARN","AWS_CONTAINER_CREDENTIALS_RELATIVE_URI","AWS_CONTAINER_CREDENTIALS_FULL_URI","AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY"]{
   ensure!(std::env::var_os(n).is_none(),"ambient fixture setting");
  }
  let access=required("ACCESS")?;let secret=required("SECRET")?;
  ensure!(!access.is_empty()&&!secret.is_empty(),"synthetic fixture credentials missing");
  let bucket=format!("dot-preview-{nonce}");let root=format!("/preview-fixture-{nonce}/");
  let rt=Arc::new(tokio::runtime::Builder::new_current_thread().enable_all().build()?);
  let open=||->Result<Arc<Operator>>{
   let _r=rt.enter();
   let client=reqwest013::Client::builder().no_proxy().redirect(reqwest013::redirect::Policy::none())
    .retry(reqwest013::retry::never()).connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(15)).http1_only().build()?;
   Ok(Arc::new(Operator::from_iter::<opendal::services::S3>([
    ("endpoint",endpoint.clone()),("bucket",bucket.clone()),("root",root.clone()),("region","us-east-1".into()),
    ("access_key_id",access.clone()),("secret_access_key",secret.clone()),("disable_config_load","true".into()),
    ("disable_ec2_metadata","true".into()),("enable_virtual_host_style","false".into())
   ].into_iter().map(|(k,v)|(k.to_owned(),v)))?.with_context(OperationContext::new().with_http_transport(HttpTransporter::new(ReqwestTransport::new(client))))))
  };
  let a=open()?;let b=open()?;ensure!(!Arc::ptr_eq(&a,&b),"independent fixture Operators");
  let binding=Binding::new("managed-local",&opaque(nonce.as_bytes()),&opaque(nonce.as_bytes()))
   .map_err(|_|anyhow::anyhow!("synthetic binding unavailable"))?;
  let binding_id=pack_binding(&binding)?;
  let codec=KeySuite::new("synthetic standard receipt only",&PublicParameters{scheme:1,salt:[8;32],key_version:1},&binding)?;
  let dir=tempfile::tempdir()?;
  let directory_id=opaque(b"standard receipt directory");let logical=opaque(b"standard receipt item");
  let build=|revision:u64,color:u8|->Result<(Manifest,Vec<u8>)>{
   let image=image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(16,16,image::Rgba([color,17,33,255])));
   let mut png=std::io::Cursor::new(Vec::new());image.write_to(&mut png,image::ImageFormat::Png)?;let png=png.into_inner();
   let encoded=prepare_scoped(logical.clone(),opaque(&png),revision,1,binding_id.clone(),directory_id.clone(),
    Placement{parent_id:opaque(b"standard receipt parent"),temperature:1},Domain::Preview,Format::Raw,true,Some(1),&png,&codec)?;
   let (stages,entries)=PackBuilder::new(dir.path().to_path_buf(),cloudsync_formats::immutable_pack::DEFAULT_PREVIEW_SOFT)?
    .build(Domain::Preview,&[encoded],GroupMode::Directory,&codec)?;
   ensure!(stages.len()==1&&entries.len()==1,"fixture pack stage");
   let pack=stages[0].info().clone();let entry=entries[0].clone();
   Ok((Manifest{generation:revision,binding_id:binding_id.clone(),entries:BTreeMap::from([(format!("preview:{logical}"),entry)]),
    packs:BTreeMap::from([(pack.id.clone(),pack)]),tombstones:BTreeMap::new()},png))
  };
  let (old,_)=build(1,11)?;let (mut next,png)=build(2,21)?;
  let old_pack=old.packs.values().next().context("old fixture pack")?.clone();
  let new_pack=next.packs.values().next().context("new fixture pack")?.clone();
  next.packs.insert(old_pack.id.clone(),old_pack.clone());
  cloudsync_formats::immutable_pack::validate_manifest(&old)?;cloudsync_formats::immutable_pack::validate_manifest(&next)?;
  let old_sealed=codec.seal_manifest(&old)?;let sealed=codec.seal_manifest(&next)?;
  let pack_key=|p:&cloudsync_formats::immutable_pack::PackInfo|format!("preview/{binding_id}/packs/{}",p.id);
  let head_key=format!("preview/{binding_id}/head");
  let staged=|p:&cloudsync_formats::immutable_pack::PackInfo|->Result<Vec<u8>>{Ok(std::fs::read(dir.path().join(format!("{}.pack",p.id)))?)};
  ensure!(rt.block_on(a.stat(&head_key)).is_err_and(|e|e.kind()==ErrorKind::NotFound),"fixture head must be absent");
  let genesis=S3PreviewNamespace{owner_incarnation:opaque(nonce.as_bytes()),remote_epoch:opaque(b"standard receipt epoch"),binding_id:binding_id.clone(),
    operator_name:a.info().name().to_owned(),operator_root:a.info().root().to_owned(),head:None};
  {
   let publisher=ReceiptPublisher{op:a.clone(),scope:genesis.clone(),next:old.clone()};let cas=S3PreviewCas::open(a.as_ref(),rt.as_ref(),&publisher)?;
   cas.create_pack(&old_pack.id,&staged(&old_pack)?)?;
   ensure!(matches!(cas.cas_head(0,&old_sealed,&codec)?,S3PreviewCasOutcome::WrittenAwaitingAuthoritativeReadback),"fixture prior head");
  }
  let old_meta=rt.block_on(b.stat(&head_key))?;let old_etag=old_meta.etag().context("previous head ETag")?.to_owned();
  ensure!(s3_preview_strong_etag(&old_etag)&&old_meta.content_length()==old_sealed.len() as u64,"previous head identity");
  let old_observed=rt.block_on(async{b.read_with(&head_key).if_match(&old_etag).await})?.to_vec();
  ensure!(old_observed==old_sealed&&codec.open_manifest(&old_observed,1)?==old,"previous authenticated graph");
  let old_pack_meta=rt.block_on(b.stat(&pack_key(&old_pack)))?;let old_pack_etag=old_pack_meta.etag().context("old pack ETag")?.to_owned();
  ensure!(s3_preview_strong_etag(&old_pack_etag)&&old_pack_meta.content_length()==old_pack.len,"old pinned pack identity");
  let old_pack_bytes=rt.block_on(async{b.read_with(&pack_key(&old_pack)).if_match(&old_pack_etag).await})?.to_vec();
  ensure!(old_pack_bytes==staged(&old_pack)?&&opaque(&old_pack_bytes)==old_pack.id,"actual prior pack pin");
  let mut previous=genesis;previous.head=Some(S3PreviewHead{generation:1,etag:old_etag,sealed_digest:opaque(&old_observed),sealed_len:old_observed.len() as u64});
  let publisher=ReceiptPublisher{op:a.clone(),scope:previous.clone(),next:next.clone()};let cas=S3PreviewCas::open(a.as_ref(),rt.as_ref(),&publisher)?;
  cas.create_pack(&new_pack.id,&staged(&new_pack)?)?;
  let S3PreviewPendingOutcome::Written(pending)=cas.cas_head_pending(1,&sealed,&codec)? else{anyhow::bail!("pending conditional publication not confirmed")};
  let observed=rt.block_on(b.stat(&head_key))?;let new_etag=observed.etag().context("new head ETag")?.to_owned();
  ensure!(s3_preview_strong_etag(&new_etag)&&new_etag!=previous.head.as_ref().unwrap().etag&&observed.content_length()==sealed.len() as u64,"fresh head observation");
  let new_pack_meta=rt.block_on(b.stat(&pack_key(&new_pack)))?;let new_pack_etag=new_pack_meta.etag().context("new pack ETag")?.to_owned();
  let prior_after=rt.block_on(b.stat(&pack_key(&old_pack)))?;
  ensure!(s3_preview_strong_etag(&new_pack_etag)&&new_pack_meta.content_length()==new_pack.len&&prior_after.etag()==Some(old_pack_etag.as_str())
   &&prior_after.content_length()==old_pack.len&&next.packs.get(&old_pack.id)==Some(&old_pack),"current/prior immutable pack pins");
  let mut current=previous.clone();current.head=Some(S3PreviewHead{generation:2,etag:new_etag,sealed_digest:opaque(&sealed),sealed_len:sealed.len() as u64});
  let head=current.head.as_ref().unwrap();let entry=next.entries.get(&format!("preview:{logical}")).context("fixture selected entry")?;
  let view=RemotePreviewReadView{owner_incarnation:current.owner_incarnation.clone(),remote_epoch:current.remote_epoch.clone(),binding_id:binding_id.clone(),
   directory_id:directory_id.clone(),logical_id:logical.clone(),generation:head.generation,manifest_len:head.sealed_len,manifest_digest:head.sealed_digest.clone(),
   pack:new_pack,offset:entry.offset,range_len:entry.stored_len,range_digest:entry.stored_digest.clone()};
  let grant=S3PreviewReadGrant{view,pack_etag:new_pack_etag,canonical_base:reqwest013::Url::parse(&format!("{endpoint}/{bucket}{root}"))?};
  let calls=Arc::new(AtomicUsize::new(0));let reader=Arc::new(ReceiptReader{op:b.clone(),previous,current:current.clone(),grant,expected:next,
   active:Arc::new(AtomicBool::new(true)),pack_and_pins_observed:true,calls:calls.clone()});
  let bridge=S3PreviewReadBridge::open(b,rt.clone(),reader)?;
  let receipt=bridge.confirm_pending_head(pending,&codec)?;
  ensure!(receipt.previous_generation()==1&&receipt.current_head()==head&&calls.load(Ordering::SeqCst)==2,"actual authoritative receipt");
  let cold=RemotePreviewReadStore::open(&bridge)?;
  let decoded=read_committed_record(&cold,&binding_id,2,&logical,Domain::Preview,&codec)?;
  ensure!(decoded==png,"independent cold preview bytes");
  let image=image::load_from_memory_with_format(&decoded,image::ImageFormat::Png)?;
  ensure!(image.width()==16&&image.height()==16,"independent cold PNG dimensions");
  Ok(())
 }
}
