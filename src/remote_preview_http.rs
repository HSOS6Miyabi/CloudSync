// Internal adapter for a pre-authenticated CS-owned provider namespace.
// No URL/config/env discovery, credentials acquisition, provider registration,
// original downloader, public interface, or automatic activation.
use super::*;
use cloudsync_transfer_io::http::Response;
use reqwest::{Client,Request,header::{HeaderMap,HeaderName,ACCEPT_ENCODING,CONTENT_ENCODING,CONTENT_LENGTH,CONTENT_RANGE,HOST,RANGE,TRANSFER_ENCODING},Method,Url};
use std::sync::OnceLock;
use std::time::Duration;

static PREVIEW_HTTP_CLIENT: OnceLock<Client> = OnceLock::new();

fn shared_preview_http_client()->Result<Client>{
 if let Some(client)=PREVIEW_HTTP_CLIENT.get(){return Ok(client.clone())}
 // Do not use ambient proxy/auth/cookies/redirects or transparent decoders.
 let built=Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).retry(reqwest::retry::never())
  .no_gzip().no_brotli().no_deflate().no_zstd()
  .connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(30))
  .build().map_err(|_|anyhow::anyhow!("preview HTTP client unavailable"))?;
 Ok(PREVIEW_HTTP_CLIENT.get_or_init(||built).clone())
}

#[derive(Clone,PartialEq,Eq)]
pub(crate) struct VerifiedPreviewHttpGrant {
 // Only an authenticated provider owner may supply these current values.
 // Identity is an independently established owner/provider namespace ID, not
 // inferred from a user-entered URL or a possession of a pack digest.
 pub(crate) namespace_identity:String,
 pub(crate) canonical_base:Url,
 pub(crate) view:RemotePreviewReadView,
}
impl VerifiedPreviewHttpGrant {
 fn valid(&self)->bool {
  let b=&self.canonical_base;
  let https=b.scheme()=="https";
  #[cfg(test)] let scheme_ok=https||(b.scheme()=="http"&&b.host_str()==Some("127.0.0.1")&&b.port().is_some());
  #[cfg(not(test))] let scheme_ok=https;
  let p=b.path();
  self.view.valid()&&self.view.pack.len<=DEFAULT_PREVIEW_HARD as u64&&self.view.range_len<=DEFAULT_PREVIEW_HARD as u64&&opaque(&self.namespace_identity)&&scheme_ok&&b.host_str().is_some()&&
   b.username().is_empty()&&b.password().is_none()&&b.query().is_none()&&b.fragment().is_none()&&
   p.starts_with('/')&&p.ends_with('/')&&!p.contains("//")&&!p.contains('%')&&!p.contains('\\')&&
   p.bytes().all(|x|x.is_ascii_alphanumeric()||matches!(x,b'/'|b'-'|b'_'|b'.'))&&
   !p.split('/').any(|s|s=="."||s=="..")
 }
 fn expected_url(&self,object:PreviewHttpObject)->Result<Url>{
  ensure!(self.valid(),"unqualified preview namespace");
  let path=match object{
   PreviewHttpObject::Manifest=>format!("manifest/{}",self.view.generation),
   PreviewHttpObject::ExactPackRange=>format!("pack/{}",self.view.pack.id),
  };
  self.canonical_base.join(&path).map_err(|_|anyhow::anyhow!("invalid preview object locator"))
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum PreviewHttpObject { Manifest, ExactPackRange }

// No arbitrary locator or credential input exposed to callers. The trusted
// provider establishes current owner, endpoint, pack scope and key generation,
// then signs one fixed GET using its already-qualified session. The adapter
// independently checks the exact generated URL and headers before transmission.
// Providers requiring presigned query URLs/cross-origin redirects remain HOLD.
pub(crate) trait AuthenticatedPreviewHttpProvider {
 fn current_verified_grant(&self)->Result<Option<VerifiedPreviewHttpGrant>>{Ok(None)}
 fn sign_preview_get(&self,_grant:&VerifiedPreviewHttpGrant,_object:PreviewHttpObject)->Result<Request>{
  anyhow::bail!("authenticated preview HTTP provider unavailable")
 }
}
pub(crate) struct ProviderPreviewHttpTransport<'a,P:AuthenticatedPreviewHttpProvider>{
 provider:&'a P,grant:VerifiedPreviewHttpGrant,client:Client,authority:ObservedPreviewAuthority,
}
impl<'a,P:AuthenticatedPreviewHttpProvider> ProviderPreviewHttpTransport<'a,P>{
 pub(crate) fn open(provider:&'a P)->Result<Self>{
  let grant=provider.current_verified_grant().map_err(|_|anyhow::anyhow!("preview HTTP authority unavailable"))?.context("no authenticated preview HTTP grant")?;
  ensure!(grant.valid(),"unqualified preview HTTP grant");
  let client=shared_preview_http_client()?;
  let this=Self{provider,grant,client,authority:ObservedPreviewAuthority::default()};this.check()?;Ok(this)
 }
 fn check(&self)->Result<()>{
  ensure!(self.authority.check(||self.provider.current_verified_grant().is_ok_and(|v|v.as_ref()==Some(&self.grant))),"preview HTTP owner/namespace/view changed or retired");Ok(())
 }
 fn single<'h>(headers:&'h HeaderMap,name:HeaderName)->Result<Option<&'h str>>{
  let values=headers.get_all(name);let mut all=values.iter();
  let first=all.next().map(|v|v.to_str()).transpose().map_err(|_|anyhow::anyhow!("invalid preview HTTP header"))?;
  ensure!(all.next().is_none(),"duplicate preview HTTP header");Ok(first)
 }
 fn receive(&self,view:&RemotePreviewReadView,object:PreviewHttpObject)->Result<Vec<u8>>{
  self.check()?;
  ensure!(view==&self.grant.view&&view.valid(),"preview HTTP requested view mismatch");
  let expected_url=self.grant.expected_url(object)?;
  let (len,digest,range,content_range,status)=match object{
    PreviewHttpObject::Manifest=>(view.manifest_len,&view.manifest_digest,None,None,200u16),
    PreviewHttpObject::ExactPackRange=>{
     let end=view.offset.checked_add(view.range_len).context("range bound")?-1;
     (view.range_len,&view.range_digest,Some(format!("bytes={}-{}",view.offset,end)),
       Some(format!("bytes {}-{}/{}",view.offset,end,view.pack.len)),206u16)
    }
  };
  let req=self.provider.sign_preview_get(&self.grant,object).map_err(|_|anyhow::anyhow!("preview HTTP signing unavailable"))?;
  ensure!(req.method()==Method::GET&&req.url()==&expected_url&&req.body().is_none()&&req.timeout().is_none(),"preview HTTP signed request mismatch");
  let h=req.headers();
  ensure!(Self::single(h,RANGE)?==range.as_deref()&&Self::single(h,ACCEPT_ENCODING)?==Some("identity")&&
    Self::single(h,HOST)?.is_none()&&Self::single(h,CONTENT_LENGTH)?.is_none()&&Self::single(h,TRANSFER_ENCODING)?.is_none()&&Self::single(h,reqwest::header::PROXY_AUTHORIZATION)?.is_none(),
    "preview HTTP signed header mismatch");
  // Current authorization is checked independently after signing, before the
  // only possible send. The signed request never reaches another origin.
  self.check()?;
  let mut response=cloudsync_transfer_io::http::execute(&self.client,req).map_err(|_|anyhow::anyhow!("preview HTTP request failed"))?;
  ensure!(response.url()==&expected_url&&response.status().as_u16()==status,"preview HTTP status/origin mismatch");
  Self::check_headers(&response,content_range.as_deref(),len)?;
  self.check()?;
  // Read at most exact+1 application bytes; actual size AND digest required.
  let mut b=Vec::new();
  (&mut response).take(len.checked_add(1).context("preview HTTP body bound")?).read_to_end(&mut b)
   .map_err(|_|anyhow::anyhow!("preview HTTP body read failed"))?;
  ensure!(b.len() as u64==len&&hash(&b)==*digest,"preview HTTP body identity mismatch");
  self.check()?;Ok(b)
 }
 fn check_headers(response:&Response,expected_content_range:Option<&str>,len:u64)->Result<()>{
  let h=response.headers();
  ensure!(Self::single(h,CONTENT_ENCODING)?.is_none_or(|v|v=="identity")&&
    Self::single(h,TRANSFER_ENCODING)?.is_none()&&
    Self::single(h,CONTENT_RANGE)?==expected_content_range,"preview HTTP response range/encoding mismatch");
  if let Some(n)=Self::single(h,CONTENT_LENGTH)?{
   ensure!(n.parse::<u64>().ok()==Some(len),"preview HTTP declared length mismatch");
  }
  Ok(())
 }
}
impl<P:AuthenticatedPreviewHttpProvider> RemotePreviewReadTransport for ProviderPreviewHttpTransport<'_,P>{
 fn current(&self)->Result<Option<RemotePreviewReadView>>{self.check()?;Ok(Some(self.grant.view.clone()))}
 fn sealed_manifest(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{self.receive(v,PreviewHttpObject::Manifest)}
 fn immutable_range(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{self.receive(v,PreviewHttpObject::ExactPackRange)}
}

#[cfg(test)]
mod tests{
 use super::*;
 use std::{cell::{Cell,RefCell},net::{TcpListener,TcpStream},sync::{Arc,Mutex,mpsc,atomic::{AtomicBool,Ordering}},time::Instant};
 const TOKEN:&str="synthetic-private-preview-provider-only";
 struct Provider{grant:RefCell<Option<VerifiedPreviewHttpGrant>>,mode:Cell<u8>}
 impl AuthenticatedPreviewHttpProvider for Provider{
  fn current_verified_grant(&self)->Result<Option<VerifiedPreviewHttpGrant>>{Ok(self.grant.borrow().clone())}
  fn sign_preview_get(&self,g:&VerifiedPreviewHttpGrant,object:PreviewHttpObject)->Result<Request>{
   let mut url=g.expected_url(object)?;
   if self.mode.get()==1{url.set_path("/wrong-owner/object");}if self.mode.get()==4{url.set_port(Some(1)).map_err(|_|anyhow::anyhow!("fixture authority"))?;}
   let mut req=Request::new(Method::GET,url);
   req.headers_mut().insert(ACCEPT_ENCODING,"identity".parse()?);
   req.headers_mut().insert(reqwest::header::AUTHORIZATION,format!("Bearer {TOKEN}").parse()?);
   if object==PreviewHttpObject::ExactPackRange{
    let end=g.view.offset+g.view.range_len-1;
    let value=if self.mode.get()==2{"bytes=0-0".to_owned()}else{format!("bytes={}-{}",g.view.offset,end)};
    req.headers_mut().insert(RANGE,value.parse()?);
   }
   if self.mode.get()==3{self.grant.replace(None);}if self.mode.get()==5{req.headers_mut().append(ACCEPT_ENCODING,"identity".parse()?);}if self.mode.get()==6{*req.timeout_mut()=Some(Duration::from_secs(300));}
   Ok(req)
  }
 }
 #[derive(Clone,Debug)]
 struct Seen{key:String,range:String,status:u16,offered:usize}
 // Fixed numeric test-only wire census, before recognized GET/auth/range validation.
 #[derive(Clone,Copy,Default)]
 struct WireCensus{epoch:u32,accepted:u32,finished:u32,lines:u32,pack:u32,manifest:u32,other:u32,serve_errors:u32}
 impl WireCensus{
  fn classify(&mut self,line:&[u8],objects:&BTreeMap<String,Vec<u8>>){
   self.lines=self.lines.saturating_add(1);
   let path=std::str::from_utf8(line).ok().and_then(|s|{
    let mut p=s.split_whitespace();let method=p.next()?;let path=p.next()?;let _=p.next()?;
    (method=="GET"&&p.next().is_none()&&objects.contains_key(path)).then_some(path)
   });
   match path{
    Some(p)if p.contains("/pack/")=>self.pack=self.pack.saturating_add(1),
    Some(p)if p.contains("/manifest/")=>self.manifest=self.manifest.saturating_add(1),
    _=>self.other=self.other.saturating_add(1),
   }
  }
 }
 #[derive(Default)]
 struct FixtureLog{mode:u8,seen:Vec<Seen>,wire:WireCensus}
 struct Loopback{url:Url,stop:Arc<AtomicBool>,log:Arc<Mutex<FixtureLog>>,barrier:mpsc::Sender<mpsc::Sender<()>>,thread:Option<std::thread::JoinHandle<()>>}
 impl Drop for Loopback{fn drop(&mut self){self.stop.store(true,Ordering::SeqCst);if let Some(t)=self.thread.take(){let _=t.join();}}}
 fn serve(mut stream:TcpStream,objects:&BTreeMap<String,Vec<u8>>,mode:u8,log:&Mutex<FixtureLog>,epoch:u32)->Result<()>{
  // Listener remains nonblocking; accepted own fixture stream explicitly uses
  // blocking I/O with the existing timeouts, independent of platform inheritance.
  stream.set_nonblocking(false)?;
  stream.set_read_timeout(Some(Duration::from_secs(2)))?;stream.set_write_timeout(Some(Duration::from_secs(2)))?;
  let mut raw=Vec::new();let mut b=[0u8;1];let mut first_line=false;let deadline=Instant::now()+Duration::from_secs(2);
  while raw.len()<8192{
   let remaining=deadline.checked_duration_since(Instant::now()).filter(|d|!d.is_zero()).context("fixture header deadline")?;
   stream.set_read_timeout(Some(remaining))?;
   if stream.read(&mut b)?==0{break}raw.push(b[0]);
   if !first_line&&raw.ends_with(b"\r\n"){first_line=true;let mut l=log.lock().unwrap();if l.wire.epoch==epoch{l.wire.classify(&raw,objects);}}
   if raw.ends_with(b"\r\n\r\n"){break}
  }
  ensure!(raw.ends_with(b"\r\n\r\n"),"own request bounds");
  let mut lines=std::str::from_utf8(&raw)?.split("\r\n");let parts:Vec<_>=lines.next().context("request")?.split_whitespace().collect();
  ensure!(parts.len()==3&&parts[0]=="GET","own GET only");
  let path=parts[1];let mut bearer=false;let mut range=String::new();
  for line in lines{if let Some((k,v))=line.split_once(':'){
   if k.eq_ignore_ascii_case("authorization"){bearer=v.trim()==format!("Bearer {TOKEN}");}
   if k.eq_ignore_ascii_case("range"){range=v.trim().to_owned();}
  }}
  let data=objects.get(path).filter(|_|bearer).context("unknown own object/auth")?;
  let (mut body,mut status,mut cr)=(data.clone(),200u16,None);
  if path.contains("/pack/"){
   let (off,end)=range.strip_prefix("bytes=").and_then(|v|v.split_once('-')).context("one range")?;
   let off:usize=off.parse()?;let end:usize=end.parse()?;ensure!(off<=end&&end<data.len(),"own range extent");body=data[off..=end].to_vec();status=206;
   cr=Some(format!("bytes {off}-{end}/{}",data.len()));
   match mode{1=>{body=data.clone();status=200;cr=None},2=>{body.pop();},3=>{body.push(0u8);},4=>{cr=Some(format!("bytes {}-{end}/{}",off+1,data.len()));},5=>{body[0]^=1;},6=>{status=302;cr=None;body.clear();},_=>{}}
  }
  {let mut l=log.lock().unwrap();ensure!(l.wire.epoch==epoch&&l.seen.len()<64,"fixture log epoch/bound");l.seen.push(Seen{key:path.to_owned(),range,status,offered:body.len()});}
  write!(stream,"HTTP/1.1 {status} Fixture\r\n")?;
  if let Some(cr)=cr{write!(stream,"Content-Range: {cr}\r\n")?;}
  if status==302{write!(stream,"Location: /wrong-owner/object\r\n")?;}
  if mode==7{
   write!(stream,"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n")?;
   write!(stream,"{:x}\r\n",body.len())?;let _=stream.write_all(&body);let _=stream.write_all(b"\r\n0\r\n\r\n");
   return Ok(());
  }
  if mode!=2&&mode!=3{write!(stream,"Content-Length: {}\r\n",body.len())?;}
  write!(stream,"Connection: close\r\n\r\n")?;let _=stream.write_all(&body);Ok(())
 }
 impl Loopback{
  fn start(objects:BTreeMap<String,Vec<u8>>)->Result<Self>{
   let listener=TcpListener::bind(("127.0.0.1",0))?;listener.set_nonblocking(true)?;
   let url=Url::parse(&format!("http://{}/fixture/",listener.local_addr()?))?;
   let stop=Arc::new(AtomicBool::new(false));let log=Arc::new(Mutex::new(FixtureLog::default()));
   let (barrier,requests)=mpsc::channel::<mpsc::Sender<()>>();let (b,l)=(stop.clone(),log.clone());
   let thread=std::thread::spawn(move||while !b.load(Ordering::SeqCst){match listener.accept(){
    Ok((s,_))=>{
     let (epoch,mode)={let mut x=l.lock().unwrap();x.wire.accepted=x.wire.accepted.saturating_add(1);(x.wire.epoch,x.mode)};
     let error=serve(s,&objects,mode,&l,epoch).is_err();let mut x=l.lock().unwrap();
     if x.wire.epoch==epoch{x.wire.finished=x.wire.finished.saturating_add(1);if error{x.wire.serve_errors=x.wire.serve_errors.saturating_add(1);}}
    }
    Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>{
     while let Ok(reply)=requests.try_recv(){let _=reply.send(());}
     std::thread::sleep(Duration::from_millis(5));
    }
    Err(_)=>break,
   }});
   Ok(Self{url,stop,log,barrier,thread:Some(thread)})
  }
  fn settle(&self)->Result<()>{let(tx,rx)=mpsc::channel();self.barrier.send(tx).map_err(|_|anyhow::anyhow!("fixture barrier unavailable"))?;rx.recv_timeout(Duration::from_secs(8)).context("fixture bounded barrier")?;Ok(())}
  fn clear(&self,mode:u8)->Result<()>{self.settle()?;let mut l=self.log.lock().unwrap();ensure!(l.wire.accepted==l.wire.finished,"fixture unfinished connections");let epoch=l.wire.epoch.checked_add(1).context("fixture epoch")?;l.seen.clear();l.wire=WireCensus{epoch,..WireCensus::default()};l.mode=mode;Ok(())}
  fn snapshot(&self)->Result<(Vec<Seen>,WireCensus)>{self.settle()?;let l=self.log.lock().unwrap();ensure!(l.wire.accepted==l.wire.finished,"fixture unfinished connections");Ok((l.seen.clone(),l.wire))}
  fn no_requests(&self)->Result<bool>{let(s,w)=self.snapshot()?;Ok(s.is_empty()&&w.accepted==0&&w.lines==0)}
 }
 #[test]
 fn authenticated_provider_preview_http_exact_range_no_redirect_or_fallback()->Result<()>{
  ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"own fixture scope required");
  let parent=std::env::temp_dir().canonicalize()?;let d=tempfile::tempdir_in(&parent)?;
  let stage=d.path().join("stage");fs::create_dir(&stage)?;
  let store=Local::open(d.path().join("remote"))?;let codec=TestCodec::new(true)?;
  let id=hash(b"synthetic provider preview record");
  let plain=b"synthetic encrypted preview bytes";
  let encoded=prepare(id.clone(),hash(b"synthetic provider preview source"),1,1,Domain::Preview,Format::Raw,true,Some(1),plain,&codec)?;
  let (packs,entries)=PackBuilder::new(stage,DEFAULT_PREVIEW_SOFT)?.build(Domain::Preview,&[encoded],GroupMode::Directory,&codec)?;
  let zero=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
  let m=append_generation(&store,&zero,&packs,entries,&codec)?;
  let e=&m.entries[&format!("preview:{id}")];let p=m.packs[&e.pack_id].clone();let sealed=store.read_manifest(1)?;
  let view=RemotePreviewReadView{owner_incarnation:hash(b"synthetic owner"),remote_epoch:hash(b"synthetic epoch"),binding_id:m.binding_id.clone(),
   directory_id:e.identity.directory_id.clone(),logical_id:id.clone(),generation:1,manifest_len:sealed.len() as u64,manifest_digest:hash(&sealed),
   pack:p.clone(),offset:e.offset,range_len:e.stored_len,range_digest:e.stored_digest.clone()};
  let pack_path=format!("/fixture/pack/{}",p.id);
  let server=Loopback::start(BTreeMap::from([("/fixture/manifest/1".into(),sealed),(pack_path.clone(),store.read_range(&p,0,p.len)?)]))?;
  let grant=VerifiedPreviewHttpGrant{namespace_identity:hash(b"synthetic provider namespace"),canonical_base:server.url.clone(),view:view.clone()};
  let provider=Provider{grant:RefCell::new(Some(grant.clone())),mode:Cell::new(0)};
  let mut oversized=grant.clone();oversized.view.pack.len=DEFAULT_PREVIEW_HARD as u64+1;
  ensure!(oversized.view.valid(),"fixture must exercise narrower preview hard cap");
  provider.grant.replace(Some(oversized));ensure!(ProviderPreviewHttpTransport::open(&provider).is_err()&&server.no_requests()?,"oversized preview pack accepted");provider.grant.replace(Some(grant.clone()));
  let http=ProviderPreviewHttpTransport::open(&provider)?;let read=RemotePreviewReadStore::open(&http)?;
  ensure!(read_committed_record(&read,&m.binding_id,1,&id,Domain::Preview,&codec)?==plain,"exact provider packed bytes mismatch");
  let (seen,wire)=server.snapshot()?;
  ensure!(seen.len()==2&&seen[0].key=="/fixture/manifest/1"&&seen[0].status==200&&seen[0].offered as u64==view.manifest_len&&seen[1].key==pack_path&&
    seen[1].status==206&&seen[1].offered as u64==view.range_len&&seen[1].range==format!("bytes={}-{}",view.offset,view.offset+view.range_len-1),"actual provider request set");
  ensure!(wire.accepted==2&&wire.finished==2&&wire.lines==2&&wire.pack==1&&wire.manifest==1&&wire.other==0,"actual provider wire census");
  // A mis-signed URL/range or revocation after signing must not send.
  for mode in [1,2,3,4,5,6]{server.clear(0)?;provider.mode.set(mode);
   let candidate=ProviderPreviewHttpTransport::open(&provider)?;let candidate_read=RemotePreviewReadStore::open(&candidate)?;
   ensure!(candidate_read.read_range(&p,view.offset,view.range_len).is_err(),"mis-signed request accepted");
   ensure!(server.no_requests()?,"mis-signed request transmitted");provider.grant.replace(Some(grant.clone()));
   if mode==3{provider.mode.set(0);
    ensure!(candidate.current().is_err()&&candidate_read.read_range(&p,view.offset,view.range_len).is_err()&&server.no_requests()?,"revoked signed request lease resurrected");}
  }
  provider.mode.set(0);
  let mut wrong=grant.clone();wrong.view.remote_epoch=hash(b"changed epoch");provider.grant.replace(Some(wrong));server.clear(0)?;
  ensure!(read.read_manifest(1).is_err()&&server.no_requests()?,"stale scope sent");provider.grant.replace(Some(grant.clone()));
  ensure!(read.read_manifest(1).is_err()&&http.current().is_err()&&server.no_requests()?,"stale scope resurrected");
  let key_http=ProviderPreviewHttpTransport::open(&provider)?;let key_read=RemotePreviewReadStore::open(&key_http)?;
  let mut changed_key=grant.clone();changed_key.view.pack.class.key_version=Some(2);provider.grant.replace(Some(changed_key));
  ensure!(key_read.read_manifest(1).is_err()&&server.no_requests()?,"changed key view sent");provider.grant.replace(Some(grant.clone()));
  ensure!(key_read.read_manifest(1).is_err()&&key_http.current().is_err()&&server.no_requests()?,"old key lease resurrected");
  let http=ProviderPreviewHttpTransport::open(&provider)?;let read=RemotePreviewReadStore::open(&http)?;
  ensure!(read.read_range(&p,view.offset,view.range_len+1).is_err()&&server.no_requests()?,"ungranted range sent");
  for mode in [1,2,3,4,5,6,7]{server.clear(mode)?;
   let err=read.read_range(&p,view.offset,view.range_len).err().context("bad response accepted")?;
   if mode==7{
    ensure!(err.to_string()=="preview HTTP response range/encoding mismatch","chunked transfer-encoding must be rejected at header check");
   }
   let stage=match err.to_string().as_str(){
    "preview HTTP request failed"=>1,"preview HTTP status/origin mismatch"=>2,"preview HTTP response range/encoding mismatch"=>3,
    "preview HTTP declared length mismatch"=>4,"preview HTTP body read failed"=>5,"preview HTTP body identity mismatch"=>6,
    _=>0,
   };
   let (log,w)=server.snapshot()?;let expected=log.first().is_some_and(|r|r.key==pack_path);
   ensure!(log.len()==1&&expected&&w.accepted==1&&w.finished==1&&w.lines==1&&w.pack==1&&w.manifest==0&&w.other==0,
    "fixture response census mode={} transport_stage={} accepted={} finished={} first_lines={} pack={} manifest={} other={} recognized={} expected={} serve_errors={}",
    mode,stage,w.accepted,w.finished,w.lines,w.pack,w.manifest,w.other,log.len(),expected as u8,w.serve_errors);
  }
  server.clear(0)?;ensure!(read_committed_record(&read,&m.binding_id,1,&id,Domain::Preview,&codec)?==plain,"fresh provider result differs");
  let (log,w)=server.snapshot()?;ensure!(log.len()==2&&w.accepted==2&&w.finished==2&&w.lines==2&&w.pack==1&&w.manifest==1&&w.other==0,"fresh exact requests");
  Ok(())
 }
}