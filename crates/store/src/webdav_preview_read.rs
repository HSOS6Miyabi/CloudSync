// Private read-only bridge for a pre-authenticated existing WebDAV session.
// No configuration read, new credential input, remote discovery, original
// download, mutable operations or production owner implementation.
use super::*;
use cloudsync_formats::immutable_pack::{RemotePreviewReadTransport,RemotePreviewReadView,ObservedPreviewAuthority,DEFAULT_PREVIEW_HARD};
use std::sync::Arc;
use reqwest013::header::{self,HeaderMap,HeaderName};

#[derive(Clone,Eq,PartialEq)]
pub(crate) struct WebDavPreviewReadGrant{
 pub(crate) namespace_identity:String,
 pub(crate) base_identity:String,
 pub(crate) trust_identity:String,
 pub(crate) view:RemotePreviewReadView,
 pub(crate) head_etag:String,
 pub(crate) pack_etag:String,
}
fn opaque(s:&str)->bool{s.len()==64&&s.bytes().all(|v|v.is_ascii_digit()||matches!(v,b'a'..=b'f'))}
fn hash(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
fn strong(s:&str)->bool{s.len()>2&&s.len()<=256&&s.starts_with('"')&&s.ends_with('"')&&s.as_bytes()[1..s.len()-1].iter().all(|v|(0x21..=0x7e).contains(v)&&*v!=b'"'&&*v!=b','&&*v!=b'*')}
impl WebDavPreviewReadGrant{
 fn valid(&self,session:&EmptyCollection)->bool{
  let base=&session.base;
  #[cfg(test)] let scheme=base.scheme()=="https"||(base.scheme()=="http"&&base.host_str()==Some("127.0.0.1")&&base.port().is_some());
  #[cfg(not(test))] let scheme=base.scheme()=="https";
  self.view.valid()&&self.view.pack.len<=DEFAULT_PREVIEW_HARD as u64&&opaque(&self.namespace_identity)&&
   self.base_identity==hash(base.as_str().as_bytes())&&self.trust_identity==session.plan.trust_binding().0&&
   scheme&&base.host_str().is_some()&&base.username().is_empty()&&base.password().is_none()&&base.query().is_none()&&base.fragment().is_none()&&
   strong(&self.head_etag)&&strong(&self.pack_etag)
 }
}
pub(crate) trait WebDavPreviewOwner:Send+Sync{
 // Must attest exact already-qualified session instance, dedicated preview root,
 // current owner/epoch/item/policy/key/manifest/range. No profile path inference.
 // Last-Modified (even with matching size) is not immutable object authority.
 fn current_read_grant(&self,_session:&EmptyCollection)->Result<Option<WebDavPreviewReadGrant>>{Ok(None)}
}
pub(crate) struct WebDavPreviewReadBridge<A:WebDavPreviewOwner>{
 session:Arc<EmptyCollection>,runtime:Arc<tokio::runtime::Runtime>,owner:Arc<A>,grant:WebDavPreviewReadGrant,authority:ObservedPreviewAuthority,
}
#[derive(Clone,Copy)]
enum Object{Head,Pack}
impl<A:WebDavPreviewOwner> WebDavPreviewReadBridge<A>{
 #[doc(hidden)] pub fn open(session:Arc<EmptyCollection>,runtime:Arc<tokio::runtime::Runtime>,owner:Arc<A>)->Result<Self>{
  let grant=owner.current_read_grant(&session).map_err(|_|anyhow::anyhow!("WebDAV preview authority unavailable"))?.context("no authenticated WebDAV preview read grant")?;
  ensure!(grant.valid(&session),"invalid WebDAV preview grant");
  let this=Self{session,runtime,owner,grant,authority:ObservedPreviewAuthority::default()};this.check()?;Ok(this)
 }
 fn check(&self)->Result<()>{
  ensure!(self.authority.check(||self.owner.current_read_grant(&self.session).is_ok_and(|v|v.as_ref()==Some(&self.grant))&&self.grant.valid(&self.session)),"WebDAV preview owner/session/view changed or retired");Ok(())
 }
 fn expected_url(&self,object:Object)->Result<reqwest013::Url>{
  let mut u=self.session.base.clone();let v=&self.grant.view;
  // Fixed typed namespace only, no arbitrary GET path. The authenticated
  // owner must already have published/authorized this exact dedicated layout.
  {let mut p=u.path_segments_mut().map_err(|_|anyhow::anyhow!("invalid WebDAV preview root"))?;
   p.pop_if_empty();p.push("preview");p.push(&v.binding_id);
   match object{Object::Head=>{p.push("head");},Object::Pack=>{p.push("packs");p.push(&v.pack.id);}}
  }Ok(u)
 }
 fn single<'h>(h:&'h HeaderMap,n:HeaderName)->Result<Option<&'h str>>{
  let values=h.get_all(n);let mut i=values.iter();
  let first=i.next().map(|v|v.to_str()).transpose().map_err(|_|anyhow::anyhow!("invalid WebDAV preview response header"))?;
  ensure!(i.next().is_none(),"duplicate WebDAV preview header");Ok(first)
 }
 fn read_exact(&self,v:&RemotePreviewReadView,object:Object)->Result<Vec<u8>>{
  self.check()?;ensure!(v==&self.grant.view&&v.valid(),"WebDAV preview view mismatch");
  let url=self.expected_url(object)?;
  let (status,etag,range,cr,len,digest)=match object{
   Object::Head=>(200,&self.grant.head_etag,None,None,v.manifest_len,&v.manifest_digest),
   Object::Pack=>{
    let end=v.offset.checked_add(v.range_len).context("WebDAV preview range bound")?-1;
    (206,&self.grant.pack_etag,Some(format!("bytes={}-{}",v.offset,end)),
     Some(format!("bytes {}-{}/{}",v.offset,end,v.pack.len)),v.range_len,&v.range_digest)
   }
  };
  let result=self.runtime.block_on(async{
   // Reuse the existing session's exact CA/protocol mode and existing auth
   // internally, only on its own canonical base. No mutation or capability
   // probe, no credential copy, no ambient HTTP client.
   self.check()?;
   let mut req=self.session.plan.strict_preview_request(reqwest013::Method::GET,url.clone()).await?
    .header(header::IF_MATCH,etag.as_str()).header(header::ACCEPT_ENCODING,"identity");
   if let Some(r)=range.as_deref(){req=req.header(header::RANGE,r);}
   req=match &self.session.auth{Auth::None=>req,Auth::Basic(u,p)=>req.basic_auth(u,Some(p)),Auth::Bearer(t)=>req.bearer_auth(t)};
   self.check()?;
   let mut reply=req.send().await.map_err(|_|anyhow::anyhow!("WebDAV preview request failed"))?;
   ensure!(reply.url()==&url&&reply.status().as_u16()==status&&self.session.plan.preview_response_version_ok(reply.version()),
    "WebDAV preview status/namespace/protocol mismatch");
   let h=reply.headers();
   ensure!(Self::single(h,header::ETAG)?==Some(etag.as_str())&&Self::single(h,header::CONTENT_RANGE)?==cr.as_deref()&&
     Self::single(h,header::CONTENT_ENCODING)?.is_none_or(|e|e=="identity"),"WebDAV preview ETag/range/encoding mismatch");
   if let Some(n)=Self::single(h,header::CONTENT_LENGTH)?{ensure!(n.parse::<u64>().ok()==Some(len),"WebDAV preview declared length mismatch");}
   self.check()?;
   let mut out=Vec::new();let mut hasher=blake3::Hasher::new();
   while let Some(b)=reply.chunk().await.map_err(|_|anyhow::anyhow!("WebDAV preview body failed"))?{
    ensure!(out.len().checked_add(b.len()).is_some_and(|n|n as u64<=len),"WebDAV preview body exceeds bound");
    hasher.update(&b);out.extend_from_slice(&b);
   }
   ensure!(out.len() as u64==len&&hasher.finalize().to_hex().as_str()==digest,"WebDAV preview body identity mismatch");
   self.check()?;Ok::<_,anyhow::Error>(out)
  })?;
  self.check()?;Ok(result)
 }
}
impl<A:WebDavPreviewOwner> RemotePreviewReadTransport for WebDavPreviewReadBridge<A>{
 fn current(&self)->Result<Option<RemotePreviewReadView>>{self.check()?;Ok(Some(self.grant.view.clone()))}
 fn sealed_manifest(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{self.read_exact(v,Object::Head)}
 fn immutable_range(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{self.read_exact(v,Object::Pack)}
}

#[cfg(test)]
mod tests{
 use super::*;
 use cloudsync_formats::immutable_pack::{Domain,PackInfo,PackClass,RemotePreviewReadStore,PackStore};
 use std::{net::{TcpListener,TcpStream},io::{Read,Write},sync::{Mutex,atomic::{AtomicU8,AtomicBool,Ordering}}};
 const TOKEN:&str="own-synthetic-webdav-preview-only";
 struct Owner{session:Arc<EmptyCollection>,grant:WebDavPreviewReadGrant,active:Arc<AtomicBool>}
 impl WebDavPreviewOwner for Owner{
  fn current_read_grant(&self,s:&EmptyCollection)->Result<Option<WebDavPreviewReadGrant>>{
   Ok((std::ptr::eq(s,self.session.as_ref())&&self.active.load(Ordering::SeqCst)).then(||self.grant.clone()))
  }
 }
 type Seen=Arc<Mutex<Vec<(String,String,String,u16,usize)>>>;
 struct Own{base:String,mode:Arc<AtomicU8>,stop:Arc<AtomicBool>,seen:Seen,thread:Option<std::thread::JoinHandle<()>>}
 impl Drop for Own{fn drop(&mut self){self.stop.store(true,Ordering::SeqCst);if let Some(t)=self.thread.take(){let _=t.join();}}}
 fn serve(mut stream:TcpStream,objects:&std::collections::BTreeMap<String,Vec<u8>>,mode:u8,active:&AtomicBool,seen:&Seen)->Result<()>{
  // On Windows an accepted socket can inherit nonblocking mode from the listener.
  // The bounded test parser expects blocking reads even when headers arrive in fragments.
  stream.set_nonblocking(false)?;
  stream.set_read_timeout(Some(Duration::from_secs(2)))?;stream.set_write_timeout(Some(Duration::from_secs(2)))?;
  let mut raw=Vec::new();let mut c=[0u8;1];while raw.len()<8192{if stream.read(&mut c)?==0{break}raw.push(c[0]);if raw.ends_with(b"\r\n\r\n"){break}}
  ensure!(raw.ends_with(b"\r\n\r\n"),"own request bounds");let mut lines=std::str::from_utf8(&raw)?.split("\r\n");
  let p:Vec<_>=lines.next().context("request")?.split_whitespace().collect();ensure!(p.len()==3&&p[0]=="GET","only own GET");
  let mut match_tag=String::new();let mut range=String::new();let mut auth=false;
  for line in lines{if let Some((k,v))=line.split_once(':'){if k.eq_ignore_ascii_case("if-match"){match_tag=v.trim().into();}
   if k.eq_ignore_ascii_case("range"){range=v.trim().into();}if k.eq_ignore_ascii_case("authorization"){auth=v.trim()==format!("Bearer {TOKEN}");}}}
  let data=objects.get(p[1]).filter(|_|auth).context("unapproved own path")?;
  let (mut tag,mut status,mut body,mut cr)=(if p[1].ends_with("/head"){"\"head-etag\""}else{"\"pack-etag\""}.to_owned(),200u16,data.clone(),None);
  ensure!(match_tag==tag,"If-Match required by fixture");
  if p[1].contains("/packs/"){
   let (a,z)=range.strip_prefix("bytes=").and_then(|s|s.split_once('-')).context("exact range")?;let a:usize=a.parse()?;let z:usize=z.parse()?;
   ensure!(a<=z&&z<data.len(),"range extent");body=data[a..=z].to_vec();status=206;cr=Some(format!("bytes {a}-{z}/{}",data.len()));
   match mode{
    1=>{status=200;body=data.clone();cr=None},2=>tag="W/\"pack-etag\"".into(),3=>{cr=Some(format!("bytes {}-{z}/{}",a+1,data.len()));},
    4=>{body.pop();},5=>body.push(0),6=>body[0]^=1,7=>{status=302;body.clear();cr=None},8=>active.store(false,Ordering::SeqCst),_=>{}
   }
  }else{ensure!(range.is_empty(),"head must be full read");if mode==11{status=206;}}
  seen.lock().unwrap().push((p[1].into(),range,match_tag,status,body.len()));
  write!(stream,"HTTP/1.1 {status} Fixture\r\nLast-Modified: Wed, 01 Jan 2020 00:00:00 GMT\r\n")?;
  if mode!=9{write!(stream,"ETag: {tag}\r\n")?;}
  if mode==10{write!(stream,"ETag: {tag}\r\n")?;}
  if let Some(cr)=cr{write!(stream,"Content-Range: {cr}\r\n")?;}
  if mode==7{write!(stream,"Location: /wrong-target\r\n")?;}
  if mode==12{write!(stream,"Content-Encoding: gzip\r\n")?;}
  if mode!=4&&mode!=5{write!(stream,"Content-Length: {}\r\n",body.len())?;}
  write!(stream,"Connection: close\r\n\r\n")?;let _=stream.write_all(&body);Ok(())
 }
 impl Own{
  fn start(objects:std::collections::BTreeMap<String,Vec<u8>>,active:Arc<AtomicBool>)->Result<Self>{
   let listener=TcpListener::bind(("127.0.0.1",0))?;listener.set_nonblocking(true)?;
   let base=format!("http://{}/dav",listener.local_addr()?);
   let mode=Arc::new(AtomicU8::new(0));let stop=Arc::new(AtomicBool::new(false));let seen=Arc::new(Mutex::new(Vec::new()));
   let (a,b,c)=(mode.clone(),stop.clone(),seen.clone());
   let thread=std::thread::spawn(move||while !b.load(Ordering::SeqCst){match listener.accept(){
    Ok((s,_))=>{let _=serve(s,&objects,a.load(Ordering::SeqCst),&active,&c);}
    Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),
    Err(_)=>break,
   }});Ok(Self{base,mode,stop,seen,thread:Some(thread)})
  }
  fn clear(&self,mode:u8){self.seen.lock().unwrap().clear();self.mode.store(mode,Ordering::SeqCst);}
 }
 #[test]
 fn webdav_existing_session_strict_conditional_preview_read_no_fallback()->Result<()>{
  ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"own scope only");
  let rt=Arc::new(tokio::runtime::Builder::new_current_thread().enable_all().build()?);
  let head=b"synthetic sealed manifest".to_vec();let pack_bytes=(0..128u8).collect::<Vec<_>>();let off=7u64;let len=31u64;
  let expected=pack_bytes[off as usize..(off+len)as usize].to_vec();let binding=hash(b"own binding");let directory=hash(b"own directory");let pack_id=hash(&pack_bytes);
  let head_path=format!("/dav/own/preview/{binding}/head");let pack_path=format!("/dav/own/preview/{binding}/packs/{pack_id}");
  let active=Arc::new(AtomicBool::new(true));let server=Own::start(std::collections::BTreeMap::from([(head_path.clone(),head.clone()),(pack_path.clone(),pack_bytes.clone())]),active.clone())?;
  let options=HashMap::from([("endpoint".into(),server.base.clone()),("root".into(),"/own".into()),("token".into(),TOKEN.into())]);
  let session=Arc::new(EmptyCollection::new(&options,webdav_transport::Prefs::default())?.context("fixture own session")?);
  let view=RemotePreviewReadView{owner_incarnation:hash(b"own owner"),remote_epoch:hash(b"own epoch"),binding_id:binding.clone(),directory_id:directory.clone(),
   logical_id:hash(b"own item"),generation:1,manifest_len:head.len() as u64,manifest_digest:hash(&head),
   pack:PackInfo{domain:Domain::Preview,class:PackClass{domain:Domain::Preview,binding_id:binding,parent_id:hash(b"own parent"),directory_id:Some(directory),
    policy_revision:1,key_version:Some(1),encrypted:true,temperature:1},id:pack_id,len:128,payload_len:96},offset:off,range_len:len,range_digest:hash(&expected)};
  let grant=WebDavPreviewReadGrant{namespace_identity:hash(b"own namespace"),base_identity:hash(session.base.as_str().as_bytes()),
   trust_identity:session.plan.trust_binding().0.to_owned(),view:view.clone(),head_etag:"\"head-etag\"".into(),pack_etag:"\"pack-etag\"".into()};
  let owner=Arc::new(Owner{session:session.clone(),grant,active:active.clone()});
  let bridge=WebDavPreviewReadBridge::open(session.clone(),rt.clone(),owner.clone())?;let read=RemotePreviewReadStore::open(&bridge)?;
  ensure!(read.read_manifest(1)?==head&&read.read_range(&view.pack,off,len)?==expected,"exact WebDAV preview bytes mismatch");
  {let seen=server.seen.lock().unwrap();ensure!(seen.as_slice()==[(head_path.clone(),String::new(),"\"head-etag\"".into(),200,head.len()),
   (pack_path.clone(),format!("bytes={off}-{}",off+len-1),"\"pack-etag\"".into(),206,len as usize)],"exact WebDAV request set");}
  for mode in [1,2,3,4,5,6,7,8,9,10,12]{server.clear(mode);
   let candidate=WebDavPreviewReadBridge::open(session.clone(),rt.clone(),owner.clone())?;let candidate_read=RemotePreviewReadStore::open(&candidate)?;
   ensure!(candidate_read.read_range(&view.pack,off,len).is_err(),"bad WebDAV response accepted");
   let seen=server.seen.lock().unwrap();ensure!(seen.len()==1&&seen[0].0==pack_path,"WebDAV fallback/retry");drop(seen);active.store(true,Ordering::SeqCst);
   if mode==8{ensure!(candidate.current().is_err()&&candidate_read.read_range(&view.pack,off,len).is_err()&&server.seen.lock().unwrap().len()==1,"in-flight revoked WebDAV lease resurrected");}
  }
  server.clear(11);ensure!(read.read_manifest(1).is_err()&&server.seen.lock().unwrap().len()==1,"206 head accepted or retried");
  server.clear(0);ensure!(read.read_range(&view.pack,off,len+1).is_err()&&server.seen.lock().unwrap().is_empty(),"wrong range sent");
  active.store(false,Ordering::SeqCst);ensure!(read.read_manifest(1).is_err()&&server.seen.lock().unwrap().is_empty(),"revoked owner sent");
  active.store(true,Ordering::SeqCst);ensure!(read.read_range(&view.pack,off,len).is_err()&&bridge.current().is_err()&&server.seen.lock().unwrap().is_empty(),"revoked WebDAV lease resurrected");
  let fresh=WebDavPreviewReadBridge::open(session,rt,owner)?;let fresh_read=RemotePreviewReadStore::open(&fresh)?;
  ensure!(fresh_read.read_range(&view.pack,off,len)?==expected&&server.seen.lock().unwrap().len()==1,"fresh authorized WebDAV range");
  Ok(())
 }
}