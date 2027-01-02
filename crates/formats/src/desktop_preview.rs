#![forbid(unsafe_code)]
// Independent contract only. Production callers must bind an already
// authorized profile/index and a fixed backend client; no URL/token from
// a thumbnail request is used to construct a remote client.
use std::io::Cursor;
use subtle::ConstantTimeEq;
pub const MAX_PREVIEW_BYTES:usize=8*1024*1024;
pub const MIN_EDGE:u32=16;
pub const MAX_EDGE:u32=1024;
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Failure{Unauthorized,WrongScope,Invalid,Stale,Unavailable}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ProfileBinding{pub profile:String,pub root_identity:String}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Version{pub modified:String,pub size:u64,pub hash:String}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Request{pub profile:String,pub path:String,pub version:Version,pub max_edge:u32}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Current{pub binding:ProfileBinding,pub version:Version}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Source{Local,Cloud}
pub struct ProviderReply{pub bytes:Vec<u8>,pub mime:String,pub source:Source}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct Preview{pub bytes:Vec<u8>,pub mime:String,pub width:u32,pub height:u32,pub source:Source,pub version:Version}
pub trait CurrentIndex{fn current(&self,path:&str)->Option<Current>;}
/// Concrete adapters are initialized by the normal already-authorized
/// client context. A request carries no destination or authentication
/// material for the remote provider.
pub trait FixedProvider{fn fetch(&self,path:&str,version:&Version,max_edge:u32)->Result<ProviderReply,Failure>;}
pub struct LocalSecret(String);
impl LocalSecret{
    pub fn new(token:String)->Result<Self,Failure>{
        if token.len()<32||token.len()>128||!token.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-'||b==b'_'){return Err(Failure::Invalid)}
        Ok(Self(token))
    }
    fn accepts(&self,value:&str)->bool{
        self.0.len()==value.len()&&bool::from(self.0.as_bytes().ct_eq(value.as_bytes()))
    }
}
pub struct Proxy<I,P>{binding:ProfileBinding,local_secret:LocalSecret,index:I,provider:P}
impl<I:CurrentIndex,P:FixedProvider> Proxy<I,P>{
    pub fn new(binding:ProfileBinding,local_secret:LocalSecret,index:I,provider:P)->Result<Self,Failure>{
        if binding.profile.is_empty()||binding.profile.len()>64||!binding.profile.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')||
           binding.root_identity.is_empty()||binding.root_identity.len()>256{return Err(Failure::Invalid)}
        Ok(Self{binding,local_secret,index,provider})
    }
    pub fn preview(&self,bearer:&str,q:&Request)->Result<Preview,Failure>{
        if !self.local_secret.accepts(bearer){return Err(Failure::Unauthorized)}
        if q.profile!=self.binding.profile{return Err(Failure::WrongScope)}
        if !valid_path(&q.path)||!valid_version(&q.version)||!(MIN_EDGE..=MAX_EDGE).contains(&q.max_edge){return Err(Failure::Invalid)}
        let before=self.index.current(&q.path).ok_or(Failure::Stale)?;
        if before.binding!=self.binding{return Err(Failure::WrongScope)}
        if before.version!=q.version{return Err(Failure::Stale)}
        let reply=self.provider.fetch(&q.path,&q.version,q.max_edge)?;
        // Verify format/size before release; actual provider reply is never
        // rendered as HTML, and nothing opens source file content.
        let (width,height)=validate_image(&reply.bytes,&reply.mime,q.max_edge)?;
        if self.index.current(&q.path).as_ref()!=Some(&before){return Err(Failure::Stale)}
        Ok(Preview{bytes:reply.bytes,mime:reply.mime,width,height,source:reply.source,version:q.version.clone()})
    }
}
#[doc(hidden)] pub fn valid_version(v:&Version)->bool{
    !v.modified.is_empty()&&v.modified.len()<=20&&v.modified.bytes().all(|b|b.is_ascii_digit())&&
        v.modified.parse::<u64>().is_ok()&&v.hash.len()==64&&v.hash.bytes().all(|b|b.is_ascii_hexdigit())
}
#[doc(hidden)] pub fn valid_path(path:&str)->bool{
    cloudsync_base::model::valid_path(path)&&!path.is_empty()&&path.len()<=4096&&
    path.split('/').all(|part|{
        if part.is_empty()||part=="."||part==".."||part.eq_ignore_ascii_case(".cloudsync-work")||
           part.ends_with('.')||part.ends_with(' ')||part.chars().any(|c|c.is_control()||matches!(c,'\\'|':'|'<'|'>'|'|'|'?'|'*'|'"')){return false}
        let name=part.split('.').next().unwrap_or("").to_ascii_uppercase();
        !matches!(name.as_str(),"CON"|"PRN"|"AUX"|"NUL"|"COM1"|"COM2"|"COM3"|"COM4"|"COM5"|"COM6"|"COM7"|"COM8"|"COM9"|"LPT1"|"LPT2"|"LPT3"|"LPT4"|"LPT5"|"LPT6"|"LPT7"|"LPT8"|"LPT9")
    })
}
#[doc(hidden)] pub fn validate_image(bytes:&[u8],mime:&str,max_edge:u32)->Result<(u32,u32),Failure>{
    if bytes.is_empty()||bytes.len()>MAX_PREVIEW_BYTES{return Err(Failure::Unavailable)}
    let format=match mime{"image/png"=>image::ImageFormat::Png,"image/jpeg"=>image::ImageFormat::Jpeg,_=>return Err(Failure::Unavailable)};
    if image::guess_format(bytes).ok()!=Some(format){return Err(Failure::Unavailable)}
    let mut reader=image::ImageReader::with_format(Cursor::new(bytes),format);
    let mut limits=image::Limits::default();limits.max_image_width=Some(max_edge);limits.max_image_height=Some(max_edge);limits.max_alloc=Some(32*1024*1024);
    reader.limits(limits);
    let image=reader.decode().map_err(|_|Failure::Unavailable)?;
    let (w,h)=(image.width(),image.height());
    if w==0||h==0||w>max_edge||h>max_edge{return Err(Failure::Unavailable)}
    Ok((w,h))
}
#[cfg(test)]
mod tests{
 use super::*;
 use std::{io::{Read,Write},net::{TcpListener,TcpStream},sync::{Arc,Mutex,atomic::{AtomicUsize,Ordering}},thread,time::Duration};
 const LOCAL:&str="SYNTHETIC_LOCAL_ONLY_TOKEN_0123456789";
 const REMOTE:&str="SYNTHETIC_REMOTE_ONLY_TOKEN_987654321";
 #[derive(Clone)] struct Index(Arc<Mutex<Option<Current>>>);
 impl CurrentIndex for Index{fn current(&self,path:&str)->Option<Current>{if path=="folder/synthetic.png"{self.0.lock().unwrap().clone()}else{None}}}
 fn current()->Current{Current{binding:ProfileBinding{profile:"fixture".into(),root_identity:"synthetic-root-id".into()},version:Version{modified:"123456789".into(),size:192,hash:"a".repeat(64)}}}
 fn request()->Request{let c=current();Request{profile:c.binding.profile,path:"folder/synthetic.png".into(),version:c.version,max_edge:64}}
 fn png(w:u32,h:u32)->Vec<u8>{let image=image::DynamicImage::new_rgba8(w,h);let mut data=Cursor::new(Vec::new());image.write_to(&mut data,image::ImageFormat::Png).unwrap();data.into_inner()}
 struct Memory{count:Arc<AtomicUsize>,body:Vec<u8>,mutate:Option<Index>}
 impl FixedProvider for Memory{fn fetch(&self,_:&str,_:&Version,_:u32)->Result<ProviderReply,Failure>{self.count.fetch_add(1,Ordering::SeqCst);if let Some(i)=&self.mutate{let mut other=current();other.version.size+=1;*i.0.lock().unwrap()=Some(other);}Ok(ProviderReply{bytes:self.body.clone(),mime:"image/png".into(),source:Source::Cloud})}}
 fn proxy_with(image:Vec<u8>,mutate:bool)->(Proxy<Index,Memory>,Arc<AtomicUsize>){
   let c=current();let index=Index(Arc::new(Mutex::new(Some(c.clone()))));let count=Arc::new(AtomicUsize::new(0));let provider=Memory{count:count.clone(),body:image,mutate:mutate.then(||index.clone())};
   (Proxy::new(c.binding,LocalSecret::new(LOCAL.into()).unwrap(),index,provider).unwrap(),count)
 }
 #[test] fn reject_before_fetch_and_same_root_scope(){
  let (p,count)=proxy_with(png(64,32),false);let q=request();
  assert_eq!(p.preview(REMOTE,&q).unwrap_err(),Failure::Unauthorized);
  let mut wrong=q.clone();wrong.profile="other".into();assert_eq!(p.preview(LOCAL,&wrong).unwrap_err(),Failure::WrongScope);
  for bad in ["../bad","/bad","folder/../bad","folder/.cloudsync-work/db","folder/x:stream","C:/bad","folder/NUL.txt","folder/CON","folder/a\\b"]{let mut q=q.clone();q.path=bad.into();assert_eq!(p.preview(LOCAL,&q).unwrap_err(),Failure::Invalid);}
  let mut stale=q.clone();stale.version.size+=1;assert_eq!(p.preview(LOCAL,&stale).unwrap_err(),Failure::Stale);
  let mut wrong_root=current();wrong_root.binding.root_identity="another-root".into();*p.index.0.lock().unwrap()=Some(wrong_root);
  assert_eq!(p.preview(LOCAL,&q).unwrap_err(),Failure::WrongScope);
  *p.index.0.lock().unwrap()=Some(current());
  let mut bad_edge=q.clone();bad_edge.max_edge=1025;assert_eq!(p.preview(LOCAL,&bad_edge).unwrap_err(),Failure::Invalid);
  assert_eq!(count.load(Ordering::SeqCst),0);
  let ok=p.preview(LOCAL,&q).unwrap();assert_eq!((ok.width,ok.height,ok.source),(64,32,Source::Cloud));assert_eq!(ok.version,q.version);assert_eq!(count.load(Ordering::SeqCst),1);
 }
 #[test] fn stale_after_fetch_and_overlarge_image_fail_closed(){
  let (p,_)=proxy_with(png(64,32),true);assert_eq!(p.preview(LOCAL,&request()).unwrap_err(),Failure::Stale);
  let (p,_)=proxy_with(png(65,32),false);assert_eq!(p.preview(LOCAL,&request()).unwrap_err(),Failure::Unavailable);
  let (p,_)=proxy_with(vec![0;MAX_PREVIEW_BYTES+1],false);assert_eq!(p.preview(LOCAL,&request()).unwrap_err(),Failure::Unavailable);
 }
 #[test]fn actual_jpeg_format_and_malformed_content_validation(){
  let image=image::DynamicImage::new_rgb8(32,48);let mut data=Cursor::new(Vec::new());image.write_to(&mut data,image::ImageFormat::Jpeg).unwrap();let bytes=data.into_inner();
  assert_eq!(validate_image(&bytes,"image/jpeg",64),Ok((32,48)));
  assert_eq!(validate_image(&bytes,"image/png",64),Err(Failure::Unavailable));
  assert_eq!(validate_image(&bytes[..bytes.len()/2],"image/jpeg",64),Err(Failure::Unavailable));
  assert_eq!(validate_image(&png(64,64),"text/html",64),Err(Failure::Unavailable));
 }
 // Test-only concrete transport. Production adapter must be created by
 // the existing authorized CS client, not from a Shell request.
 struct Loopback{origin:reqwest::Url}
 impl FixedProvider for Loopback{
  fn fetch(&self,path:&str,v:&Version,max_edge:u32)->Result<ProviderReply,Failure>{
   let client=reqwest::blocking::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(3)).build().map_err(|_|Failure::Unavailable)?;
   let url=self.origin.join("v1/thumbnail").map_err(|_|Failure::Invalid)?;
   let mut response=client.get(url).bearer_auth(REMOTE).query(&[("path",path.to_string()),("modified",v.modified.clone()),("size",v.size.to_string()),("hash",v.hash.clone()),("max_edge",max_edge.to_string())]).send().map_err(|_|Failure::Unavailable)?;
   match response.status().as_u16(){200=>{},401|403=>return Err(Failure::Unauthorized),409=>return Err(Failure::Stale),_=>return Err(Failure::Unavailable)}
   let mime=response.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v|v.to_str().ok()).ok_or(Failure::Unavailable)?.to_owned();
   let mut bytes=Vec::new();response.by_ref().take((MAX_PREVIEW_BYTES+1) as u64).read_to_end(&mut bytes).map_err(|_|Failure::Unavailable)?;
   Ok(ProviderReply{bytes,mime,source:Source::Cloud})
  }
 }
 fn read_request(s:&mut TcpStream)->String{
  s.set_nonblocking(false).unwrap();s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();let mut data=Vec::new();let mut chunk=[0;4096];
  while !data.windows(4).any(|w|w==b"\r\n\r\n"){let n=s.read(&mut chunk).unwrap();if n==0{break}data.extend_from_slice(&chunk[..n]);assert!(data.len()<32768);}
  String::from_utf8(data).unwrap()
 }
 #[test]fn actual_loopback_fixed_request_and_redirect_refusal(){
  for status in [200,302,401,409]{
   let listener=TcpListener::bind(("127.0.0.1",0)).unwrap();let address=listener.local_addr().unwrap();listener.set_nonblocking(true).unwrap();
   let worker=thread::spawn(move||{
      let until=std::time::Instant::now()+Duration::from_secs(4);
      let mut stream=loop{match listener.accept(){Ok((s,_))=>break s,Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>{assert!(std::time::Instant::now()<until);thread::sleep(Duration::from_millis(10));},Err(e)=>panic!("{e}")}};
      let request=read_request(&mut stream);
      assert!(request.starts_with("GET /v1/thumbnail?")&&request.contains("max_edge=64")&&request.contains("modified=123456789")&&request.contains("size=192")&&request.contains("hash="));
      assert!(request.to_ascii_lowercase().contains(&format!("authorization: bearer {}",REMOTE).to_ascii_lowercase())&&!request.contains(LOCAL));
      if status==302{stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /trap\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();}else if status!=200{write!(stream,"HTTP/1.1 {} Rejected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",status).unwrap();}else{let bytes=png(64,32);write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",bytes.len()).unwrap();stream.write_all(&bytes).unwrap();}
      drop(stream);thread::sleep(Duration::from_millis(200));assert!(matches!(listener.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
   });
   let c=current();let index=Index(Arc::new(Mutex::new(Some(c.clone()))));let p=Proxy::new(c.binding,LocalSecret::new(LOCAL.into()).unwrap(),index,Loopback{origin:reqwest::Url::parse(&format!("http://{address}/")).unwrap()}).unwrap();
   let result=p.preview(LOCAL,&request());
   match status{302=>assert_eq!(result.unwrap_err(),Failure::Unavailable),401=>assert_eq!(result.unwrap_err(),Failure::Unauthorized),409=>assert_eq!(result.unwrap_err(),Failure::Stale),_=>assert_eq!(result.unwrap().width,64)}
   worker.join().unwrap();
  }
 }
}