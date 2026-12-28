//! Native SFTP protocol adapter for a dedicated verified Direct session.
//! Caller supplies a distinct, normally host/account-verified SSH session and root.
//! Only the standard "sftp" subsystem is requested; no remote commands.
use anyhow::{bail,ensure,Context,Result};
use bytes::BytesMut;
use openssh_sftp_client::{Sftp,SftpOptions};
use std::{future::Future,io::{Read,Write,ErrorKind},net::TcpStream,num::NonZeroU64,path::{Path,PathBuf},
sync::{Arc,OnceLock,atomic::{AtomicBool,Ordering}},time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt,AsyncSeekExt},sync::mpsc,task::JoinHandle};

#[cfg(windows)]
mod readiness{
 use super::*;use std::os::windows::io::AsRawSocket;
 use windows_sys::Win32::Networking::WinSock::{WSACreateEvent,WSACloseEvent,WSASetEvent,WSAResetEvent,WSAEventSelect,WSAWaitForMultipleEvents,WSAEnumNetworkEvents,WSANETWORKEVENTS,FD_READ,FD_WRITE,FD_CLOSE};
 pub struct Wake(isize);
 impl Wake{fn new()->Result<Self>{let h=unsafe{WSACreateEvent()};ensure!(h!=0,"SFTP readiness event unavailable");Ok(Self(h))}pub fn wake(&self){unsafe{WSASetEvent(self.0 as usize as *mut core::ffi::c_void);}}}
 impl Drop for Wake{fn drop(&mut self){unsafe{WSACloseEvent(self.0);}}}
 pub struct Wait{socket:usize,network:Wake}
 impl Wait{
   pub fn new(s:&ssh2::Session)->Result<(Self,Arc<Wake>)>{let socket=s.as_raw_socket() as usize;let network=Wake::new()?;ensure!(unsafe{WSAEventSelect(socket,network.0,(FD_READ|FD_WRITE|FD_CLOSE) as i32)}==0,"SFTP socket readiness setup failed");Ok((Self{socket,network},Arc::new(Wake::new()?)))}
   pub fn wait(&mut self,w:&Wake,_read:bool,_write:bool)->Result<()>{
      let events=[self.network.0 as usize as *mut core::ffi::c_void,w.0 as usize as *mut core::ffi::c_void];
      let r=unsafe{WSAWaitForMultipleEvents(2,events.as_ptr(),0,u32::MAX,0)};
      match r{0=>{let mut report:WSANETWORKEVENTS=unsafe{core::mem::zeroed()};ensure!(unsafe{WSAEnumNetworkEvents(self.socket,self.network.0,&mut report)}==0,"SFTP real socket event read failed");},1=>{unsafe{WSAResetEvent(w.0 as usize as *mut core::ffi::c_void);}},_=>bail!("SFTP socket wait failed")}
      Ok(())
   }
 }
 impl Drop for Wait{fn drop(&mut self){unsafe{WSAEventSelect(self.socket,0,0);}}}
}
#[cfg(unix)]
mod readiness{
 use super::*;use std::os::{fd::AsRawFd,unix::net::UnixStream};
 pub struct Wake(std::sync::Mutex<UnixStream>);
 impl Wake{pub fn wake(&self){if let Ok(mut s)=self.0.lock(){let _=s.write(&[1]);}}}
 pub struct Wait{socket:std::os::fd::RawFd,wake:UnixStream}
 impl Wait{
   pub fn new(s:&ssh2::Session)->Result<(Self,Arc<Wake>)>{let(a,b)=UnixStream::pair()?;a.set_nonblocking(true)?;b.set_nonblocking(true)?;Ok((Self{socket:s.as_raw_fd(),wake:a},Arc::new(Wake(std::sync::Mutex::new(b)))))}
   pub fn wait(&mut self,_wake:&Wake,read:bool,write:bool)->Result<()>{
      let flags=(if read{libc::POLLIN}else{0})|(if write{libc::POLLOUT}else{0});
      let mut fds=[libc::pollfd{fd:self.socket,events:flags,revents:0},libc::pollfd{fd:self.wake.as_raw_fd(),events:libc::POLLIN,revents:0}];
      loop{let n=unsafe{libc::poll(fds.as_mut_ptr(),2,-1)};if n>=0{break}if std::io::Error::last_os_error().kind()!=ErrorKind::Interrupted{bail!("SFTP socket wait failed")}}
      if fds[1].revents&libc::POLLIN!=0{let mut b=[0u8;64];loop{match self.wake.read(&mut b){Ok(0)=>break,Ok(_)=>{},Err(e) if e.kind()==ErrorKind::WouldBlock=>break,Err(_)=>bail!("SFTP wake failed")}}}
      Ok(())
   }
 }
}

fn bridge(mut channel:ssh2::Channel,session:ssh2::Session,mut wait:readiness::Wait,wake:Arc<readiness::Wake>,mut outbound:mpsc::Receiver<Vec<u8>>,inbound:mpsc::Sender<Vec<u8>>,stop:Arc<AtomicBool>)->Result<()>{
 let mut out:Option<(Vec<u8>,usize)>=None;let mut input:Option<Vec<u8>>=None;let mut closed=false;let mut eof_sent=false;
 while !stop.load(Ordering::Relaxed){
   let mut progressed=false;
   if out.is_none()&&!closed{match outbound.try_recv(){Ok(v)=>{out=Some((v,0));progressed=true;},Err(mpsc::error::TryRecvError::Disconnected)=>closed=true,Err(mpsc::error::TryRecvError::Empty)=>{}}}
   if let Some((buf,offset))=out.as_mut(){match channel.write(&buf[*offset..]){Ok(n) if n>0=>{*offset+=n;progressed=true;},Ok(_)=>{},Err(e) if e.kind()==ErrorKind::WouldBlock=>{},Err(_)=>bail!("SFTP subsystem write failed")}if *offset==buf.len(){out=None;}}
   if closed&&out.is_none()&&!eof_sent{match channel.send_eof(){Ok(())=>{eof_sent=true;progressed=true},Err(e) if e.code()==ssh2::ErrorCode::Session(-37)=>{},Err(_)=>bail!("SFTP subsystem EOF failed")}}
   if let Some(buf)=input.take(){match inbound.try_send(buf){Ok(())=>progressed=true,Err(mpsc::error::TrySendError::Full(v))=>input=Some(v),Err(mpsc::error::TrySendError::Closed(_))=>return Ok(())}}
   if input.is_none()&&!channel.eof(){let mut buf=[0u8;16384];match channel.read(&mut buf){Ok(n) if n>0=>{input=Some(buf[..n].to_vec());progressed=true},Ok(_)=>{},Err(e) if e.kind()==ErrorKind::WouldBlock=>{},Err(_)=>bail!("SFTP subsystem read failed")}}
   if input.is_none()&&channel.eof(){return Ok(())}
   if !progressed{
      let directions=session.block_directions();let read=input.is_none()||matches!(directions,ssh2::BlockDirections::Inbound|ssh2::BlockDirections::Both);let write=out.is_some()||(closed&&!eof_sent)||matches!(directions,ssh2::BlockDirections::Outbound|ssh2::BlockDirections::Both);
      wait.wait(&wake,read,write)?;
   }
 }
 Ok(())
}
fn runtime()->Result<Arc<tokio::runtime::Runtime>>{
 static RT:OnceLock<Result<Arc<tokio::runtime::Runtime>,String>>=OnceLock::new();
 RT.get_or_init(||tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().map(Arc::new).map_err(|e|e.to_string())).as_ref().cloned().map_err(|_|anyhow::anyhow!("initialize native SFTP runtime"))
}
fn wait<T:Send,F:Future<Output=Result<T>>+Send>(r:&tokio::runtime::Runtime,f:F)->Result<T>{
 if tokio::runtime::Handle::try_current().is_ok(){std::thread::scope(|s|s.spawn(move||r.block_on(f)).join().map_err(|_|anyhow::anyhow!("native SFTP worker failed"))?)}else{r.block_on(f)}
}
// One deadline covers the full subsystem negotiation and canonical root proof.
async fn bounded_negotiation<T>(budget:Duration,f:impl Future<Output=Result<T>>)->Result<T>{
    tokio::time::timeout(budget,f).await.context("native SFTP negotiation timeout")?
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub struct Caps{pub copy_data:bool,pub fsync:bool,pub statvfs:bool,pub posix_rename:bool}
#[derive(Clone,Debug,PartialEq,Eq)]pub struct Exact{pub size:u64,pub blake3:String}
impl Exact{fn valid(&self)->bool{self.blake3.len()==64&&self.blake3.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum Publish{Confirmed{durability_verified:bool},Unsupported,Conflict,Pending}
pub struct NativeSftp{client:Option<Sftp>,root:String,canonical_root:PathBuf,pub caps:Caps,rt:Arc<tokio::runtime::Runtime>,stop:Arc<AtomicBool>,wake:Arc<readiness::Wake>,send:JoinHandle<()>,recv:JoinHandle<()>,worker:Option<std::thread::JoinHandle<Result<()>>>}

fn relative(p:&str)->bool{!p.is_empty()&&p.len()<=4096&&!p.starts_with('/')&&!p.ends_with('/')&&!p.contains(['\\',':','\0'])&&!p.chars().any(char::is_control)&&p.split('/').count()<=128&&p.split('/').all(|s|!s.is_empty()&&s!="."&&s!="..")}
fn root_path(root:&str)->Result<String>{
    let r=if root=="/"{"/"}else{root.trim_end_matches('/')};
    let ok=if r=="/"{true}else if let Some(tail)=r.strip_prefix('/') {
        if tail.len()>=3&&tail.as_bytes()[0].is_ascii_alphabetic()&&&tail[1..3]==":/" {
            relative(&tail[3..])
        }else if tail.len()==2&&tail.as_bytes()[0].is_ascii_alphabetic()&&tail.as_bytes()[1]==b':' {
            true
        }else{relative(tail)}
    }else{false};
    ensure!(ok,"invalid native SFTP root");
    Ok(r.to_string())
}
fn normalize_sftp_canonical_str(raw:&str)->Option<String>{
    if raw.is_empty()||raw.contains('\\')||raw.chars().any(char::is_control){return None}
    if raw=="/"{return Some("/".into())}
    let maybe_drive=raw.strip_prefix('/').unwrap_or(raw);
    let bytes=maybe_drive.as_bytes();
    if bytes.len()>=2&&bytes[0].is_ascii_alphabetic()&&bytes[1]==b':'{
        let drive=(bytes[0].to_ascii_uppercase()) as char;
        let rest=&maybe_drive[2..];
        if rest.is_empty()||rest=="/"{return Some(format!("/{drive}:"))}
        let sub=rest.strip_prefix('/')?.trim_end_matches('/');
        if sub.is_empty(){return Some(format!("/{drive}:"))}
        if !relative(sub){return None}
        return Some(format!("/{drive}:/{sub}"));
    }
    let tail=raw.strip_prefix('/')?.trim_end_matches('/');
    if tail.is_empty(){return Some("/".into())}
    if !relative(tail){return None}
    Some(format!("/{tail}"))
}
pub(crate) fn same_sftp_canonical(actual:&Path,expected:&Path)->bool{
    let (Some(a),Some(e))=(actual.to_str(),expected.to_str()) else{return actual==expected};
    match (normalize_sftp_canonical_str(a),normalize_sftp_canonical_str(e)){
        (Some(na),Some(ne))=>na==ne,
        _=>false,
    }
}
// Two independently authenticated SFTP sessions must report the same
// normalized canonical scope. A configured lexical alias pair alone is
// not evidence that their live canonical roots agree.
pub(crate) fn require_paired_canonical_root(ordinary:&Path,native:&Path)->Result<()>{
    ensure!(same_sftp_canonical(ordinary,native),"native SFTP paired canonical root differs");
    Ok(())
}
// openssh-sftp-client 0.15.12 advances its local File offset by the
// requested length even when a legal server READ returns fewer bytes.
// SeekFrom::Start updates only the client-side offset (no extra wire request).
// Track accepted bytes explicitly for every verified native READ.
struct NativeReadWindow { position:u64,end:u64 }
impl NativeReadWindow {
 fn new(start:u64,size:u64)->Result<Self>{Ok(Self{position:start,end:start.checked_add(size).context("native SFTP read offset overflow")?})}
 fn request(&self)->Option<(u64,u32)>{let left=self.end-self.position;(left>0).then_some((self.position,left.min(256*1024) as u32))}
 fn accept(&mut self,received:usize)->bool{
    let Some((_,requested))=self.request()else{return false};
    if received==0||received as u64>requested as u64{return false}
    self.position+=received as u64;true
 }
 fn eof_offset(&self)->Option<u64>{(self.position==self.end).then_some(self.end)}
}
// SFTP has no qualified stable file ID or write CAS here. This is only an
// independent current named-scope/type/extent observation after handle read.
fn named_read_scope_matches(opened:&Path,current:&Path,named_file:bool,named_size:Option<u64>,expected_size:u64)->bool{
    opened==current&&named_file&&named_size==Some(expected_size)
}
fn checked_statvfs_bytes(bsize:u64,frsize:u64,blocks:u64,bfree:u64,bavail:u64)->Option<(u64,u64)>{
    let unit=if frsize>0{frsize}else{bsize};
    if unit==0||bavail>bfree||bfree>blocks{return None}
    blocks.checked_mul(unit).zip(bavail.checked_mul(unit))
}
impl NativeSftp{
 /// Takes a *dedicated* verified authenticated session, not the ordinary Store's legacy SFTP session.
 pub fn open(session:ssh2::Session,control:TcpStream,configured_root:&str)->Result<Self>{
    Self::open_with_mapped_root(session,control,configured_root,None)
 }
 pub fn open_with_mapped_root(session:ssh2::Session,control:TcpStream,configured_root:&str,mapped_root:Option<&str>)->Result<Self>{
    ensure!(session.authenticated(),"native SFTP requires authenticated session");
    let root=root_path(configured_root)?;
    let mapped_expected=mapped_root.map(root_path).transpose()?;
    let mut channel=session.channel_session()?;channel.subsystem("sftp")?;control.set_nonblocking(true)?;session.set_blocking(false);
    let (readiness,wake)=readiness::Wait::new(&session)?;
    let rt=runtime()?;let(client_pipe,bridge_pipe)=tokio::io::duplex(131072);let(read,write)=tokio::io::split(client_pipe);let(mut br,mut bw)=tokio::io::split(bridge_pipe);
    let(otx,orx)=mpsc::channel(8);let(itx,mut irx)=mpsc::channel::<Vec<u8>>(8);let stop=Arc::new(AtomicBool::new(false));let worker_stop=stop.clone();let rw=wake.clone();let ww=wake.clone();let worker_wake=wake.clone();
    let worker=std::thread::spawn(move||bridge(channel,session,readiness,worker_wake,orx,itx,worker_stop));
    let send=rt.spawn(async move{let mut b=[0u8;16384];loop{match br.read(&mut b).await{Ok(0)|Err(_)=>break,Ok(n)=>{if otx.send(b[..n].to_vec()).await.is_err(){break}ww.wake();}}}drop(otx);ww.wake();});
    let recv=rt.spawn(async move{while let Some(b)=irx.recv().await{rw.wake();if bw.write_all(&b).await.is_err(){break}}let _=bw.shutdown().await;rw.wake();});
    let opened=wait(&rt,bounded_negotiation(Duration::from_secs(10),async{
       let s=Sftp::new(write,read,SftpOptions::default()).await?;
       let mut fs=s.fs();let r=Path::new(&root);
       let canon=fs.canonicalize(r).await?;
       let canon_ok=same_sftp_canonical(&canon,r)||mapped_expected.as_deref().is_some_and(|m|same_sftp_canonical(&canon,Path::new(m)));
       ensure!(canon_ok&&fs.symlink_metadata(r).await?.file_type().is_some_and(|t|t.is_dir()),"native SFTP root not established");
       let cap=Caps{copy_data:s.support_copy(),fsync:s.support_fsync(),statvfs:s.support_statvfs(),posix_rename:s.support_posix_rename()};
       Ok((s,cap,canon))
    }));
    match opened{Ok((client,caps,canonical_root))=>Ok(Self{client:Some(client),root,canonical_root,caps,rt,stop,wake,send,recv,worker:Some(worker)}),Err(e)=>{stop.store(true,Ordering::Relaxed);wake.wake();send.abort();recv.abort();let _=worker.join();Err(e)}}
 }
 pub fn canonical_root(&self)->&Path{&self.canonical_root}
 fn s(&self)->Result<&Sftp>{self.client.as_ref().context("native SFTP session closed")}
 fn path(&self,p:&str)->Result<PathBuf>{ensure!(relative(p),"invalid native SFTP relative path");Ok(PathBuf::from(format!("{}/{}",self.root.trim_end_matches('/'),p)))}
 fn canonical_child(&self,p:&str)->Result<PathBuf>{
    ensure!(relative(p),"invalid native SFTP relative path");
    let base=self.canonical_root.to_str().context("invalid canonical SFTP root")?.trim_end_matches('/');
    Ok(PathBuf::from(format!("{base}/{p}")))
 }
 async fn checked_parent(&self,p:&str)->Result<PathBuf>{
    let path=self.path(p)?;let mut fs=self.s()?.fs();let root=Path::new(&self.root);
    ensure!(fs.symlink_metadata(root).await?.file_type().is_some_and(|t|t.is_dir())&&same_sftp_canonical(&fs.canonicalize(root).await?,&self.canonical_root),"native SFTP root changed");
    let parts:Vec<_>=p.split('/').collect();let mut prefix=String::new();
    for part in &parts[..parts.len()-1]{if !prefix.is_empty(){prefix.push('/')}prefix.push_str(part);let current=self.path(&prefix)?;let expected=self.canonical_child(&prefix)?;ensure!(fs.symlink_metadata(&current).await?.file_type().is_some_and(|t|t.is_dir())&&same_sftp_canonical(&fs.canonicalize(&current).await?,&expected),"native SFTP parent scope not established");}Ok(path)
 }
 async fn existing(&self,p:&str)->Result<PathBuf>{
    let path=self.checked_parent(p).await?;let expected=self.canonical_child(p)?;let mut fs=self.s()?.fs();ensure!(fs.symlink_metadata(&path).await?.file_type().is_some_and(|t|t.is_file())&&same_sftp_canonical(&fs.canonicalize(&path).await?,&expected),"native SFTP file scope not established");Ok(path)
 }
 async fn recheck_read_scope(&self,p:&str,opened:&Path,size:u64)->Result<bool>{
    // Re-establish root and all ordinary parents/canonical file first. A
    // second named lstat must still report an ordinary file and exact extent.
    let current=self.existing(p).await?;
    let metadata=self.s()?.fs().symlink_metadata(&current).await?;
    Ok(named_read_scope_matches(opened,&current,metadata.file_type().is_some_and(|t|t.is_file()),metadata.len(),size))
 }
 async fn matches_path(&self,p:&str,expected:&Exact)->Result<bool>{
    ensure!(expected.valid(),"invalid expected hash");let path=self.existing(p).await?;
    let mut f=self.s()?.open(&path).await?;if f.metadata().await?.len()!=Some(expected.size){f.close().await?;return Ok(false)}
    let mut hasher=blake3::Hasher::new();let mut window=NativeReadWindow::new(0,expected.size)?;
    while let Some((offset,n))=window.request(){
       f.seek(std::io::SeekFrom::Start(offset)).await?;
       let Some(b)=f.read(n,BytesMut::new()).await? else{f.close().await?;return Ok(false)};
       if !window.accept(b.len()){f.close().await?;return Ok(false)}hasher.update(&b);
    }
    f.seek(std::io::SeekFrom::Start(window.eof_offset().context("native SFTP read incomplete")?)).await?;
    let end=f.read(1,BytesMut::new()).await?.is_none();let same=f.metadata().await?.len()==Some(expected.size);
    let verified=end&&same&&hasher.finalize().to_hex().as_str()==expected.blake3;
    #[cfg(test)]
    if verified{owned_read_scope_fixture::before_named_scope(p)?;}
    let scope=if verified{self.recheck_read_scope(p,&path,expected.size).await}else{Ok(false)};
    f.close().await?;scope
 }
 async fn preserve_old(&self,dest:&str,history:&str,old:&Exact)->Result<bool>{
    if self.matches_path(history,old).await.unwrap_or(false){return Ok(false)} // journal-owned prior history, verify before reuse
    let from=self.existing(dest).await?;let to=self.checked_parent(history).await?;
    let mut options=self.s()?.options();options.write(true).create_new(true);
    let mut dst=options.open(&to).await?;let mut src=self.s()?.open(&from).await?;
    if old.size>0&&self.caps.copy_data{src.copy_to(&mut dst,NonZeroU64::new(old.size).unwrap()).await?;}
    else if old.size>0{
       let mut window=NativeReadWindow::new(0,old.size)?;
       while let Some((offset,n))=window.request(){
          src.seek(std::io::SeekFrom::Start(offset)).await?;
          let Some(b)=src.read(n,BytesMut::new()).await? else{bail!("native SFTP history source changed")};
          ensure!(window.accept(b.len()),"native SFTP history source changed");dst.write_all(&b).await?;
       }
    }
    src.close().await?;
    if self.caps.fsync{dst.sync_all().await?;}
    dst.close().await?;ensure!(self.matches_path(history,old).await?,"native SFTP history verification failed");Ok(self.caps.fsync)
 }
 async fn do_publish(&self,stage:&str,dest:&str,history:&str,new:&Exact,old:&Exact)->Result<Publish>{
    if !self.caps.posix_rename{return Ok(Publish::Unsupported)}
    ensure!(stage!=dest&&stage!=history&&dest!=history&&new.valid()&&old.valid(),"invalid native SFTP publish identities");
    // Caller owns a durable history reservation and cooperative destination lock.
    if self.matches_path(dest,new).await.unwrap_or(false)&&self.matches_path(history,old).await.unwrap_or(false){return Ok(Publish::Confirmed{durability_verified:false})}
    if !self.matches_path(stage,new).await.unwrap_or(false)||!self.matches_path(dest,old).await.unwrap_or(false){return Ok(Publish::Conflict)}
    let prior=self.preserve_old(dest,history,old).await;
    let Ok(mut durable)=prior else{return Ok(Publish::Pending)};
    if self.caps.fsync{
       let p=self.existing(stage).await?;let mut options=self.s()?.options();options.read(true).write(true);let mut f=options.open(&p).await?;if f.sync_all().await.is_err(){return Ok(Publish::Pending)}f.close().await?;
       // Prior history reused cannot prove prior fsync, report uncertainty.
       durable&=true;
    }
    if !self.matches_path(stage,new).await.unwrap_or(false)||!self.matches_path(dest,old).await.unwrap_or(false)||!self.matches_path(history,old).await.unwrap_or(false){return Ok(Publish::Conflict)}
    let from=self.existing(stage).await?;let to=self.existing(dest).await?;if from==to{return Ok(Publish::Conflict)}
    // Mature library chooses POSIX extension because actual handshake advertised it.
    // There is NO standard rename/delete/retry fallback on uncertain mutation.
    let _outcome=self.s()?.fs().rename(&from,&to).await;
    if self.matches_path(dest,new).await.unwrap_or(false)&&self.matches_path(history,old).await.unwrap_or(false){Ok(Publish::Confirmed{durability_verified:durable})}else{Ok(Publish::Pending)}
 }
 pub fn publish_with_history(&self,stage:&str,dest:&str,history:&str,new:&Exact,old:&Exact)->Result<Publish>{
   wait(&self.rt,async{match tokio::time::timeout(bounded_deadline(new.size.saturating_add(old.size)),self.do_publish(stage,dest,history,new,old)).await{Ok(r)=>r,Err(_)=>Ok(Publish::Pending)}})
 }
 pub fn capacity_root(&self)->Result<Option<(u64,u64)>>{
   if !self.caps.statvfs{return Ok(None)}
   wait(&self.rt,async{
     let r=tokio::time::timeout(Duration::from_secs(10),async{
       let mut fs=self.s()?.fs();
       let root=Path::new(&self.root);
       if !fs.symlink_metadata(root).await?.file_type().is_some_and(|t|t.is_dir())
          ||!same_sftp_canonical(&fs.canonicalize(root).await?,&self.canonical_root){
          return Ok::<Option<(u64,u64)>,anyhow::Error>(None);
       }
       let v=fs.statvfs(root).await?;
       if !fs.symlink_metadata(root).await?.file_type().is_some_and(|t|t.is_dir())
          ||!same_sftp_canonical(&fs.canonicalize(root).await?,&self.canonical_root){
          return Ok(None);
       }
       Ok(checked_statvfs_bytes(v.bsize,v.frsize,v.blocks,v.bfree,v.bavail))
     }).await;
     match r{Ok(Ok(cap))=>Ok(cap),_=>Ok(None)}
   })
 }
}
impl Drop for NativeSftp{
 fn drop(&mut self){
    // Closing an uncertain channel must never issue another mutation.
    self.stop.store(true,Ordering::Relaxed);self.wake.wake();self.send.abort();self.recv.abort();self.client.take();if let Some(worker)=self.worker.take(){let _=worker.join();}
 }
}


#[derive(Clone,Debug,PartialEq,Eq)]pub struct RangePart{pub source:String,pub source_exact:Exact,pub offset:u64,pub range:Exact}
// Only a verified full source identity can also serve as the proof of
// its entire zero-offset region. Partial ranges or differing identities
// still require an independent region read.
fn whole_region_is_source_identity(part:&RangePart)->bool{
    part.offset==0&&part.range.size>0&&part.range==part.source_exact
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum StageCopy{Verified{durability_verified:bool},Unsupported,Conflict,Pending}
// A fixed phase only: no provider path, contents, credentials or error text.
// The stage remains PENDING/Conflict exactly as before; diagnostics are not
// authorization to retry, overwrite, or retire a partially observed stage.
fn stage_unconfirmed(phase:&'static str,status:StageCopy)->StageCopy{
    eprintln!("SYNC SFTP STAGE HOLD phase={phase}");status
}
fn bounded_deadline(bytes:u64)->Duration{
    // Allow long real file verification; exceeding budget is an uncertain/pending
    // stage, not permission to replay or remove it.
    Duration::from_secs(120u64.saturating_add(bytes/(1024*1024)).min(24*60*60))
}
impl NativeSftp{
 async fn region_matches(&self,part:&RangePart)->Result<bool>{
    ensure!(part.range.valid()&&part.range.size>0&&part.offset.checked_add(part.range.size).is_some_and(|end|end<=part.source_exact.size),"invalid native SFTP range");
    let path=self.existing(&part.source).await?;let mut f=self.s()?.open(&path).await?;
    let mut hasher=blake3::Hasher::new();let mut window=NativeReadWindow::new(part.offset,part.range.size)?;
    while let Some((offset,n))=window.request(){
       f.seek(std::io::SeekFrom::Start(offset)).await?;
       let Some(b)=f.read(n,BytesMut::new()).await? else{f.close().await?;return Ok(false)};
       if !window.accept(b.len()){f.close().await?;return Ok(false)}hasher.update(&b);
    }
    f.close().await?;Ok(hasher.finalize().to_hex().as_str()==part.range.blake3)
 }
 /// Copy verified immutable-source ranges to a new stage, NEVER publish or remove original packs.
 /// A caller must separately verify the resulting manifest/identity before normal publication.
 async fn do_ranges(&self,parts:&[RangePart],dest:&str,expected:&Exact)->Result<StageCopy>{
    if !self.caps.copy_data{return Ok(StageCopy::Unsupported)}
    ensure!(!parts.is_empty()&&parts.len()<=256&&expected.valid(),"invalid native SFTP range set");
    let mut total=0u64;let mut sources=std::collections::BTreeMap::<&str,&Exact>::new();
    for part in parts{
      ensure!(part.source!=dest&&part.source_exact.valid()&&part.range.valid()&&part.range.size>0,"invalid native SFTP range source");
      ensure!(part.offset.checked_add(part.range.size).is_some_and(|end|end<=part.source_exact.size),"native SFTP range outside source");
      total=total.checked_add(part.range.size).context("native SFTP range total overflow")?;
      if let Some(prior)=sources.insert(part.source.as_str(),&part.source_exact){
        ensure!(prior==&part.source_exact,"inconsistent identity for repeated native SFTP range source");
      }

    }
    ensure!(total==expected.size,"native SFTP range manifest size mismatch");
    for (source,exact) in &sources{if !self.matches_path(source,exact).await.unwrap_or(false){return Ok(StageCopy::Conflict)}}
    for part in parts{
      // Every unique source was checked immediately above; the full stage
      // and every source are checked again after copy-data. Do not download
      // an identical entire source a second time for the same pre-proof.
      if !whole_region_is_source_identity(part)&&!self.region_matches(part).await.unwrap_or(false){return Ok(StageCopy::Conflict)}
    }
    let dst=self.checked_parent(dest).await?;let mut options=self.s()?.options();options.write(true).create_new(true);
    let mut stage=match options.open(&dst).await{Ok(s)=>s,Err(_)=>return Ok(StageCopy::Pending)};
    for part in parts{
      let from=self.existing(&part.source).await?;
      let mut f=self.s()?.open(&from).await?;
      if f.seek(std::io::SeekFrom::Start(part.offset)).await.is_err()||f.copy_to(&mut stage,NonZeroU64::new(part.range.size).unwrap()).await.is_err(){return Ok(StageCopy::Pending)}
      f.close().await?;
    }
    if self.caps.fsync&&stage.sync_all().await.is_err(){return Ok(StageCopy::Pending)}
    stage.close().await?;
    if !self.matches_path(dest,expected).await.unwrap_or(false){return Ok(StageCopy::Pending)}
    for (source,exact) in &sources{if !self.matches_path(source,exact).await.unwrap_or(false){return Ok(StageCopy::Conflict)}}
    Ok(StageCopy::Verified{durability_verified:self.caps.fsync})
 }
 pub fn copy_ranges_to_fresh(&self,parts:&[RangePart],dest:&str,expected:&Exact)->Result<StageCopy>{
    let bytes=parts.iter().fold(expected.size,|a,p|a.saturating_add(p.source_exact.size).saturating_add(p.range.size));
    wait(&self.rt,async{match tokio::time::timeout(bounded_deadline(bytes),self.do_ranges(parts,dest,expected)).await{Ok(r)=>r,Err(_)=>Ok(StageCopy::Pending)}})
 }
}

impl NativeSftp {
 async fn observe(&self,p:&str,limit:u64)->Result<Option<Exact>>{
    use openssh_sftp_client::{Error, error::SftpErrorKind};
    let path=self.checked_parent(p).await?;
    let mut fs=self.s()?.fs();
    let meta=match fs.symlink_metadata(&path).await {
      Ok(m)=>m,
      Err(Error::SftpError(SftpErrorKind::NoSuchFile,_))=>return Ok(None),
      Err(e)=>return Err(e.into()),
    };
    let expected=self.canonical_child(p)?;
    ensure!(meta.file_type().is_some_and(|t|t.is_file())&&same_sftp_canonical(&fs.canonicalize(&path).await?,&expected),"native SFTP file scope not established");
    let size=meta.len().context("missing SFTP file length")?;
    ensure!(size<=limit,"native SFTP observation limit exceeded");
    let mut f=self.s()?.open(&path).await?;
    ensure!(f.metadata().await?.len()==Some(size),"native SFTP observation changed");
    let mut hasher=blake3::Hasher::new();let mut window=NativeReadWindow::new(0,size)?;
    while let Some((offset,n))=window.request(){
       f.seek(std::io::SeekFrom::Start(offset)).await?;
       let Some(b)=f.read(n,BytesMut::new()).await? else{bail!("native SFTP observation shortened")};
       ensure!(window.accept(b.len()),"native SFTP observation changed");hasher.update(&b);
    }
    f.seek(std::io::SeekFrom::Start(window.eof_offset().context("native SFTP read incomplete")?)).await?;
    ensure!(f.read(1,BytesMut::new()).await?.is_none()&&f.metadata().await?.len()==Some(size),"native SFTP observation changed");
    let scope=self.recheck_read_scope(p,&path,size).await;
    f.close().await?;
    ensure!(scope?,"native SFTP observation path or named extent changed");
    Ok(Some(Exact{size,blake3:hasher.finalize().to_hex().to_string()}))
 }
 pub fn observe_exact(&self,p:&str,limit:u64)->Result<Option<Exact>>{
    wait(&self.rt,async{tokio::time::timeout(bounded_deadline(limit),self.observe(p,limit)).await.context("native SFTP observation timed out")?})
 }
}
impl NativeSftp {
 /// Source must be a regular, immutable file under an explicitly owned local workspace.
 pub fn stage_from_local_fresh(&self,p:&str,local_root:&Path,source:&Path,expected:&Exact)->Result<StageCopy>{
   ensure!(expected.valid(),"invalid stage identity");
   ensure!(local_root.is_absolute()&&source.is_absolute(),"local stage needs absolute paths");
   let root_meta=std::fs::symlink_metadata(local_root)?;
   ensure!(root_meta.is_dir()&&!root_meta.file_type().is_symlink(),"local stage root not established");
   #[cfg(windows)]{
      use std::os::windows::fs::MetadataExt;
      ensure!(root_meta.file_attributes()&0x400==0,"local stage root reparse rejected");
   }
   let root=std::fs::canonicalize(local_root)?;
   let actual=std::fs::canonicalize(source)?;
   ensure!(actual.starts_with(&root)&&actual!=root,"local stage outside workspace");
   let metadata=std::fs::symlink_metadata(source)?;
   ensure!(metadata.is_file()&&!metadata.file_type().is_symlink()&&metadata.len()==expected.size,"local stage file not established");
   let relative=source.strip_prefix(local_root).context("local stage requires explicit workspace path")?;
   let mut current=local_root.to_path_buf();
   for part in relative.components(){
      ensure!(matches!(part,std::path::Component::Normal(_)),"invalid local stage path");
      current.push(part);
      let meta=std::fs::symlink_metadata(&current)?;
      ensure!(!meta.file_type().is_symlink(),"local stage reparse rejected");
      #[cfg(windows)]{
         use std::os::windows::fs::MetadataExt;
         ensure!(meta.file_attributes()&0x400==0,"local stage reparse rejected");
      }
   }
   let mut input=std::fs::File::open(&actual)?;
   ensure!(input.metadata()?.len()==expected.size,"local stage source changed");
   wait(&self.rt,async{
     let res=tokio::time::timeout(bounded_deadline(expected.size),async{
       match self.observe(p,expected.size).await{
         Ok(Some(found))=>{
           if found!=*expected{return Ok(stage_unconfirmed("existing_identity",StageCopy::Conflict))}
           let mut hasher=blake3::Hasher::new();let mut left=expected.size;let mut buffer=vec![0u8;256*1024];
           while left>0{
               let n=input.read(&mut buffer[..left.min(256*1024) as usize])?;
               if n==0{return Ok(stage_unconfirmed("source_short",StageCopy::Conflict))}left-=n as u64;hasher.update(&buffer[..n]);
           }
           if input.read(&mut buffer[..1])?!=0||hasher.finalize().to_hex().as_str()!=expected.blake3{return Ok(stage_unconfirmed("source_identity",StageCopy::Conflict))}
           return Ok(StageCopy::Verified{durability_verified:false})
         },
         Ok(None)=>{},
         Err(_)=>return Ok(stage_unconfirmed("pre_observation",StageCopy::Pending)),
       }
       let path=self.checked_parent(p).await?;
       let mut opts=self.s()?.options();opts.write(true).create_new(true);
       let mut dst=match opts.open(&path).await{Ok(f)=>f,Err(_)=>return Ok(stage_unconfirmed("exclusive_open",StageCopy::Pending))};
       let mut buffer=vec![0u8;256*1024];let mut hasher=blake3::Hasher::new();let mut left=expected.size;
       while left>0{
          let len=left.min(buffer.len() as u64) as usize;
          let n=input.read(&mut buffer[..len])?;
          if n==0{return Ok(stage_unconfirmed("source_short",StageCopy::Conflict))}
          hasher.update(&buffer[..n]);if dst.write_all(&buffer[..n]).await.is_err(){return Ok(stage_unconfirmed("write",StageCopy::Pending))}left-=n as u64;
       }
       if input.read(&mut buffer[..1])?!=0||hasher.finalize().to_hex().as_str()!=expected.blake3{return Ok(stage_unconfirmed("source_identity",StageCopy::Conflict))}
       if self.caps.fsync&&dst.sync_all().await.is_err(){return Ok(stage_unconfirmed("fsync",StageCopy::Pending))}
       if dst.close().await.is_err(){return Ok(stage_unconfirmed("close",StageCopy::Pending))}
       Ok(match self.matches_path(p,expected).await{
           Ok(true)=>StageCopy::Verified{durability_verified:self.caps.fsync},
           Ok(false)=>stage_unconfirmed("readback_identity",StageCopy::Pending),
           Err(_)=>stage_unconfirmed("readback_observation",StageCopy::Pending),
       })
     }).await;
     match res{Ok(r)=>r,Err(_)=>Ok(stage_unconfirmed("deadline",StageCopy::Pending))}
   })
 }
}
#[cfg(test)]
#[path="sftp_owned_read_scope_fixture.rs"]
mod owned_read_scope_fixture;
#[cfg(test)]
mod negotiation_tests{
    use super::*;
    #[test]
    fn native_whole_region_uses_only_exact_preverified_source_identity(){
        let exact=Exact{size:8,blake3:"a".repeat(64)};
        let base=RangePart{source:"synthetic.bin".into(),source_exact:exact.clone(),offset:0,range:exact};
        assert!(whole_region_is_source_identity(&base));
        let mut changed=base.clone();changed.offset=1;
        assert!(!whole_region_is_source_identity(&changed));
        let mut changed=base.clone();changed.range.size=7;
        assert!(!whole_region_is_source_identity(&changed));
        let mut changed=base.clone();changed.range.blake3="b".repeat(64);
        assert!(!whole_region_is_source_identity(&changed));
        let mut changed=base.clone();changed.source_exact.size=9;
        assert!(!whole_region_is_source_identity(&changed));
        let mut changed=base.clone();changed.range.size=0;changed.source_exact.size=0;
        assert!(!whole_region_is_source_identity(&changed));
    }
    #[test]
    fn native_verified_read_window_handles_legal_short_reads_and_exact_eof(){
        let data=b"abcdefghijk";
        let mut window=NativeReadWindow::new(0,data.len() as u64).unwrap();
        let mut observed=Vec::new();let mut offsets=Vec::new();
        while let Some((offset,n))=window.request(){
            offsets.push(offset);
            // Simulate a legal server returning only three bytes.
            let actual=(n as usize).min(3);
            let returned=&data[offset as usize..offset as usize+actual];
            assert!(window.accept(returned.len()));observed.extend_from_slice(returned);
            if observed.len()<data.len(){assert_eq!(window.eof_offset(),None);}
        }
        assert_eq!(offsets,[0,3,6,9]);
        assert_eq!(observed.as_slice(),data.as_slice());
        assert_eq!(window.eof_offset(),Some(data.len() as u64));
        assert_eq!(blake3::hash(&observed),blake3::hash(data));
        let mut range=NativeReadWindow::new(4,5).unwrap();
        assert_eq!(range.request(),Some((4,5)));assert!(range.accept(2));
        assert_eq!(range.request(),Some((6,3)));assert!(range.accept(3));
        assert_eq!(range.eof_offset(),Some(9));
        assert_eq!(NativeReadWindow::new(7,0).unwrap().eof_offset(),Some(7));
    }
    #[test]
    fn native_verified_read_window_refuses_empty_oversized_and_overflow(){
        assert!(NativeReadWindow::new(u64::MAX,1).is_err());
        let mut window=NativeReadWindow::new(1,3).unwrap();
        assert!(!window.accept(0));assert!(!window.accept(4));
        assert_eq!(window.request(),Some((1,3)));assert_eq!(window.eof_offset(),None);
        assert!(window.accept(3));assert_eq!(window.request(),None);
        assert!(!window.accept(1));assert_eq!(window.eof_offset(),Some(4));
        let mut long=NativeReadWindow::new(0,300*1024).unwrap();
        assert_eq!(long.request(),Some((0,256*1024)));
        assert!(!long.accept(256*1024+1));assert!(long.accept(4096));
        assert_eq!(long.request(),Some((4096,256*1024)));
    }
    #[test]
    fn native_sftp_negotiation_bounds_root_proof_after_ready_handshake(){
        // No SSH, sockets, filesystem or provider. The ready handshake
        // completes, while the subsequent synthetic root proof never returns.
        let rt=tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        assert_eq!(rt.block_on(bounded_negotiation(Duration::from_secs(1),async{Ok(7u32)})).unwrap(),7);
        let entered=AtomicBool::new(false);
        let error=rt.block_on(bounded_negotiation(Duration::ZERO,async{
            std::future::ready(()).await;
            entered.store(true,Ordering::SeqCst);
            std::future::pending::<Result<()>>().await
        })).unwrap_err();
        assert!(entered.load(Ordering::SeqCst));
        assert!(error.to_string().contains("native SFTP negotiation timeout"));
    }
    #[test]
    fn canonical_comparison_handles_windows_drives_and_preserves_posix_case(){
        assert!(same_sftp_canonical(Path::new("/D:"),Path::new("D:/")));
        assert!(same_sftp_canonical(Path::new("/d:/Users/example/课题"),Path::new("D:/Users/example/课题/")));
        assert!(!same_sftp_canonical(Path::new("/D:/Users/Example"),Path::new("/D:/Users/example")));
        assert!(same_sftp_canonical(Path::new("/volume1/share/课题"),Path::new("/volume1/share/课题/")));
        assert!(!same_sftp_canonical(Path::new("/volume1/Share"),Path::new("/volume1/share")));
        assert!(!same_sftp_canonical(Path::new("/volume1/share"),Path::new("volume1/share")));
        assert!(!same_sftp_canonical(Path::new("/volume1/../etc"),Path::new("/etc")));
    }
    #[test]
    fn paired_native_canonical_root_requires_agreement_not_alias_choice(){
        for (ordinary,native) in [("/D:/sftp/课题","d:/sftp/课题/"),("/D:","D:/"),("/volume1/share/课题","/volume1/share/课题/")]{
            assert!(require_paired_canonical_root(Path::new(ordinary),Path::new(native)).is_ok());
        }
        // Both could be individually allowed by an explicit mapping;
        // they are not interchangeable live canonical observations.
        for (ordinary,native) in [("/documents/课题","/volume1/share/课题"),("/D:/scope","/E:/scope"),("/D:/Scope","/D:/scope"),("/volume1/share","volume1/share"),("/scope/../other","/other")]{
            assert!(require_paired_canonical_root(Path::new(ordinary),Path::new(native)).is_err());
        }
    }
    #[test]
    fn native_named_read_scope_requires_current_ordinary_exact_extent(){
        let opened=Path::new("/synthetic/selected.bin");
        assert!(named_read_scope_matches(opened,opened,true,Some(7),7));
        assert!(named_read_scope_matches(opened,opened,true,Some(0),0));
        assert!(!named_read_scope_matches(opened,Path::new("/synthetic/other.bin"),true,Some(7),7));
        assert!(!named_read_scope_matches(opened,opened,false,Some(7),7));
        assert!(!named_read_scope_matches(opened,opened,true,None,7));
        assert!(!named_read_scope_matches(opened,opened,true,Some(6),7));
        assert!(!named_read_scope_matches(opened,opened,true,Some(8),7));
    }
    #[test]
    fn statvfs_geometry_checks_bounds_and_overflow(){
        assert_eq!(checked_statvfs_bytes(4096,4096,1000,600,500),Some((4_096_000,2_048_000)));
        assert_eq!(checked_statvfs_bytes(4096,0,1000,500,500),Some((4_096_000,2_048_000)));
        assert_eq!(checked_statvfs_bytes(0,0,1000,500,500),None);
        assert_eq!(checked_statvfs_bytes(4096,4096,100,50,101),None);
        assert_eq!(checked_statvfs_bytes(4096,4096,100,101,50),None);
        assert_eq!(checked_statvfs_bytes(4096,4096,100,40,41),None);
        assert_eq!(checked_statvfs_bytes(4096,4096,100,40,40),Some((409_600,163_840)));
        assert_eq!(checked_statvfs_bytes(4096,4096,u64::MAX,10,10),None);
    }
}
