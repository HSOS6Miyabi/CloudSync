// Explicit independently authorized full encrypted preview pack fallback.
// This is NOT strict range, version CAS, zero-extra network bytes or a generic
// object downloader. No production FTP/FTPS/SFTP provider is currently wired.
use super::*;
use std::{cell::Cell,time::{Duration,Instant}};

#[derive(Clone,Copy,Eq,PartialEq)]
pub(crate) enum FullPackBackend{FtpPlaintext,Ftps,Sftp}
#[derive(Clone,Copy,Eq,PartialEq)]
pub(crate) enum FullPreviewObject{SealedHead,ImmutableFullPack}
#[derive(Clone,Eq,PartialEq)]
pub(crate) struct FullPackReadGrant{
 pub(crate) view:RemotePreviewReadView,
 pub(crate) backend:FullPackBackend,
 // Authenticated exact peer/session + dedicated canonical namespace proof;
 // never an arbitrary user URL, file path or ambient credential handle.
 pub(crate) peer_identity:String,
 pub(crate) namespace_identity:String,
 // Independently authorized full encrypted object, not inferred from a
 // per-item range grant or ability to read a manifest.
 pub(crate) full_pack_explicitly_authorized:bool,
 pub(crate) authorized_full_pack_id:String,
 pub(crate) authorized_full_pack_len:u64,
 // Existing plaintext FTP policy must separately and explicitly authorize
 // this fallback. No implicit plaintext choice from a backend name.
 pub(crate) plaintext_explicitly_authorized:bool,
}
impl FullPackReadGrant{
 fn valid(&self)->bool{
  self.view.valid()&&opaque(&self.peer_identity)&&opaque(&self.namespace_identity)&&self.full_pack_explicitly_authorized&&
   self.authorized_full_pack_id==self.view.pack.id&&self.authorized_full_pack_len==self.view.pack.len&&
   self.view.pack.len<=DEFAULT_PREVIEW_HARD as u64&&self.view.pack.class.encrypted&&
   self.plaintext_explicitly_authorized==matches!(self.backend,FullPackBackend::FtpPlaintext)
 }
}
pub(crate) trait BoundedFullPreviewSession{
 // Provider must honor the supplied absolute deadline and requested buffer
 // bound, including cancellation of its own dedicated physical stream.
 // A blocking shared connection without proven cancellation is unsupported.
 fn read_chunk(&mut self,_out:&mut[u8],_deadline:Instant)->Result<usize>{anyhow::bail!("bounded full-pack session unavailable")}
 fn finish(&mut self,_deadline:Instant)->Result<()>{anyhow::bail!("full-pack completion unavailable")}
 fn abort(&mut self,_deadline:Instant)->Result<()>{anyhow::bail!("full-pack cancellation unavailable")}
}
pub(crate) trait AuthenticatedFullPackProvider{
 // The trusted owner must separately authorize the entire encrypted immutable
 // pack and the exact authenticated current manifest/head; this is not an
 // authorization derivation from the item's range. Exact namespace/peer must
 // remain current before/after each bounded transfer.
 fn current_full_pack_grant(&self)->Result<Option<FullPackReadGrant>>{Ok(None)}
 // ONLY fixed CS-owned namespace head and immutable pack ID from the grant.
 // No generic key/path or original-file operation. Implementer must open
 // one already-authenticated dedicated stream without retry/relogin and honor
 // a provable absolute deadline including open, data cancellation and close.
 fn open_full_preview<'a>(&'a self,_grant:&FullPackReadGrant,_object:FullPreviewObject,_deadline:Instant)->Result<Box<dyn BoundedFullPreviewSession+'a>>{
  anyhow::bail!("authenticated bounded full-pack provider unavailable")
 }
}
pub(crate) struct ExplicitFullPackFallback<'a,P:AuthenticatedFullPackProvider>{
 provider:&'a P,grant:FullPackReadGrant,retired:Cell<bool>,
}
impl<'a,P:AuthenticatedFullPackProvider> ExplicitFullPackFallback<'a,P>{
 pub(crate) fn open(provider:&'a P)->Result<Self>{
  let grant=provider.current_full_pack_grant().map_err(|_|anyhow::anyhow!("full-pack authority unavailable"))?.context("no explicit authenticated full-pack grant")?;
  ensure!(grant.valid(),"full-pack fallback not explicitly qualified");
  let this=Self{provider,grant,retired:Cell::new(false)};this.check()?;Ok(this)
 }
 fn check(&self)->Result<()>{
  ensure!(!self.retired.get(),"full-pack fallback retired");
  match self.provider.current_full_pack_grant(){
   Ok(Some(current)) if current==self.grant=>Ok(()),
   _=>{self.retired.set(true);anyhow::bail!("full-pack fallback authority changed or unavailable; retired")}
  }
 }
 fn deadline_ok(deadline:Instant)->Result<()>{ensure!(Instant::now()<deadline,"full-pack transfer deadline expired");Ok(())}
 fn receive(&self,v:&RemotePreviewReadView,object:FullPreviewObject)->Result<Vec<u8>>{
  self.check()?;ensure!(v==&self.grant.view&&v.valid(),"full-pack requested view mismatch");
  let (len,digest,cap)=match object{
   FullPreviewObject::SealedHead=>(v.manifest_len,&v.manifest_digest,MAX_MANIFEST_STORED as u64),
   FullPreviewObject::ImmutableFullPack=>(v.pack.len,&v.pack.id,DEFAULT_PREVIEW_HARD as u64)
  };
  ensure!(len>0&&len<=cap&&opaque(digest),"full-pack object bound");
  let deadline=Instant::now().checked_add(Duration::from_secs(30)).context("full-pack deadline")?;
  let mut session=match self.provider.open_full_preview(&self.grant,object,deadline){
   Ok(s)=>s,Err(_)=>{self.retired.set(true);anyhow::bail!("full-pack stream unavailable; transport retired")}
  };
  let mut completed=false;
  let outcome=(||->Result<Vec<u8>>{
   Self::deadline_ok(deadline)?;self.check()?;
   // Request at most exact+1 application bytes, even if the peer has no
   // length/range metadata. Never copy the sentinel beyond exact len.
   let mut out=Vec::new();let mut scratch=[0u8;16*1024];let mut h=blake3::Hasher::new();
   loop{
    Self::deadline_ok(deadline)?;self.check()?;
    let left=len.checked_sub(out.len() as u64).context("full-pack read bound")?;
    let want=usize::try_from((left+1).min(scratch.len() as u64))?;
    let n=session.read_chunk(&mut scratch[..want],deadline).map_err(|_|anyhow::anyhow!("full-pack chunk failed"))?;
    Self::deadline_ok(deadline)?;self.check()?;
    ensure!(n<=want,"full-pack provider exceeded requested slice");
    if n==0{break}
    ensure!((n as u64)<=left,"full-pack body exceeds exact bound");
    h.update(&scratch[..n]);out.extend_from_slice(&scratch[..n]);
   }
   ensure!(out.len() as u64==len&&h.finalize().to_hex().as_str()==digest,"full-pack object identity mismatch");
   Self::deadline_ok(deadline)?;self.check()?;
   session.finish(deadline).map_err(|_|anyhow::anyhow!("full-pack completion unconfirmed"))?;
   completed=true;Self::deadline_ok(deadline)?;self.check()?;Ok(out)
  })();
  if outcome.is_err(){
   // Never reuse a failed or ambiguous transfer. Abort only this independently
   // owned stream, never an unrelated session or remote object. Failure to
   // prove cancellation leaves retirement sticky and does not retry.
   self.retired.set(true);
   if !completed{
    let cancel=Instant::now().checked_add(Duration::from_secs(5)).context("full-pack abort deadline")?;
    if session.abort(cancel).is_err()||Instant::now()>=cancel{return Err(anyhow::anyhow!("full-pack read failed; cancellation unconfirmed and transport retired"));}
   }
  }
  outcome
 }
}
// Returning the authorized slice does not mean the transport used Range.
// The owner must select this type explicitly and report full-pack bytes, not
// strict-range or zero-extra delivery. No production owner attaches it.
impl<P:AuthenticatedFullPackProvider> RemotePreviewReadTransport for ExplicitFullPackFallback<'_,P>{
 fn current(&self)->Result<Option<RemotePreviewReadView>>{self.check()?;Ok(Some(self.grant.view.clone()))}
 fn sealed_manifest(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{self.receive(v,FullPreviewObject::SealedHead)}
 fn immutable_range(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{
  let pack=self.receive(v,FullPreviewObject::ImmutableFullPack)?;
  let off=usize::try_from(v.offset)?;let end=usize::try_from(v.offset.checked_add(v.range_len).context("full-pack slice overflow")?)?;
  let bytes=pack.get(off..end).context("authorized full-pack slice absent")?;
  if bytes.len() as u64!=v.range_len||hash(bytes)!=v.range_digest{self.retired.set(true);anyhow::bail!("full-pack slice identity mismatch; transport retired")}
  self.check()?;Ok(bytes.to_vec())
 }
}

#[cfg(test)]
mod tests{
 use super::*;
 use std::{cell::RefCell,io::Cursor};
 #[derive(Clone,Default)]
 struct Trace{opened:usize,head_bytes:u64,pack_bytes:u64,finished:usize,aborted:usize}
 struct Fake{grant:RefCell<Option<FullPackReadGrant>>,head:Vec<u8>,pack:Vec<u8>,mode:Cell<u8>,trace:RefCell<Trace>}
 struct Session<'a>{fake:&'a Fake,object:FullPreviewObject,data:Cursor<Vec<u8>>,mode:u8,terminal:bool}
 impl BoundedFullPreviewSession for Session<'_>{
  fn read_chunk(&mut self,out:&mut[u8],deadline:Instant)->Result<usize>{
   ensure!(!self.terminal&&Instant::now()<deadline&&out.len()<=16*1024,"fake bounded read");
   if self.mode==7{anyhow::bail!("synthetic read failure");}
   let n=self.data.read(out)?;
   let mut trace=self.fake.trace.borrow_mut();
   match self.object{FullPreviewObject::SealedHead=>trace.head_bytes+=n as u64,FullPreviewObject::ImmutableFullPack=>trace.pack_bytes+=n as u64}
   if self.mode==4&&n>0{self.fake.grant.replace(None);}
   Ok(n)
  }
  fn finish(&mut self,deadline:Instant)->Result<()>{
   ensure!(!self.terminal&&Instant::now()<deadline,"fake finish");
   self.fake.trace.borrow_mut().finished+=1;
   if self.mode==5{anyhow::bail!("synthetic lost completion");}
   self.terminal=true;Ok(())
  }
  fn abort(&mut self,deadline:Instant)->Result<()>{
   ensure!(!self.terminal&&Instant::now()<deadline,"fake abort");
   self.fake.trace.borrow_mut().aborted+=1;self.terminal=true;
   if self.mode==6{anyhow::bail!("synthetic cancellation unavailable");}Ok(())
  }
 }
 impl AuthenticatedFullPackProvider for Fake{
  fn current_full_pack_grant(&self)->Result<Option<FullPackReadGrant>>{Ok(self.grant.borrow().clone())}
  fn open_full_preview<'a>(&'a self,g:&FullPackReadGrant,object:FullPreviewObject,deadline:Instant)->Result<Box<dyn BoundedFullPreviewSession+'a>>{
   ensure!(Instant::now()<deadline&&self.grant.borrow().as_ref()==Some(g)&&g.valid(),"fake explicit grant");
   self.trace.borrow_mut().opened+=1;
   let mut data=match object{FullPreviewObject::SealedHead=>self.head.clone(),FullPreviewObject::ImmutableFullPack=>self.pack.clone()};
   let mode=if object==FullPreviewObject::ImmutableFullPack{self.mode.get()}else{0};
   match mode{1=>{data.pop();},2=>data.extend_from_slice(&[0;8]),3|6=>data[0]^=1,_=>{}}
   Ok(Box::new(Session{fake:self,object,data:Cursor::new(data),mode,terminal:false}))
  }
 }
 #[test]
 fn explicit_full_pack_fallback_encrypted_record_bounds_and_cancel_no_protocol_claim()->Result<()>{
  ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"own fixture required");
  let parent=std::env::temp_dir().canonicalize()?;let d=tempfile::tempdir_in(&parent)?;
  let stage=d.path().join("stage");fs::create_dir(&stage)?;
  let store=Local::open(d.path().join("pack-store"))?;let codec=TestCodec::new(true)?;
  let id=hash(b"selected");let other=hash(b"other encrypted record");
  let plain=b"selected preview bytes";let second=b"other preview bytes stored in same full pack";
  let a=prepare(id.clone(),hash(b"selected source"),1,1,Domain::Preview,Format::Raw,true,Some(1),plain,&codec)?;
  let b=prepare(other.clone(),hash(b"other source"),1,1,Domain::Preview,Format::Raw,true,Some(1),second,&codec)?;
  let (packs,entries)=PackBuilder::new(stage,DEFAULT_PREVIEW_SOFT)?.build(Domain::Preview,&[a,b],GroupMode::Directory,&codec)?;
  let zero=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
  let m=append_generation(&store,&zero,&packs,entries,&codec)?;
  let e=&m.entries[&format!("preview:{id}")];let o=&m.entries[&format!("preview:{other}")];let pack=m.packs[&e.pack_id].clone();
  ensure!(m.packs.len()==1&&o.pack_id==pack.id&&o.identity.encrypted&&e.identity.encrypted&&pack.len>e.stored_len,"explicit other encrypted record required");
  let sealed=store.read_manifest(1)?;let body=store.read_range(&pack,0,pack.len)?;
  let view=RemotePreviewReadView{owner_incarnation:hash(b"synthetic owner"),remote_epoch:hash(b"synthetic epoch"),binding_id:m.binding_id.clone(),
   directory_id:e.identity.directory_id.clone(),logical_id:id.clone(),generation:1,manifest_len:sealed.len() as u64,manifest_digest:hash(&sealed),
   pack:pack.clone(),offset:e.offset,range_len:e.stored_len,range_digest:e.stored_digest.clone()};
  let grant=FullPackReadGrant{view:view.clone(),backend:FullPackBackend::Ftps,peer_identity:hash(b"synthetic peer"),namespace_identity:hash(b"synthetic dedicated namespace"),
   full_pack_explicitly_authorized:true,authorized_full_pack_id:pack.id.clone(),authorized_full_pack_len:pack.len,plaintext_explicitly_authorized:false};
  let fake=Fake{grant:RefCell::new(Some(grant.clone())),head:sealed,pack:body,mode:Cell::new(0),trace:RefCell::new(Trace::default())};
  // Explicit grant is independent of per-item immutable range and plaintext.
  for mode in 0..4{let mut denied=grant.clone();match mode{
   0=>denied.full_pack_explicitly_authorized=false,1=>denied.authorized_full_pack_id=hash(b"wrong pack"),
   2=>denied.backend=FullPackBackend::FtpPlaintext,_=>denied.authorized_full_pack_len=pack.len+1,
  }fake.grant.replace(Some(denied));ensure!(ExplicitFullPackFallback::open(&fake).is_err()&&fake.trace.borrow().opened==0,"unqualified full-pack fallback opened");}
  fake.grant.replace(Some(grant.clone()));
  let old=ExplicitFullPackFallback::open(&fake)?;
  fake.grant.replace(None);ensure!(old.current().is_err(),"revoked before open accepted");
  fake.grant.replace(Some(grant.clone()));ensure!(old.current().is_err()&&fake.trace.borrow().opened==0,"revoked transport resurrected");
  ensure!(ExplicitFullPackFallback::<Fake>::deadline_ok(Instant::now()).is_err(),"expired deadline accepted");
  let transport=ExplicitFullPackFallback::open(&fake)?;let read=RemotePreviewReadStore::open(&transport)?;
  ensure!(read_committed_record(&read,&m.binding_id,1,&id,Domain::Preview,&codec)?==plain,"selected encrypted preview differs");
  {let t=fake.trace.borrow();ensure!(t.opened==2&&t.finished==2&&t.aborted==0&&t.head_bytes==view.manifest_len&&t.pack_bytes==pack.len&&t.pack_bytes>view.range_len,
   "explicit full-pack transfer accounting");}
  for mode in 1..=7{
   fake.mode.set(mode);fake.grant.replace(Some(grant.clone()));fake.trace.replace(Trace::default());
   let transport=ExplicitFullPackFallback::open(&fake)?;let read=RemotePreviewReadStore::open(&transport)?;
   ensure!(read.read_range(&pack,view.offset,view.range_len).is_err(),"bad full-pack bytes accepted");
   {let t=fake.trace.borrow();ensure!(t.opened==1&&t.aborted==1&&t.finished==(if mode==5{1}else{0})&&t.pack_bytes<=pack.len+1,"failed full-pack bound/cancel receipt");
    if mode==1{ensure!(t.pack_bytes==pack.len-1,"short exact fixture")}
    if mode==2{ensure!(t.pack_bytes==pack.len+1,"overlong cap+1 fixture")}
   }
   fake.grant.replace(Some(grant.clone()));ensure!(transport.current().is_err()&&fake.trace.borrow().opened==1,"retired fallback reopened");
  }
  // Separately labeled, explicitly granted plaintext and SFTP simulate only
  // this same contract; no actual protocol or physical cancellation proof.
  for backend in [FullPackBackend::FtpPlaintext,FullPackBackend::Sftp]{let mut g=grant.clone();g.backend=backend;g.plaintext_explicitly_authorized=backend==FullPackBackend::FtpPlaintext;
   fake.grant.replace(Some(g));fake.mode.set(0);fake.trace.replace(Trace::default());
   let t=ExplicitFullPackFallback::open(&fake)?;ensure!(t.immutable_range(&view)?.len() as u64==view.range_len&&fake.trace.borrow().pack_bytes==pack.len,"explicit full-pack mode");
  }
  Ok(())
 }
}