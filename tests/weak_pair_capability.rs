use cloudsync::{allow_roots,logical_object,repository_key_codec,streaming_object,sync_coordinator,storage_capability};
use anyhow::{ensure,Context,Result};
use logical_object::{Manifest,ManifestCodec,ObjectRef,PlainNaming,Record,Layout};
use repository_key_codec::{KeySuite,PublicParameters};
use streaming_object::{StreamingObjectStore,read_committed_stream,VerifiedObject,Limits};
use sync_coordinator::{Coordinator,ScopeAuthority,ProviderVerifier,Request};
use storage_capability::{Capabilities,CoordinatorObservation,TransactionPlan,Refusal};
use std::{fs::{self,File},io::{Read,Write,Cursor},path::{Path,PathBuf},process::Command};
use wps365_sdk::transform::{self,ExpectedLogical,DecodeStageLimits,CompressModeV2,RcloneCrypt};
const MIB:usize=1024*1024;const PATH:&str="course/large.txt";const SCOPE:&str="fixture-scope";const LOGICAL:&str="synthetic-logical";
const MASTER:&str="synthetic shared master only";
fn binding()->allow_roots::Binding{allow_roots::Binding::new("weak-fixture","synthetic-instance","synthetic-root").unwrap()}
fn bytes(label:&str,n:usize)->Vec<u8>{let mut b:Vec<u8>=format!("synthetic immutable pair candidate {label}\n").as_bytes().iter().cycle().copied().take(n).collect();let mut x=u64::from_le_bytes(blake3::hash(label.as_bytes()).as_bytes()[..8].try_into().unwrap());for(i,block)in b.chunks_mut(MIB).enumerate(){if i%2==1{for part in block.chunks_mut(8){x^=x<<13;x^=x>>7;x^=x<<17;part.copy_from_slice(&x.to_le_bytes()[..part.len()]);}}}b}
fn expected(b:&[u8])->ExpectedLogical{ExpectedLogical{len:b.len() as u64,blake3:*blake3::hash(b).as_bytes()}}
fn hash(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
fn limits()->Limits{Limits{max_logical:64*MIB as u64,max_stored:68*MIB as u64,max_metadata:256*1024}}
fn sdk_limits()->DecodeStageLimits{DecodeStageLimits{max_plain:64*MIB as u64,max_stored:68*MIB as u64,max_metadata:256*1024}}
fn root()->PathBuf{let mut r=[0u8;8];getrandom::fill(&mut r).unwrap();let p=std::env::temp_dir().join(format!("dot-cs-weak-pair-{}-{:016x}",std::process::id(),u64::from_le_bytes(r)));fs::create_dir(&p).unwrap();fs::create_dir(p.join("weak")).unwrap();p}
fn ordinary(p:&Path,dir:bool)->Result<()>{let m=fs::symlink_metadata(p)?;ensure!(if dir{m.is_dir()}else{m.is_file()},"fixture path type");ensure!(!m.file_type().is_symlink(),"symlink rejected");#[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"reparse rejected");}Ok(())}
fn safe_id(s:&str)->bool{s.len()==64&&s.bytes().all(|v|v.is_ascii_hexdigit()&&!v.is_ascii_uppercase())}
fn hash_file(p:&Path)->Result<(u64,String)>{let mut f=File::open(p)?;let mut h=blake3::Hasher::new();let mut n=0u64;let mut b=[0u8;65536];loop{let k=f.read(&mut b)?;if k==0{break}h.update(&b[..k]);n+=k as u64;}Ok((n,h.finalize().to_hex().to_string()))}
struct Authority;
impl ScopeAuthority for Authority{
 fn permits(&self,scope:&str,session:&str,logical:Option<&str>,path:Option<&str>,intent:&str)->bool{scope==SCOPE&&matches!(session,"device-a"|"device-b"|"reader")&&logical.is_none_or(|x|x==LOGICAL)&&path.is_none_or(|x|x==PATH)&&matches!(intent,"lease"|"release"|"put"|"source"|"read")}
}
struct CandidateReader{root:PathBuf}
impl StreamingObjectStore for CandidateReader{
 fn permits(&self,b:&allow_roots::Binding,p:&str)->bool{b==&binding()&&p==PATH}
 // Weak provider never advertises native commit capability.
 fn create_immutable_file(&self,_:&ObjectRef,_:&Path)->Result<()>{anyhow::bail!("read-only candidate")}
 fn read_immutable(&self,r:&ObjectRef,out:&mut dyn Write)->Result<u64>{ensure!(safe_id(&r.id),"invalid id");let p=self.root.join(&r.id);ordinary(&p,false)?;Ok(std::io::copy(&mut File::open(p)?,out)?)}
 fn read_generation(&self,g:u64,limit:usize)->Result<Vec<u8>>{ensure!(g==1,"candidate descriptor has no generation history");let p=self.root.join("descriptor");ordinary(&p,false)?;let f=File::open(p)?;ensure!(f.metadata()?.len()<=limit as u64,"descriptor limit");let mut b=vec![];f.take(limit as u64+1).read_to_end(&mut b)?;ensure!(b.len()<=limit,"descriptor limit");Ok(b)}
 fn publish_generation(&self,_:u64,_:&[u8])->Result<()>{anyhow::bail!("not an authoritative conditional store")}
}
struct WeakPairs{root:PathBuf,stage:PathBuf,mk:KeySuite,key:RcloneCrypt}
impl WeakPairs{
 fn open(root:&Path,stage:PathBuf)->Result<Self>{let backend=root.join("weak");ordinary(&backend,true)?;fs::create_dir(&stage)?;let p=PublicParameters{scheme:1,salt:[37;32],key_version:1};Ok(Self{root:backend,stage,mk:KeySuite::new(MASTER,&p,&binding())?,key:RcloneCrypt::new(MASTER,Some("synthetic compatible salt"))?})}
 fn candidate_root(&self,id:&str)->Result<PathBuf>{ensure!(safe_id(id),"invalid coordinator allocation");let p=self.root.join(id);ordinary(&p,true)?;Ok(p)}
 fn allocate_pair(&self,r:&Request,plain:&[u8],omit_sidecar:bool)->Result<()>{
  let id=r.object.as_ref().context("no coordinator-owned candidate")?;ensure!(safe_id(id)&&r.scope==SCOPE&&r.logical==LOGICAL&&r.path==PATH&&r.intent=="put"&&r.digest==hash(plain)&&r.size==Some(plain.len() as u64),"candidate request binding mismatch");
  let dir=self.root.join(id);
  // Ordinary weak writes are restricted to a coordinator-assigned unique
  // allocation. Do not overwrite a reused candidate; external writes remain
  // outside the cooperative guarantee.
  fs::create_dir(&dir)?;
  let pair=transform::encode_rclone_pair_to_private_stage_v2("large.txt",Cursor::new(plain),expected(plain),CompressModeV2::Zstd,3,sdk_limits(),&self.stage)?;
  let mut data=tempfile::NamedTempFile::new_in(&self.stage)?;self.key.encrypt(File::open(pair.data_path())?,data.as_file_mut())?;data.as_file().sync_all()?;let(n,h)=hash_file(data.path())?;
  let data_ref=ObjectRef{wire_name:format!("{}.bin",pair.data_name),id:h,size:n};
  fs::copy(data.path(),dir.join(&data_ref.id))?;drop(data);
  let mut meta=Vec::new();self.key.encrypt(&pair.metadata[..],&mut meta)?;let meta_ref=ObjectRef{wire_name:format!("{}.bin",pair.metadata_name),id:hash(&meta),size:meta.len() as u64};
  if !omit_sidecar{fs::write(dir.join(&meta_ref.id),&meta)?;}
  let record=Record{version:1,binding:binding(),logical_path:PATH.into(),logical_name:"large.txt".into(),policy_revision:1,logical_size:plain.len() as u64,logical_digest:hash(plain),layout:Layout::CompatiblePair{actual_mode:pair.metadata_struct.mode},naming:PlainNaming::RcloneBinSuffix,content_crypt:true,key_version:Some(1),data:data_ref,sidecar:Some(meta_ref)};
  // Candidate-local authenticated descriptor, not the namespace authority.
  fs::write(dir.join("descriptor"),ManifestCodec::seal(&self.mk,&Manifest{generation:1,record})?)?;Ok(())
 }
 fn observed_sizes(&self,id:&str)->Result<(u64,u64,u64)>{let root=self.candidate_root(id)?;let reader=CandidateReader{root};let sealed=reader.read_generation(1,48*1024+1024)?;let m=ManifestCodec::open(&self.mk,&sealed,1)?;Ok((m.record.data.size,m.record.sidecar.context("missing sidecar")?.size,sealed.len() as u64))}
 fn read_candidate(&self,id:&str,digest:&str,size:u64)->Result<VerifiedObject>{
  let reader=CandidateReader{root:self.candidate_root(id)?};ensure!(!reader.conditional_publication(),"weak provider unexpectedly claims native CAS");
  let out=read_committed_stream(&reader,&binding(),PATH,1,Some(&self.key),&self.mk,limits(),&self.stage)?;
  ensure!(out.len()==size&&blake3::Hash::from_bytes(out.digest()).to_hex().as_str()==digest,"candidate digest/size mismatch");Ok(out)
 }
}
impl ProviderVerifier for WeakPairs{fn verify(&self,id:&str,digest:&str,size:u64)->Result<()>{self.read_candidate(id,digest,size).map(|_|())}}
#[test]fn weak_pair_child(){
 let Some(root)=std::env::var_os("CS_SYNTHETIC_WEAK_PAIR_ROOT")else{return};let root=PathBuf::from(root).canonicalize().unwrap();let temp=std::env::temp_dir().canonicalize().unwrap();assert_eq!(root.parent(),Some(temp.as_path()));assert!(root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("dot-cs-weak-pair-")));
 let provider=WeakPairs::open(&root,root.join(format!("child-stage-{}",std::process::id()))).unwrap();let mut coordinator=Coordinator::open(&root.join("coord.sqlite")).unwrap();let l=coordinator.acquire(SCOPE,"device-b",300,&Authority).unwrap();
 let b=bytes("winner",20*MIB+11);let request=coordinator.prepare(&l,"request-b",LOGICAL,0,"put",&hash(&b),Some(b.len() as u64),PATH,&Authority).unwrap();provider.allocate_pair(&request,&b,false).unwrap();
 let o=coordinator.complete(&request,&provider,&Authority).unwrap();assert_eq!(o.status,"committed");assert_eq!(o.revision,1);assert_eq!(coordinator.complete(&request,&provider,&Authority).unwrap(),o);
 let out=provider.read_candidate(o.object.as_ref().unwrap(),&request.digest,request.size.unwrap()).unwrap();assert_eq!(hash_file(out.path()).unwrap(),(b.len() as u64,hash(&b)));drop(out);
 println!("WEAK_PAIR_CHILD_COMMIT_PASS");
}
#[test]fn weak_provider_unique_pair_fallback_two_devices_retains_both(){
 let root=root();let db=root.join("coord.sqlite");Coordinator::initialize(&db).unwrap();let provider=WeakPairs::open(&root,root.join("parent-stage")).unwrap();let mut a=Coordinator::open(&db).unwrap();
 let stale=a.acquire(SCOPE,"device-a",300,&Authority).unwrap();let loser_bytes=bytes("offline loser",16*MIB+17);let request=a.prepare(&stale,"request-a",LOGICAL,0,"put",&hash(&loser_bytes),Some(loser_bytes.len() as u64),PATH,&Authority).unwrap();
 provider.allocate_pair(&request,&loser_bytes,false).unwrap();provider.verify(request.object.as_ref().unwrap(),&request.digest,request.size.unwrap()).unwrap();
 assert!(a.release(&stale,&Authority).unwrap());let child=Command::new(std::env::current_exe().unwrap()).args(["--exact","weak_pair_child","--nocapture"]).env("CS_SYNTHETIC_WEAK_PAIR_ROOT",&root).output().unwrap();assert!(child.status.success(),"{}",String::from_utf8_lossy(&child.stderr));assert!(String::from_utf8_lossy(&child.stdout).contains("WEAK_PAIR_CHILD_COMMIT_PASS"));
 let loser=a.complete(&request,&provider,&Authority).unwrap();assert_eq!(loser.status,"conflict");assert_eq!(loser.reason,"stale fencing token");
 let version=a.current_version(SCOPE,"reader",LOGICAL,&Authority,&provider).unwrap();let winner_bytes=bytes("winner",20*MIB+11);assert_eq!(version.revision,1);assert_eq!(version.digest,hash(&winner_bytes));assert_ne!(version.object,loser.object.as_ref().unwrap().as_str());
 let win=provider.read_candidate(&version.object,&version.digest,version.size).unwrap();let lose=provider.read_candidate(loser.object.as_ref().unwrap(),&request.digest,request.size.unwrap()).unwrap();assert_eq!(hash_file(win.path()).unwrap(),(winner_bytes.len() as u64,hash(&winner_bytes)));assert_eq!(hash_file(lose.path()).unwrap(),(loser_bytes.len() as u64,hash(&loser_bytes)));drop(win);drop(lose);
 let live=a.acquire(SCOPE,"device-b",300,&Authority).unwrap();let partial=bytes("partial",12*MIB+9);
 let r=a.prepare(&live,"request-partial",LOGICAL,1,"put",&hash(&partial),Some(partial.len() as u64),PATH,&Authority).unwrap();provider.allocate_pair(&r,&partial,true).unwrap();let denied=a.complete(&r,&provider,&Authority).unwrap();assert_eq!(denied.status,"conflict");assert_eq!(denied.reason,"candidate missing or corrupt");
 assert_eq!(a.current_version(SCOPE,"reader",LOGICAL,&Authority,&provider).unwrap(),version);
 let count=fs::read_dir(root.join("weak")).unwrap().count();assert!(a.prepare(&live,"outside",LOGICAL,1,"put",&hash(&partial),Some(partial.len() as u64),"outside.txt",&Authority).is_err());assert_eq!(fs::read_dir(root.join("weak")).unwrap().count(),count);
 let (wd,wm,wi)=provider.observed_sizes(&version.object).unwrap();let (ld,lm,li)=provider.observed_sizes(loser.object.as_ref().unwrap()).unwrap();assert!(wd>5*MIB as u64&&ld>5*MIB as u64);let max_stored=wd.max(ld).max(wm).max(lm).max(wi).max(li);let scope=hash(b"weak pair exact fixture identity");let proof=CoordinatorObservation{scope:*blake3::Hash::from_hex(&scope).unwrap().as_bytes(),independent_authority:true,unique_allocations:true,verified_complete_pair:true,exactly_one_current:true,loser_preserved:true,stale_fenced:true,unauthorized_rejected:true,max_verified_logical:winner_bytes.len() as u64,max_verified_stored:max_stored};let caps=Capabilities::measured(&scope,None,None,Some(proof));
 assert_eq!(caps.plan_transaction(&scope,&[wd,wm],wi,winner_bytes.len() as u64,5*MIB as u64,2,32*MIB as u64),TransactionPlan::CoordinatedUnique);
 assert_eq!(caps.plan_transaction(&scope,&[wd,wm],wi,winner_bytes.len() as u64+1,5*MIB as u64,2,32*MIB as u64),TransactionPlan::Refused(Refusal::NoVerifiedConditionalMethod));
 assert_eq!(caps.plan_transaction(&scope,&[max_stored+1,wm],wi,winner_bytes.len() as u64,5*MIB as u64,2,32*MIB as u64),TransactionPlan::Refused(Refusal::NoVerifiedConditionalMethod));println!("weak provider pair two-process allocation authoritative current and verified loser preserved; stored winner={wd} loser={ld}; winner={} loser={} partial rejected evidence={}",version.object,loser.object.unwrap(),root.display());
}
