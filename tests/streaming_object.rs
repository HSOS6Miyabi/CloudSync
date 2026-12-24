use cloudsync::{allow_roots,logical_object,repository_key_codec,streaming_object};
use anyhow::{ensure,Context,Result};
use logical_object::{Manifest,ManifestCodec,ObjectRef,PlainNaming,StreamMode,Record,Layout};
use repository_key_codec::{KeySuite,PublicParameters};
use streaming_object::*;
use std::{fs::{self,File},io::{Read,Write,Cursor},path::{Path,PathBuf},process::{Command,Stdio}};
use wps365_sdk::transform::{ExpectedLogical,RcloneCrypt,Transform,TransformConfig,CompressMode};
const MIB:usize=1024*1024;
const MASTER:&str="synthetic shared user key only";
const LOGICAL:&str="course/large.txt";
fn binding()->allow_roots::Binding{allow_roots::Binding::new("local","synthetic-instance","synthetic-root").unwrap()}
fn keys()->(KeySuite,RcloneCrypt){let p=PublicParameters{scheme:1,salt:[31;32],key_version:1};(KeySuite::new(MASTER,&p,&binding()).unwrap(),RcloneCrypt::new(MASTER,Some("synthetic compatible crypt salt")).unwrap())}
fn limits()->Limits{Limits{max_logical:128*MIB as u64,max_stored:132*MIB as u64,max_metadata:256*1024}}
fn plain(label:&str,n:usize)->Vec<u8>{format!("synthetic device fixture {label}\r\n").as_bytes().iter().cycle().copied().take(n).collect()}
fn expected(b:&[u8])->ExpectedLogical{ExpectedLogical{len:b.len() as u64,blake3:*blake3::hash(b).as_bytes()}}
fn hash_path(p:&Path)->Result<(u64,String)>{let mut f=File::open(p)?;let mut h=blake3::Hasher::new();let mut n=0u64;let mut b=[0u8;65536];loop{let k=f.read(&mut b)?;if k==0{break}h.update(&b[..k]);n+=k as u64;}Ok((n,h.finalize().to_hex().to_string()))}
fn root(label:&str)->PathBuf{let mut r=[0u8;8];getrandom::fill(&mut r).unwrap();let p=std::env::temp_dir().join(format!("dot-cs-stream-object-{}-{:016x}-{label}",std::process::id(),u64::from_le_bytes(r)));fs::create_dir(&p).unwrap();fs::create_dir(p.join("stage")).unwrap();p}
fn ordinary(p:&Path,dir:bool)->Result<()>{let m=fs::symlink_metadata(p)?;ensure!(if dir{m.is_dir()}else{m.is_file()},"unexpected local fixture entry");ensure!(!m.file_type().is_symlink(),"symlink rejected");#[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"reparse rejected");}Ok(())}
#[derive(Clone,Copy,PartialEq,Eq)]enum Fault{None,SidecarCreate,CorruptRead,TruncateRead,OverlongRead,CommitResponseLost,NoCapability,Denied}
struct Local{root:PathBuf,fault:Fault}
impl Local{
 fn init(root:&Path){fs::create_dir(root).unwrap();fs::create_dir(root.join("objects")).unwrap();fs::create_dir(root.join("generations")).unwrap();}
 fn open(root:PathBuf,fault:Fault)->Result<Self>{ordinary(&root,true)?;let root=root.canonicalize()?;ordinary(&root.join("objects"),true)?;ordinary(&root.join("generations"),true)?;Ok(Self{root,fault})}
 fn object(&self,r:&ObjectRef)->Result<PathBuf>{ensure!(r.id.len()==64&&r.id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()),"bad object ID");Ok(self.root.join("objects").join(&r.id))}
 fn gen(&self,n:u64)->PathBuf{self.root.join("generations").join(format!("{n:020}"))}
 fn latest(&self)->Result<u64>{let mut max=0u64;let mut count=0;for entry in fs::read_dir(self.root.join("generations"))?{let e=entry?;let n=e.file_name().into_string().map_err(|_|anyhow::anyhow!("bad generation name"))?;if n.len()!=20{continue}ordinary(&e.path(),false)?;max=max.max(n.parse()?);count+=1;}ensure!(max==count,"generation gap");Ok(max)}
 fn object_count(&self)->usize{fs::read_dir(self.root.join("objects")).unwrap().filter_map(|e|e.ok()).filter(|e|e.file_name().to_string_lossy().len()==64).count()}
 fn put_file(&self,r:&ObjectRef,source:&Path)->Result<()>{let target=self.object(r)?;ensure!(hash_path(source)?==(r.size,r.id.clone()),"source object changed");let mut stage=tempfile::NamedTempFile::new_in(target.parent().unwrap())?;let n=std::io::copy(&mut File::open(source)?,&mut stage)?;ensure!(n==r.size,"copy changed");stage.as_file().sync_all()?;ensure!(hash_path(stage.path())?==(r.size,r.id.clone()),"stage changed");match fs::hard_link(stage.path(),&target){Ok(())=>{},Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{},Err(e)=>return Err(e.into())};ordinary(&target,false)?;ensure!(hash_path(&target)?==(r.size,r.id.clone()),"immutable collision");Ok(())}
}
impl StreamingObjectStore for Local{
 fn permits(&self,b:&allow_roots::Binding,p:&str)->bool{self.fault!=Fault::Denied&&b==&binding()&&p==LOGICAL}
 fn conditional_publication(&self)->bool{self.fault!=Fault::NoCapability}
 fn create_immutable_file(&self,r:&ObjectRef,source:&Path)->Result<()>{if self.fault==Fault::SidecarCreate&&r.wire_name.contains(".json"){anyhow::bail!("synthetic sidecar create failure")}self.put_file(r,source)}
 fn read_immutable(&self,r:&ObjectRef,out:&mut dyn Write)->Result<u64>{
  let p=self.object(r)?;ordinary(&p,false)?;let mut f=File::open(p)?;let mut b=[0u8;65536];let mut n=0u64;
  loop{let k=f.read(&mut b)?;if k==0{break}let mut end=k;if self.fault==Fault::CorruptRead&&n==0{b[0]^=1;}if self.fault==Fault::TruncateRead&&n+k as u64==r.size{end-=1;}out.write_all(&b[..end])?;n+=end as u64;}
  if self.fault==Fault::OverlongRead{out.write_all(&[0])?;n+=1;}
  Ok(n)
 }
 fn read_generation(&self,n:u64,limit:usize)->Result<Vec<u8>>{let p=self.gen(n);ordinary(&p,false)?;let file=File::open(p)?;ensure!(file.metadata()?.len()<=limit as u64,"manifest limit");let mut out=Vec::new();file.take(limit as u64+1).read_to_end(&mut out)?;ensure!(out.len()<=limit,"manifest limit");Ok(out)}
 fn publish_generation(&self,expected:u64,sealed:&[u8])->Result<()>{ensure!(self.conditional_publication()&&self.latest()?==expected,"generation conflict");let target=self.gen(expected.checked_add(1).context("generation overflow")?);let mut stage=tempfile::NamedTempFile::new_in(target.parent().unwrap())?;stage.write_all(sealed)?;stage.as_file().sync_all()?;fs::hard_link(stage.path(),target)?;if self.fault==Fault::CommitResponseLost{anyhow::bail!("synthetic committed response loss")};Ok(())}
}
fn check_output(out:&VerifiedObject,bytes:&[u8]){let e=expected(bytes);assert_eq!(out.len(),e.len);assert_eq!(out.digest(),e.blake3);assert_eq!(hash_path(out.path()).unwrap(),(e.len,blake3::hash(bytes).to_hex().to_string()));}
fn prepared(bytes:&[u8],mode:StreamMode,encrypted:bool,key:&RcloneCrypt,dir:&Path)->Result<PreparedStream>{prepare_stream(binding(),LOGICAL,Cursor::new(bytes),expected(bytes),mode,if encrypted{PlainNaming::RcloneBinSuffix}else{PlainNaming::RcloneNoSuffix},encrypted,if encrypted{Some(key)}else{None},encrypted.then_some(1),1,limits(),dir)}
#[test]fn stream_device_worker(){
 let Some(path)=std::env::var_os("CS_SYNTHETIC_STREAM_ROOT")else{return};let root=PathBuf::from(path).canonicalize().unwrap();let tmp=std::env::temp_dir().canonicalize().unwrap();assert_eq!(root.parent(),Some(tmp.as_path()));assert!(root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("dot-cs-stream-object-")));
 let mode=std::env::var("CS_SYNTHETIC_STREAM_MODE").unwrap();let (mk,key)=keys();let store=Local::open(root.join("remote"),Fault::None).unwrap();let stage=root.join(format!("worker-{}",std::process::id()));fs::create_dir(&stage).unwrap();
 if mode=="reader"{let bytes=plain("first",32*MIB+3);let out=read_committed_stream(&store,&binding(),LOGICAL,1,Some(&key),&mk,limits(),&stage).unwrap();check_output(&out,&bytes);drop(out);assert_eq!(fs::read_dir(&stage).unwrap().count(),0);println!("SECOND_DEVICE_READ_PASS");}
 else{let label=mode;let bytes=plain(&label,12*MIB+19);let p=prepared(&bytes,StreamMode::Zstd,true,&key,&stage).unwrap();let result=publish_stream(&store,&p,0,Some(&key),&mk,limits(),&stage);println!("RACE_RESULT={}",if result.is_ok(){"commit"}else{"conflict"});drop(p);}
}
#[test]fn physical_large_pair_two_devices_legacy_and_history(){
 let root=root("lifecycle");Local::init(&root.join("remote"));let store=Local::open(root.join("remote"),Fault::None).unwrap();let stage=root.join("stage");let(mk,key)=keys();
 let source=plain("first",32*MIB+3);let p=prepared(&source,StreamMode::Zstd,true,&key,&stage).unwrap();assert!(p.record().sidecar.is_some());assert!(p.record().data.wire_name.ends_with(".zst.bin"));let m1=publish_stream(&store,&p,0,Some(&key),&mk,limits(),&stage).unwrap();drop(p);assert_eq!(m1.generation,1);
 let child=Command::new(std::env::current_exe().unwrap()).args(["--exact","stream_device_worker","--nocapture"]).env("CS_SYNTHETIC_STREAM_ROOT",&root).env("CS_SYNTHETIC_STREAM_MODE","reader").output().unwrap();assert!(child.status.success(),"{}",String::from_utf8_lossy(&child.stderr));assert!(String::from_utf8_lossy(&child.stdout).contains("SECOND_DEVICE_READ_PASS"));
 let next=plain("updated",16*MIB+5);let p=prepared(&next,StreamMode::Raw,false,&key,&stage).unwrap();let m2=publish_stream(&store,&p,1,None,&mk,limits(),&stage).unwrap();assert_eq!(m2.generation,2);drop(p);
 let out=read_committed_stream(&store,&binding(),LOGICAL,2,None,&mk,limits(),&stage).unwrap();check_output(&out,&next);drop(out);
 let old=read_committed_stream(&store,&binding(),LOGICAL,1,Some(&key),&mk,limits(),&stage).unwrap();check_output(&old,&source);drop(old);
 // Explicit legacy descriptor, never guessed from the extension.
 let legacy=plain("legacy",12*MIB+7);let path=root.join("legacy.fixture");let tx=Transform::new(TransformConfig{encrypt:false,compress:CompressMode::Gzip,crypt_password:String::new(),crypt_password2:None,gzip_level:6}).unwrap();tx.encode_reader(Cursor::new(&legacy),File::create(&path).unwrap()).unwrap();let(n,h)=hash_path(&path).unwrap();
 let reference=ObjectRef{wire_name:"large.txt".into(),id:h,size:n};store.create_immutable_file(&reference,&path).unwrap();
 let record=Record{version:1,binding:binding(),logical_path:LOGICAL.into(),logical_name:"large.txt".into(),policy_revision:1,logical_size:legacy.len() as u64,logical_digest:blake3::hash(&legacy).to_hex().to_string(),layout:Layout::LegacySingle{mode:StreamMode::Gzip},naming:PlainNaming::LegacyOriginal,content_crypt:false,key_version:None,data:reference,sidecar:None};
 let manifest=Manifest{generation:3,record};store.publish_generation(2,&ManifestCodec::seal(&mk,&manifest).unwrap()).unwrap();
 let out=read_committed_stream(&store,&binding(),LOGICAL,3,None,&mk,limits(),&stage).unwrap();check_output(&out,&legacy);drop(out);
 assert!(read_committed_stream(&store,&binding(),"course/other.txt",1,Some(&key),&mk,limits(),&stage).is_err());assert!(read_committed_stream(&store,&binding(),LOGICAL,1,None,&mk,limits(),&stage).is_err());assert_eq!(fs::read_dir(&stage).unwrap().count(),0);
 println!("actual Local two devices, conditional versions, legacy large read evidence={}",root.display());
}
#[test]fn missing_capability_and_partial_or_corrupt_provider_never_publish(){
 let root=root("failure");Local::init(&root.join("remote"));let stage=root.join("stage");let(mk,key)=keys();let bytes=plain("failure",12*MIB+13);let p=prepared(&bytes,StreamMode::Gzip,true,&key,&stage).unwrap();
 let normal=Local::open(root.join("remote"),Fault::None).unwrap();
 for fault in [Fault::NoCapability,Fault::Denied]{let store=Local::open(root.join("remote"),fault).unwrap();assert!(publish_stream(&store,&p,0,Some(&key),&mk,limits(),&stage).is_err());assert_eq!(normal.object_count(),0);}
 assert!(publish_stream(&normal,&p,0,None,&mk,limits(),&stage).is_err());assert_eq!(normal.object_count(),0);
 for fault in [Fault::SidecarCreate,Fault::CorruptRead,Fault::TruncateRead,Fault::OverlongRead]{let store=Local::open(root.join("remote"),fault).unwrap();assert!(publish_stream(&store,&p,0,Some(&key),&mk,limits(),&stage).is_err());assert_eq!(normal.latest().unwrap(),0);}
 let lost=Local::open(root.join("remote"),Fault::CommitResponseLost).unwrap();let m=publish_stream(&lost,&p,0,Some(&key),&mk,limits(),&stage).unwrap();assert_eq!(m.generation,1);let retry=publish_stream(&normal,&p,0,Some(&key),&mk,limits(),&stage).unwrap();assert_eq!(retry,m);assert_eq!(normal.latest().unwrap(),1);let differing=plain("different",12*MIB+13);let q=prepared(&differing,StreamMode::Gzip,true,&key,&stage).unwrap();assert!(publish_stream(&normal,&q,0,Some(&key),&mk,limits(),&stage).is_err());assert_eq!(normal.latest().unwrap(),1);drop(q);drop(p);
 assert_eq!(fs::read_dir(&stage).unwrap().count(),0);println!("actual fault/authorization/capability refusal evidence={}",root.display());
}
#[test]fn two_real_writers_one_conditional_manifest_and_independent_read(){
 let root=root("race");Local::init(&root.join("remote"));let stage=root.join("stage");let spawn=|label:&str|Command::new(std::env::current_exe().unwrap()).args(["--exact","stream_device_worker","--nocapture"]).env("CS_SYNTHETIC_STREAM_ROOT",&root).env("CS_SYNTHETIC_STREAM_MODE",label).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
 let a=spawn("alpha");let b=spawn("beta");let a=a.wait_with_output().unwrap();let b=b.wait_with_output().unwrap();assert!(a.status.success()&&b.status.success());let a=String::from_utf8_lossy(&a.stdout);let b=String::from_utf8_lossy(&b.stdout);assert!(a.contains("RACE_RESULT=commit")^b.contains("RACE_RESULT=commit"));assert!(a.contains("RACE_RESULT=conflict")^b.contains("RACE_RESULT=conflict"));
 let winner=if a.contains("RACE_RESULT=commit"){"alpha"}else{"beta"};let store=Local::open(root.join("remote"),Fault::None).unwrap();assert_eq!(store.latest().unwrap(),1);
 let(mk,key)=keys();let out=read_committed_stream(&store,&binding(),LOGICAL,1,Some(&key),&mk,limits(),&stage).unwrap();check_output(&out,&plain(winner,12*MIB+19));drop(out);
 println!("actual two writer processes one immutable committed manifest winner={winner} evidence={}",root.display());
}



// Detached tests append to real tests/streaming_object.rs; use the existing
// ordinary synthetic Local fixture and actual authenticated KeySuite, not a
// fabricated product policy or live data. PendingRoute is a proposed outbox
// format tested here only, not a claim IndexDb has adopted it.
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingRouteFixture{
 binding:allow_roots::Binding,path:String,proposal:String,expected_generation:u64,
 policy_revision:u64,policy_digest:String,logical_size:u64,logical_digest:String,
 mode:StreamMode,naming:PlainNaming,encrypted:bool,key_version:Option<u32>,
}
impl PendingRouteFixture{
 fn matches_record(&self,r:&Record)->bool{
  let layout=match (&self.mode,&r.layout){
   (StreamMode::Raw,Layout::CompatibleSingle)=>r.sidecar.is_none(),
   (StreamMode::Gzip,Layout::CompatiblePair{actual_mode})=>matches!(*actual_mode,0|2)&&r.sidecar.is_some(),
   (StreamMode::Zstd,Layout::CompatiblePair{actual_mode})=>matches!(*actual_mode,0|4)&&r.sidecar.is_some(),
   _=>false,
  };
  layout&&r.binding==self.binding&&r.logical_path==self.path&&
  self.path.rsplit('/').next()==Some(r.logical_name.as_str())&&
  r.policy_revision==self.policy_revision&&r.logical_digest==self.logical_digest&&
  r.logical_size==self.logical_size&&r.naming==self.naming&&
  r.content_crypt==self.encrypted&&r.key_version==self.key_version
 }
}
#[derive(serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposedUploadFixture{
 path:String,proposal:String,expected:u64,logical_digest:String,
 // Optional ONLY for recognizing old rows; missing cannot authorize a dynamic route.
 #[serde(default)] route:Option<PendingRouteFixture>,
}
#[test]
fn authenticated_manifest_versions_survive_policy_toggle_without_old_object_rewrite(){
 use cloudsync::processor_policy::{Policy,Effective,Compression,LocalProcessorPolicyStore};
 let root=root("policy-version");Local::init(&root.join("remote"));let stage=root.join("stage");
 let policy_dir=root.join("policy");fs::create_dir(&policy_dir).unwrap();
 let legacy=Effective{content_crypt:true,compress:Compression::Gzip,..Effective::default()};
 let policies=LocalProcessorPolicyStore::open(policy_dir.clone(),binding(),legacy).unwrap();
 let p0=policies.load().unwrap();assert_eq!(p0.revision(),0);
 let selected=p0.resolve(&binding(),LOGICAL,true,true).unwrap();assert!(selected.content_crypt);
 assert_eq!(selected.compress,Compression::Gzip);
 let(mk,key)=keys();let old=plain("version-one-encrypted",131103);let new=plain("version-two-plain",150017);
 let store=Local::open(root.join("remote"),Fault::None).unwrap();
 let p=prepare_stream(binding(),LOGICAL,Cursor::new(&old),expected(&old),StreamMode::Gzip,
  PlainNaming::RcloneBinSuffix,true,Some(&key),Some(1),p0.revision()+1,limits(),&stage).unwrap();
 let m1=publish_stream(&store,&p,0,Some(&key),&mk,limits(),&stage).unwrap();drop(p);
 assert_eq!(m1.record.policy_revision,1);assert_eq!(m1.record.key_version,Some(1));
 assert_eq!(m1.record.logical_name,"large.txt");assert_eq!(m1.record.naming,PlainNaming::RcloneBinSuffix);
 let before_data=hash_path(&store.object(&m1.record.data).unwrap()).unwrap();
 let side=m1.record.sidecar.as_ref().unwrap();let before_side=hash_path(&store.object(side).unwrap()).unwrap();
 let before_generation=fs::read(store.gen(1)).unwrap();
 let p1=Policy::new(binding(),Effective::default(),vec![]).unwrap();
 let p1=policies.apply(0,Some(p1),true).unwrap().unwrap();assert_eq!(p1.revision(),1);
 drop(policies);let policies=LocalProcessorPolicyStore::open(policy_dir,binding(),legacy).unwrap();
 let loaded=policies.load().unwrap();assert_eq!(loaded,p1);
 assert!(!loaded.resolve(&binding(),LOGICAL,true,false).unwrap().content_crypt);
 // Saving policy has no object/pointer publication and must not remove data.
 assert_eq!(store.latest().unwrap(),1);assert_eq!(fs::read(store.gen(1)).unwrap(),before_generation);
 assert_eq!(hash_path(&store.object(&m1.record.data).unwrap()).unwrap(),before_data);
 assert_eq!(hash_path(&store.object(side).unwrap()).unwrap(),before_side);
 let p=prepare_stream(binding(),LOGICAL,Cursor::new(&new),expected(&new),StreamMode::Raw,
  PlainNaming::RcloneNoSuffix,false,None,None,loaded.revision()+1,limits(),&stage).unwrap();
 let m2=publish_stream(&store,&p,1,None,&mk,limits(),&stage).unwrap();drop(p);
 assert_eq!(m2.record.policy_revision,2);assert_eq!(m2.record.key_version,None);
 assert_eq!(m2.record.logical_name,m1.record.logical_name);
 let reopened=Local::open(root.join("remote"),Fault::None).unwrap();
 let old_read=read_committed_stream(&reopened,&binding(),LOGICAL,1,Some(&key),&mk,limits(),&stage).unwrap();check_output(&old_read,&old);drop(old_read);
 let new_read=read_committed_stream(&reopened,&binding(),LOGICAL,2,None,&mk,limits(),&stage).unwrap();check_output(&new_read,&new);drop(new_read);
 assert!(read_committed_stream(&reopened,&binding(),LOGICAL,1,None,&mk,limits(),&stage).is_err());
 let wrong=RcloneCrypt::new("public synthetic wrong key",Some("public synthetic wrong salt")).unwrap();
 assert!(read_committed_stream(&reopened,&binding(),LOGICAL,1,Some(&wrong),&mk,limits(),&stage).is_err());
 assert_eq!(reopened.latest().unwrap(),2);
 assert_eq!(fs::read(reopened.gen(1)).unwrap(),before_generation);
 assert_eq!(hash_path(&reopened.object(&m1.record.data).unwrap()).unwrap(),before_data);
 assert_eq!(hash_path(&reopened.object(side).unwrap()).unwrap(),before_side);
 assert_eq!(fs::read_dir(&stage).unwrap().count(),0);
}
#[test]
fn frozen_outbox_route_exact_contract_and_legacy_unknown_hold(){
 use cloudsync::processor_policy::{Policy,Effective,Compression,LocalProcessorPolicyStore};
 let root=root("outbox-policy");Local::init(&root.join("remote"));let stage=root.join("stage");
 let policy_dir=root.join("policy");fs::create_dir(&policy_dir).unwrap();
 let legacy=Effective{content_crypt:true,compress:Compression::Zstd,..Effective::default()};
 let policies=LocalProcessorPolicyStore::open(policy_dir,binding(),legacy).unwrap();
 let p0=policies.load().unwrap();let effective=p0.resolve(&binding(),LOGICAL,true,true).unwrap();assert!(effective.content_crypt);
 let bytes=plain("queued",131103);let(mk,key)=keys();let store=Local::open(root.join("remote"),Fault::None).unwrap();
 let plan=PendingRouteFixture{binding:binding(),path:LOGICAL.into(),proposal:"synthetic-proposal".into(),expected_generation:0,
  policy_revision:p0.revision()+1,policy_digest:blake3::hash(&serde_json::to_vec(&p0).unwrap()).to_hex().to_string(),
  logical_size:bytes.len() as u64,logical_digest:blake3::hash(&bytes).to_hex().to_string(),mode:StreamMode::Zstd,
  naming:PlainNaming::RcloneBinSuffix,encrypted:true,key_version:Some(1)};
 let dbpath=root.join("fixture-outbox.db");
 {let db=rusqlite::Connection::open(&dbpath).unwrap();db.execute_batch("CREATE TABLE upload_outbox(k TEXT PRIMARY KEY,body TEXT NOT NULL,status TEXT NOT NULL);").unwrap();
 let row=ProposedUploadFixture{path:LOGICAL.into(),proposal:plan.proposal.clone(),expected:0,logical_digest:plan.logical_digest.clone(),route:Some(plan.clone())};
 db.execute("INSERT INTO upload_outbox VALUES(?1,?2,'pending')",rusqlite::params!["one",serde_json::to_string(&row).unwrap()]).unwrap();
 let old=ProposedUploadFixture{path:LOGICAL.into(),proposal:"old-unknown".into(),expected:0,logical_digest:plan.logical_digest.clone(),route:None};
 db.execute("INSERT INTO upload_outbox VALUES(?1,?2,'pending')",rusqlite::params!["old",serde_json::to_string(&old).unwrap()]).unwrap();}
 let prepared=prepare_stream(binding(),LOGICAL,Cursor::new(&bytes),expected(&bytes),plan.mode,plan.naming,plan.encrypted,Some(&key),plan.key_version,plan.policy_revision,limits(),&stage).unwrap();
 assert!(plan.matches_record(prepared.record()));
 let mut mismatch=prepared.record().clone();mismatch.policy_revision+=1;assert!(!plan.matches_record(&mismatch));
 let mut mismatch=prepared.record().clone();mismatch.key_version=Some(2);assert!(!plan.matches_record(&mismatch));
 let mut mismatch=prepared.record().clone();mismatch.naming=PlainNaming::RcloneNoSuffix;assert!(!plan.matches_record(&mismatch));
 let mut mismatch=prepared.record().clone();mismatch.logical_path="course/other.txt".into();assert!(!plan.matches_record(&mismatch));
 let raw_plan=serde_json::to_string(&plan).unwrap();
 let p1=policies.apply(0,Some(Policy::new(binding(),Effective::default(),vec![]).unwrap()),true).unwrap().unwrap();
 assert_eq!(p1.revision(),1);
 let db=rusqlite::Connection::open(&dbpath).unwrap();let saved:String=db.query_row("SELECT body FROM upload_outbox WHERE k='one'",[],|r|r.get(0)).unwrap();
 let row:ProposedUploadFixture=serde_json::from_str(&saved).unwrap();assert_eq!(serde_json::to_string(row.route.as_ref().unwrap()).unwrap(),raw_plan);
 assert_ne!(row.route.as_ref().unwrap().policy_revision,p1.revision()+1);
 let old:String=db.query_row("SELECT body FROM upload_outbox WHERE k='old'",[],|r|r.get(0)).unwrap();
 assert!(serde_json::from_str::<ProposedUploadFixture>(&old).unwrap().route.is_none());
 // The independent fixture explicitly HOLDS both stale and unknown rows:
 // never invoke publish_stream after the edit; retained outbox + stage are evidence.
 assert_eq!(store.latest().unwrap(),0);
 assert_eq!(db.query_row::<i64,_,_>("SELECT count(*) FROM upload_outbox",[],|r|r.get(0)).unwrap(),2);
 assert!(plan.matches_record(prepared.record()));
 drop(prepared);assert_eq!(fs::read_dir(&stage).unwrap().count(),0);
 // Production recover_catalog_candidate must enforce this exact recipe before
 // promoting a proposal. This test does not call that currently unguarded path.
}

#[test]
fn encrypted_no_crypt_suffix_raw_gzip_zstd_recorded_names_and_history(){
 use wps365_sdk::transform::{decompress_rclone_parts,RcloneObjectMetadata};
 let root=root("crypt-no-suffix");Local::init(&root.join("remote"));let store=Local::open(root.join("remote"),Fault::None).unwrap();let stage=root.join("stage");let (mk,key)=keys();
 // 131089 little-endian bytes, URL-safe Base64 without padding, independently
 // fixed as EQACAAAAAAA. Compression still has its own storage naming scheme.
 let cases=[(StreamMode::Raw,"raw","large.txt",None),(StreamMode::Gzip,"gzip","large.txt.EQACAAAAAAA.gz",Some(2u8)),(StreamMode::Zstd,"zstd","large.txt.EQACAAAAAAA.zst",Some(4u8))];
 let mut prior=Vec::new();
 for (i,(mode,label,wire_name,actual)) in cases.into_iter().enumerate(){
  let generation=(i+1) as u64;let source=plain(label,131089);
  let p=prepare_stream(binding(),LOGICAL,Cursor::new(&source),expected(&source),mode,PlainNaming::RcloneNoSuffix,true,Some(&key),Some(1),generation,limits(),&stage).unwrap();
  assert_eq!(p.record().logical_name,"large.txt");assert_eq!(p.record().data.wire_name,wire_name);
  let committed=publish_stream(&store,&p,generation-1,Some(&key),&mk,limits(),&stage).unwrap();drop(p);
  let record=&committed.record;
  assert_eq!(record.naming,PlainNaming::RcloneNoSuffix);assert!(record.content_crypt);assert_eq!(record.key_version,Some(1));
  let data_path=store.object(&record.data).unwrap();let stored=fs::read(&data_path).unwrap();assert_ne!(stored,source);
  let mut decrypted=Vec::new();key.decrypt(&stored[..],&mut decrypted).unwrap();
  match actual{
   None=>{assert!(matches!(&record.layout,Layout::CompatibleSingle));assert!(record.sidecar.is_none());assert_eq!(decrypted,source);}
   Some(actual)=>{
    assert!(matches!(&record.layout,Layout::CompatiblePair{actual_mode} if *actual_mode==actual));
    let side=record.sidecar.as_ref().unwrap();assert_eq!(side.wire_name,"large.txt.json");
    let side_wire=fs::read(store.object(side).unwrap()).unwrap();
    let mut meta=Vec::new();key.decrypt(&side_wire[..],&mut meta).unwrap();
    let parsed:RcloneObjectMetadata=serde_json::from_slice(&meta).unwrap();assert_eq!(parsed.mode,actual);assert_eq!(parsed.size,131089);
    assert_eq!(decompress_rclone_parts(wire_name,&decrypted,&meta).unwrap(),source);
   }
  }
  let mut refs=vec![record.data.clone()];if let Some(side)=&record.sidecar{refs.push(side.clone());}
  let objects:Vec<_>=refs.into_iter().map(|obj|{let path=store.object(&obj).unwrap();let bytes=fs::read(&path).unwrap();(path,bytes)}).collect();
  prior.push((generation,source,fs::read(store.gen(generation)).unwrap(),objects));
 }
 let reopen=Local::open(root.join("remote"),Fault::None).unwrap();assert_eq!(reopen.latest().unwrap(),3);
 for (generation,source,sealed,objects) in prior{
  let out=read_committed_stream(&reopen,&binding(),LOGICAL,generation,Some(&key),&mk,limits(),&stage).unwrap();check_output(&out,&source);drop(out);
  assert!(read_committed_stream(&reopen,&binding(),LOGICAL,generation,None,&mk,limits(),&stage).is_err());
  assert_eq!(fs::read(reopen.gen(generation)).unwrap(),sealed);
  for (path,bytes) in objects{assert_eq!(fs::read(path).unwrap(),bytes);}
 }
 assert_eq!(fs::read_dir(&stage).unwrap().count(),0);
 // Local authenticated record/codec only: not a real rclone/OpenList mount,
 // WPS original-name format, or a Managed production policy activation.
}
