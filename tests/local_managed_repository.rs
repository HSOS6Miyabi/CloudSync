use cloudsync::{allow_roots,repository_key_codec,streaming_object,local_managed_repository as catalog_repo,logical_object::{PlainNaming,StreamMode}};
use anyhow::Result;
use repository_key_codec::{KeySuite,PublicParameters};
use streaming_object::*;
use std::{fs::{self,File},io::{Read,Cursor},path::{Path,PathBuf},process::{Command,Stdio}};
use wps365_sdk::transform::{ExpectedLogical,RcloneCrypt};
const MIB:usize=1024*1024;
const MASTER:&str="synthetic shared user key only";
fn binding()->allow_roots::Binding{allow_roots::Binding::new("local","synthetic-instance","synthetic-root").unwrap()}
fn keys()->(KeySuite,RcloneCrypt){let p=PublicParameters{scheme:1,salt:[31;32],key_version:1};(KeySuite::new(MASTER,&p,&binding()).unwrap(),RcloneCrypt::new(MASTER,Some("synthetic compatible crypt salt")).unwrap())}
fn limits()->Limits{Limits{max_logical:128*MIB as u64,max_stored:132*MIB as u64,max_metadata:256*1024}}
fn plain(label:&str,n:usize)->Vec<u8>{format!("synthetic device fixture {label}\r\n").as_bytes().iter().cycle().copied().take(n).collect()}
fn expected(b:&[u8])->ExpectedLogical{ExpectedLogical{len:b.len() as u64,blake3:*blake3::hash(b).as_bytes()}}
fn hash_path(p:&Path)->Result<(u64,String)>{let mut f=File::open(p)?;let mut h=blake3::Hasher::new();let mut n=0u64;let mut b=[0u8;65536];loop{let k=f.read(&mut b)?;if k==0{break}h.update(&b[..k]);n+=k as u64;}Ok((n,h.finalize().to_hex().to_string()))}
fn root(label:&str)->PathBuf{let mut r=[0u8;8];getrandom::fill(&mut r).unwrap();let p=std::env::temp_dir().join(format!("dot-cs-managed-catalog-{}-{:016x}-{label}",std::process::id(),u64::from_le_bytes(r)));fs::create_dir(&p).unwrap();fs::create_dir(p.join("stage")).unwrap();p}
fn check_output(out:&VerifiedObject,bytes:&[u8]){let e=expected(bytes);assert_eq!(out.len(),e.len);assert_eq!(out.digest(),e.blake3);assert_eq!(hash_path(out.path()).unwrap(),(e.len,blake3::hash(bytes).to_hex().to_string()));}


use catalog_repo::{Authority,LocalManagedRepository,CatalogKey,PutOutcome};
const F0:&str="course/large.txt";const F1:&str="renamed/large.txt";
fn hashid(s:&str)->String{blake3::hash(s.as_bytes()).to_hex().to_string()}
fn rid()->String{hashid("synthetic catalog repository")}
fn lid()->String{hashid("synthetic stable file")}
fn proposal(s:&str)->String{hashid(&format!("proposal {s}"))}
struct G{path:PathBuf,history:std::cell::Cell<bool>,allow_old:std::cell::Cell<bool>,catalog:std::cell::Cell<bool>}
impl Authority for G{
 fn root(&self,b:&allow_roots::Binding,r:&str,p:&Path)->bool{b==&binding()&&r==rid()&&p==self.path}
 fn local_atomic(&self,p:&Path)->bool{p==self.path}
 fn catalog(&self,b:&allow_roots::Binding)->bool{b==&binding()&&self.catalog.get()}
 fn object(&self,b:&allow_roots::Binding,id:&str,p:&str)->bool{b==&binding()&&id==lid()&&(p==F1||p==F0&&self.allow_old.get()||p=="other/large.txt")}
 fn history(&self,b:&allow_roots::Binding,id:&str,p:&str)->bool{self.history.get()&&b==&binding()&&id==lid()&&(p==F0||p==F1||p=="other/large.txt")}
}
fn g(r:&Path)->G{G{path:r.canonicalize().unwrap().join("managed"),history:std::cell::Cell::new(true),allow_old:std::cell::Cell::new(true),catalog:std::cell::Cell::new(true)}}
fn ck()->CatalogKey{CatalogKey::new(MASTER,&PublicParameters{scheme:1,salt:[31;32],key_version:1},&binding(),&rid()).unwrap()}
fn prep_path(b:&[u8],path:&str,key:&RcloneCrypt,stage:&Path)->PreparedStream{
 prepare_stream(binding(),path,Cursor::new(b),expected(b),StreamMode::Zstd,PlainNaming::RcloneBinSuffix,true,Some(key),Some(1),1,limits(),stage).unwrap()
}
#[test]fn catalog_worker(){
 let Some(r)=std::env::var_os("CS_PRIVATE_CATALOG_ROOT")else{return};let r=PathBuf::from(r).canonicalize().unwrap();let tmp=std::env::temp_dir().canonicalize().unwrap();assert_eq!(r.parent(),Some(tmp.as_path()));assert!(r.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("dot-cs-managed-catalog-")));let mode=std::env::var("CS_PRIVATE_CATALOG_MODE").unwrap();
 let g=g(&r);let store=LocalManagedRepository::open(&g.path,binding(),&rid(),&g).unwrap();let(mk,key)=keys();let ckey=ck();let stage=r.join(format!("device-{}",std::process::id()));fs::create_dir(&stage).unwrap();
 if mode=="read-renamed"{g.allow_old.set(false);let v=store.read_current(&lid(),F1,Some(&key),&mk,&ckey,limits(),&stage).unwrap();check_output(&v,&plain("first",12*MIB+5));assert!(store.read_current(&lid(),F0,Some(&key),&mk,&ckey,limits(),&stage).is_err());println!("CATALOG_RESTART_RENAME_PASS");return}
 if mode=="rename"||mode=="delete"{let expected=std::env::var("CS_PRIVATE_CATALOG_GEN").unwrap().parse().unwrap();let res=if mode=="rename"{store.rename_catalog(expected,"renamed","other",&ckey)}else{store.delete_catalog(expected,"renamed",&ckey)};println!("CATALOG_MUTATION:{mode}:{}",if res.is_ok(){"commit"}else{"conflict"});return}
 let bytes=plain(&mode,9*MIB+7);let p=prep_path(&bytes,F1,&key,&stage);let o=store.put_catalog(2,&lid(),F1,&proposal(&mode),&p,Some(&key),&mk,&ckey,limits(),&stage).unwrap();println!("CATALOG_PUT:{mode}:{}",if matches!(o,PutOutcome::Committed{..}){"commit"}else{"conflict"});
}
fn spawncat(r:&Path,m:&str,n:u64)->std::process::Child{Command::new(std::env::current_exe().unwrap()).args(["--exact","catalog_worker","--nocapture"]).env("CS_PRIVATE_CATALOG_ROOT",r).env("CS_PRIVATE_CATALOG_MODE",m).env("CS_PRIVATE_CATALOG_GEN",n.to_string()).stdout(Stdio::piped()).spawn().unwrap()}
fn output(c:std::process::Child)->String{let o=c.wait_with_output().unwrap();assert!(o.status.success(),"{}",String::from_utf8_lossy(&o.stderr));String::from_utf8_lossy(&o.stdout).into_owned()}
fn inventory(dir:&Path)->Vec<(String,u64,String)>{let mut out=vec![];for e in fs::read_dir(dir).unwrap(){let e=e.unwrap();if e.path().is_dir(){out.extend(inventory(&e.path()));}else{let(n,h)=hash_path(&e.path()).unwrap();out.push((e.path().to_string_lossy().into_owned(),n,h));}}out.sort();out}
#[test]fn catalog_two_device_rename_delete_conflict_and_history(){
 let r=root("catalog-real");let g=g(&r);let store=LocalManagedRepository::initialize(&g.path,binding(),&rid(),&g).unwrap();let(mk,key)=keys();let ckey=ck();let stage=r.join("stage");let first=plain("first",12*MIB+5);
 let p=prep_path(&first,F0,&key,&stage);assert!(matches!(store.put_catalog(0,&lid(),F0,&proposal("first"),&p,Some(&key),&mk,&ckey,limits(),&stage).unwrap(),PutOutcome::Committed{catalog_generation:1,..}));drop(p);
 let before=inventory(&g.path.join("logical"));assert_eq!(store.rename_catalog(1,"course","renamed",&ckey).unwrap().path(&lid()),Some(F1));assert_eq!(inventory(&g.path.join("logical")),before);
 assert!(output(spawncat(&r,"read-renamed",0)).contains("CATALOG_RESTART_RENAME_PASS"));
 g.allow_old.set(false);let v=store.read_current(&lid(),F1,Some(&key),&mk,&ckey,limits(),&stage).unwrap();check_output(&v,&first);drop(v);g.history.set(false);assert!(store.read_history(1,&lid(),Some(&key),&mk,&ckey,limits(),&stage).is_err());g.history.set(true);
 let a=spawncat(&r,"A",0);let b=spawncat(&r,"B",0);let(a,b)=(output(a),output(b));let winner=if a.contains("CATALOG_PUT:A:commit"){assert!(b.contains("CATALOG_PUT:B:conflict"));"A"}else{assert!(a.contains("CATALOG_PUT:A:conflict")&&b.contains("CATALOG_PUT:B:commit"));"B"};
 assert_eq!(store.catalog_latest(&ckey).unwrap(),3);for name in ["A","B"]{let out=store.read_proposal(&proposal(name),Some(&key),&mk,&ckey,limits(),&stage).unwrap();check_output(&out,&plain(name,9*MIB+7));}
 let v=store.read_current(&lid(),F1,Some(&key),&mk,&ckey,limits(),&stage).unwrap();check_output(&v,&plain(winner,9*MIB+7));drop(v);let before=inventory(&g.path.join("logical"));
 let a=spawncat(&r,"rename",3);let b=spawncat(&r,"delete",3);let(a,b)=(output(a),output(b));let renamed=a.contains("CATALOG_MUTATION:rename:commit");assert!(if renamed{b.contains("CATALOG_MUTATION:delete:conflict")}else{a.contains("CATALOG_MUTATION:rename:conflict")&&b.contains("CATALOG_MUTATION:delete:commit")});
 assert_eq!(store.catalog_latest(&ckey).unwrap(),4);if renamed{assert_eq!(store.read_catalog(4,&ckey).unwrap().path(&lid()),Some("other/large.txt"));store.delete_catalog(4,"other",&ckey).unwrap();}
 let latest=store.catalog_latest(&ckey).unwrap();assert!(store.read_catalog(latest,&ckey).unwrap().deleted(&lid()));assert_eq!(inventory(&g.path.join("logical")),before);
 assert!(store.read_current(&lid(),F1,Some(&key),&mk,&ckey,limits(),&stage).is_err());for n in [1,2,3]{let v=store.read_history(n,&lid(),Some(&key),&mk,&ckey,limits(),&stage).unwrap();let prior=plain(winner,9*MIB+7);check_output(&v,if n<3{&first}else{&prior});}
 let stale=prep_path(&plain("stale",3*MIB),F1,&key,&stage);assert!(matches!(store.put_catalog(2,&lid(),F1,&proposal("stale"),&stale,Some(&key),&mk,&ckey,limits(),&stage).unwrap(),PutOutcome::ConflictRetained{..}));assert!(store.read_catalog(latest,&ckey).unwrap().deleted(&lid()));assert!(store.put_catalog(latest,&lid(),F1,&proposal("resurrect"),&stale,Some(&key),&mk,&ckey,limits(),&stage).is_err());
 let reopen=LocalManagedRepository::open(&g.path,binding(),&rid(),&g).unwrap();assert!(reopen.read_catalog(latest,&ckey).unwrap().deleted(&lid()));
 g.catalog.set(false);assert!(reopen.catalog_latest(&ckey).is_err());println!("CATALOG_REAL winner={winner} renamed={renamed} latest={latest} root={}",r.display());
}

#[test]fn catalog_authenticated_context_and_wrong_key_real_guards(){
 let r=root("catalog-auth-guards");let g=g(&r);let store=LocalManagedRepository::initialize(&g.path,binding(),&rid(),&g).unwrap();let(mk,key)=keys();let ckey=ck();let stage=r.join("stage");
 let first=plain("synthetic guards",MIB+17);let p=prep_path(&first,F0,&key,&stage);assert!(matches!(store.put_catalog(0,&lid(),F0,&proposal("guard"),&p,Some(&key),&mk,&ckey,limits(),&stage).unwrap(),PutOutcome::Committed{..}));
 let before=inventory(&g.path.join("logical"));assert!(store.rename_catalog(1,"course","COURSE/sub",&ckey).is_err());assert_eq!(store.catalog_latest(&ckey).unwrap(),1);
 let wrong=CatalogKey::new("different synthetic key",&PublicParameters{scheme:1,salt:[31;32],key_version:1},&binding(),&rid()).unwrap();assert!(store.read_catalog(1,&wrong).is_err());
 let generation=g.path.join("catalog-generations").join("generation-00000000000000000001");let same=g.path.join("catalog-generations").join("generation-00000000000000000002");
 fs::copy(&generation,&same).unwrap();assert!(store.read_catalog(2,&ckey).is_err());let mut forged=fs::read(&generation).unwrap();let i=forged.len()-1;forged[i]^=3;
 fs::write(&same,forged).unwrap();assert!(store.read_catalog(2,&ckey).is_err());assert!(store.read_catalog(1,&ckey).is_ok());assert_eq!(inventory(&g.path.join("logical")),before);
 println!("CATALOG_CONTEXT_GUARDS root={}",r.display());
}
#[test]fn managed_adapter_atomic_and_pack_history(){
 use cloudsync::immutable_pack::{PackStore,Domain,Format,Placement,PackBuilder,GroupMode,prepare_scoped,append_generation,delete_entry,read_committed_record,Manifest,DEFAULT_DATA_TARGET};
 struct PackGrant{path:PathBuf,cap:bool,allow:std::cell::Cell<bool>}
 impl Authority for PackGrant{
  fn root(&self,b:&allow_roots::Binding,r:&str,p:&Path)->bool{self.allow.get()&&b==&binding()&&r==rid()&&p==self.path}
  fn local_atomic(&self,p:&Path)->bool{self.cap&&p==self.path}
  fn all_packs(&self,b:&allow_roots::Binding)->bool{self.allow.get()&&b==&binding()}
  fn object(&self,b:&allow_roots::Binding,id:&str,p:&str)->bool{self.allow.get()&&b==&binding()&&id==lid()&&p==F0}
 }
 let r=root("adapter-pack");let path=r.canonicalize().unwrap().join("managed");let deny=PackGrant{path:path.clone(),cap:false,allow:std::cell::Cell::new(true)};
 assert!(LocalManagedRepository::initialize(&path,binding(),&rid(),&deny).is_err());assert!(!path.exists());
 let grant=PackGrant{path:path.clone(),cap:true,allow:std::cell::Cell::new(true)};let repo=LocalManagedRepository::initialize(&path,binding(),&rid(),&grant).unwrap();
 assert!(LocalManagedRepository::initialize(&path,binding(),&rid(),&grant).is_err());assert!(repo.logical(&lid(),F1,true,1024).is_err());let obj=repo.logical(&lid(),F0,true,1024).unwrap();
 let moved=path.join("logical").join(lid()).join("objects");let prior=moved.with_file_name("objects-prior");fs::rename(&moved,&prior).unwrap();fs::create_dir(&moved).unwrap();assert!(!obj.conditional_publication());
 let stage=r.join("stage");let (mk,_)=keys();let b=repository_key_codec::pack_binding(&binding()).unwrap();let source=hashid("version");let dir=hashid("directory");let placement=Placement{parent_id:hashid("parent"),temperature:1};let plain=b"synthetic packed payload";
 let e=prepare_scoped(lid(),source,1,1,b.clone(),dir,placement,Domain::Data,Format::Zstd,true,Some(1),plain,&mk).unwrap();let(packs,entries)=PackBuilder::new(stage.clone(),DEFAULT_DATA_TARGET).unwrap().build(Domain::Data,&[e],GroupMode::Directory,&mk).unwrap();
 let old=Manifest{generation:0,binding_id:b.clone(),entries:Default::default(),packs:Default::default(),tombstones:Default::default()};let m=append_generation(&repo,&old,&packs,entries,&mk).unwrap();assert_eq!(read_committed_record(&repo,&b,1,&lid(),Domain::Data,&mk).unwrap(),plain);
 let m2=delete_entry(&repo,&m,&lid(),Domain::Data,1,&mk).unwrap();assert_eq!(m2.generation,2);assert!(read_committed_record(&repo,&b,2,&lid(),Domain::Data,&mk).is_err());assert_eq!(read_committed_record(&repo,&b,1,&lid(),Domain::Data,&mk).unwrap(),plain);
 grant.allow.set(false);assert!(repo.latest_pack().is_err());assert!(!repo.verified_range_and_conditional_commit());println!("MANAGED_ADAPTER_PACK root={}",r.display());
}

struct DirGrant{path:PathBuf,dir_allow:std::cell::Cell<bool>}
impl Authority for DirGrant{
 fn root(&self,b:&allow_roots::Binding,r:&str,p:&Path)->bool{b==&binding()&&r==rid()&&p==self.path}
 fn local_atomic(&self,p:&Path)->bool{p==self.path}
 fn catalog(&self,b:&allow_roots::Binding)->bool{b==&binding()}
 fn object(&self,b:&allow_roots::Binding,id:&str,p:&str)->bool{b==&binding()&&id==lid()&&(p==F0||p==F1)}
 fn history(&self,b:&allow_roots::Binding,id:&str,p:&str)->bool{b==&binding()&&id==lid()&&(p==F0||p==F1)}
 fn directory(&self,b:&allow_roots::Binding,id:&str,p:&str)->bool{
  self.dir_allow.get()&&b==&binding()&&(id==hashid("empty parent")||id==hashid("empty child")||id==hashid("course dir")||id==hashid("bad dir"))
  &&["empty","empty/nested","renamed-empty","renamed-empty/nested","course","renamed","course/large.txt","course/large.txt/child"].contains(&p)
 }
}
fn dg(r:&Path)->DirGrant{DirGrant{path:r.canonicalize().unwrap().join("managed"),dir_allow:std::cell::Cell::new(true)}}
#[test]fn directory_worker(){
 let Some(p)=std::env::var_os("CS_PRIVATE_EMPTY_DIR_ROOT")else{return};let r=PathBuf::from(p).canonicalize().unwrap();
 assert_eq!(r.parent(),Some(std::env::temp_dir().canonicalize().unwrap().as_path()));assert!(r.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("dot-cs-managed-catalog-")));
 let g=dg(&r);let store=LocalManagedRepository::open(&g.path,binding(),&rid(),&g).unwrap();let key=ck();let mode=std::env::var("CS_PRIVATE_EMPTY_DIR_MODE").unwrap();
 let expected=std::env::var("CS_PRIVATE_EMPTY_DIR_GEN").unwrap().parse().unwrap();
 if mode=="read"{let c=store.read_catalog(expected,&key).unwrap();assert_eq!(c.directory_path(&hashid("empty parent")),Some("empty"));assert_eq!(c.directory_path(&hashid("empty child")),Some("empty/nested"));println!("DIRECTORY_RESTART_EMPTY_PASS");return}
 let result=if mode=="rename"{store.rename_catalog(expected,"empty","renamed-empty",&key)}else{store.delete_catalog(expected,"empty",&key)};
 println!("DIRECTORY_RACE:{mode}:{}",if result.is_ok(){"commit"}else{"conflict"});
}
fn spawndir(r:&Path,mode:&str,expected:u64)->std::process::Child{Command::new(std::env::current_exe().unwrap()).args(["--exact","directory_worker","--nocapture"]).env("CS_PRIVATE_EMPTY_DIR_ROOT",r).env("CS_PRIVATE_EMPTY_DIR_MODE",mode).env("CS_PRIVATE_EMPTY_DIR_GEN",expected.to_string()).stdout(Stdio::piped()).spawn().unwrap()}
#[test]fn directory_empty_and_file_subtree_atomic_history(){
 let r=root("explicit-directories");let g=dg(&r);let store=LocalManagedRepository::initialize(&g.path,binding(),&rid(),&g).unwrap();let(mk,key)=keys();let ck=ck();let stage=r.join("stage");
 let bytes=plain("directory source",2*MIB+19);let p=prep_path(&bytes,F0,&key,&stage);assert!(matches!(store.put_catalog(0,&lid(),F0,&proposal("initial"),&p,Some(&key),&mk,&ck,limits(),&stage).unwrap(),PutOutcome::Committed{..}));
 assert_eq!(store.read_catalog(1,&ck).unwrap().format(),1);let physical=inventory(&g.path.join("logical"));
 let catalog_file=|n:u64|g.path.join("catalog-generations").join(format!("generation-{n:020}"));
 let sealed_v1=fs::read(catalog_file(1)).unwrap();
 assert!(store.create_directory(1,&hashid("bad dir"),"course/large.txt",&ck).is_err());assert!(store.create_directory(1,&hashid("bad dir"),"course/large.txt/child",&ck).is_err());assert_eq!(store.catalog_latest(&ck).unwrap(),1);
 g.dir_allow.set(false);assert!(store.create_directory(1,&hashid("empty parent"),"empty",&ck).is_err());g.dir_allow.set(true);
 let two=store.create_directory(1,&hashid("empty parent"),"empty",&ck).unwrap();assert_eq!(two.format(),2);
 let sealed_v2=fs::read(catalog_file(2)).unwrap();
 let three=store.create_directory(2,&hashid("empty child"),"empty/nested",&ck).unwrap();assert_eq!(three.directory_path(&hashid("empty child")),Some("empty/nested"));assert_eq!(three.format(),2);
 assert!(output(spawndir(&r,"read",3)).contains("DIRECTORY_RESTART_EMPTY_PASS"));
 let a=spawndir(&r,"rename",3);let b=spawndir(&r,"delete",3);let(a,b)=(output(a),output(b));let renamed=a.contains("DIRECTORY_RACE:rename:commit");assert!(if renamed{b.contains("DIRECTORY_RACE:delete:conflict")}else{a.contains("DIRECTORY_RACE:rename:conflict")&&b.contains("DIRECTORY_RACE:delete:commit")});
 let mut gnum=4;if renamed{let current=store.read_catalog(gnum,&ck).unwrap();assert_eq!(current.directory_path(&hashid("empty parent")),Some("renamed-empty"));assert_eq!(current.directory_path(&hashid("empty child")),Some("renamed-empty/nested"));store.delete_catalog(gnum,"renamed-empty",&ck).unwrap();gnum+=1;}
 let current=store.read_catalog(gnum,&ck).unwrap();assert!(current.directory_deleted(&hashid("empty parent"))&&current.directory_deleted(&hashid("empty child")));assert_eq!(store.read_catalog(3,&ck).unwrap().directory_path(&hashid("empty child")),Some("empty/nested"));
 let replay=store.create_directory(1,&hashid("empty parent"),"empty",&ck).unwrap();assert_eq!(replay.generation(),2);assert!(store.read_catalog(gnum,&ck).unwrap().directory_deleted(&hashid("empty parent")));assert!(store.create_directory(gnum,&hashid("empty parent"),"empty",&ck).is_err());assert_eq!(store.catalog_latest(&ck).unwrap(),gnum);assert_eq!(inventory(&g.path.join("logical")),physical);
 store.create_directory(gnum,&hashid("course dir"),"course",&ck).unwrap();gnum+=1;let m=store.rename_catalog(gnum,"course","renamed",&ck).unwrap();gnum+=1;assert_eq!(m.directory_path(&hashid("course dir")),Some("renamed"));assert_eq!(m.path(&lid()),Some(F1));assert_eq!(inventory(&g.path.join("logical")),physical);
 let v=store.read_current(&lid(),F1,Some(&key),&mk,&ck,limits(),&stage).unwrap();check_output(&v,&bytes);drop(v);
 let d=store.delete_catalog(gnum,"renamed",&ck).unwrap();gnum+=1;assert!(d.deleted(&lid())&&d.directory_deleted(&hashid("course dir")));assert_eq!(inventory(&g.path.join("logical")),physical);
 let again=LocalManagedRepository::open(&g.path,binding(),&rid(),&g).unwrap();assert!(again.read_catalog(gnum,&ck).unwrap().directory_deleted(&hashid("course dir")));assert_eq!(again.read_catalog(1,&ck).unwrap().format(),1);
 assert_eq!(fs::read(catalog_file(1)).unwrap(),sealed_v1);assert_eq!(fs::read(catalog_file(2)).unwrap(),sealed_v2);
 for generation in 2..=gnum{assert_eq!(again.read_catalog(generation,&ck).unwrap().format(),2,"directory catalog format at {}",generation);}
 let old=again.read_history(1,&lid(),Some(&key),&mk,&ck,limits(),&stage).unwrap();check_output(&old,&bytes);println!("DIRECTORY_REAL renamed={renamed} latest={gnum} root={}",r.display());
}

struct RevokingDirGrant{path:PathBuf,calls:std::cell::Cell<u32>}
impl Authority for RevokingDirGrant{
 fn root(&self,b:&allow_roots::Binding,r:&str,p:&Path)->bool{b==&binding()&&r==rid()&&p==self.path}
 fn local_atomic(&self,p:&Path)->bool{p==self.path}
 fn catalog(&self,b:&allow_roots::Binding)->bool{b==&binding()}
 fn directory(&self,b:&allow_roots::Binding,id:&str,p:&str)->bool{let n=self.calls.get()+1;self.calls.set(n);n<=2&&b==&binding()&&id==hashid("empty parent")&&p=="empty"}
}
#[test]fn directory_authority_rechecked_before_visibility(){
 let r=root("directory-revoke");let g=RevokingDirGrant{path:r.canonicalize().unwrap().join("managed"),calls:std::cell::Cell::new(0)};
 let store=LocalManagedRepository::initialize(&g.path,binding(),&rid(),&g).unwrap();let ck=ck();
 assert!(store.create_directory(0,&hashid("empty parent"),"empty",&ck).is_err());assert!(g.calls.get()>=3);
 assert_eq!(store.catalog_latest(&ck).unwrap(),0);assert!(store.read_catalog(0,&ck).unwrap().directory_path(&hashid("empty parent")).is_none());println!("DIRECTORY_REVOKE_REAL root={}",r.display());
}
