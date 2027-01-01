//! Versioned, client-local selective synchronization policy.
//! Engine wiring is deliberately separate; no existing workspace is changed.
//! Only a client scope filter, never an authorization grant.
use crate::model::{valid_path,sync_dir};
use serde::{Serialize,Deserialize};
use std::{fs,io::{self,Read,Write},path::PathBuf};
#[cfg(test)] use std::{path::Path,sync::atomic::{AtomicU64,Ordering}};
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding{backend:String,instance:String,root:String}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum Scope{Include,TraverseOnly,Exclude}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="mode",content="value",rename_all="snake_case",deny_unknown_fields)]
pub enum Selection{All,Only(Vec<String>),Overrides{default_include:bool,prefix:Vec<(String,bool)>}}
#[derive(Clone,Debug,PartialEq,Eq,Serialize)]pub struct Policy{binding:Binding,revision:u64,selection:Selection}
#[derive(Clone,Debug,PartialEq,Eq)]pub enum Error{Invalid,WrongRoot,Conflict,Io(io::ErrorKind)}
impl From<io::Error> for Error{fn from(e:io::Error)->Self{if e.kind()==io::ErrorKind::AlreadyExists{Self::Conflict}else{Self::Io(e.kind())}}}
pub type Result<T>=std::result::Result<T,Error>;
fn validate_id(s:&str)->bool{!s.is_empty()&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'))}
impl Binding{pub fn new(backend:&str,instance:&str,root:&str)->Result<Self>{if ![backend,instance,root].iter().all(|s|validate_id(s)){return Err(Error::Invalid)}Ok(Self{backend:backend.into(),instance:instance.into(),root:root.into()})}}
fn normalize(p:&str)->Result<String>{
 if p.is_empty(){return Ok(String::new())}
 if !valid_path(p){return Err(Error::Invalid)}
 let folded=p.to_lowercase();
 if !valid_path(&folded){return Err(Error::Invalid)}
 Ok(folded)
}
fn covers(parent:&str,path:&str)->bool{parent.is_empty()||parent==path||path.strip_prefix(parent).is_some_and(|s|s.starts_with('/'))}
impl Selection{
 pub fn checked(self)->Result<Self>{match self{Self::All=>Ok(Self::All),Self::Only(v)=>{
  if v.len()>4096{return Err(Error::Invalid)}
  let mut roots=v.iter().map(|p|normalize(p)).collect::<Result<Vec<_>>>()?;
  if roots.iter().any(|s|s.is_empty()){return Ok(Self::All)}
  roots.sort();roots.dedup();let mut reduced:Vec<String>=vec![];
  for p in roots{if !reduced.iter().any(|r|covers(r,&p)){reduced.push(p)}}
  Ok(Self::Only(reduced))
 },Self::Overrides{default_include,prefix}=>{
  if prefix.len()>4096{return Err(Error::Invalid)}
  let mut entries=prefix.into_iter().map(|(p,v)|Ok((normalize(&p)?,v))).collect::<Result<Vec<_>>>()?;
  if entries.iter().any(|(p,_)|p.is_empty()){return Err(Error::Invalid)}
  entries.sort();let mut reduced:Vec<(String,bool)>=vec![];
  let mut seen:Option<(String,bool)>=None;
  for (p,v) in entries{
   if let Some((old,oldv))=&seen{if old==&p{if *oldv!=v{return Err(Error::Invalid)}else{continue}}}
   seen=Some((p.clone(),v));
   let inherited=reduced.iter().filter(|(a,_)|covers(a,&p)).max_by_key(|(a,_)|a.len()).map_or(default_include,|(_,v)|*v);
   if inherited!=v{reduced.push((p,v))}
  }
  Ok(Self::Overrides{default_include,prefix:reduced})
 }}}
 pub fn classify(&self,path:&str,existing_rule_excludes:bool)->Result<Scope>{
  if existing_rule_excludes{return Ok(Scope::Exclude)}
  if matches!(self,Self::All){return if path.is_empty(){Ok(Scope::Include)}else{let _=normalize(path)?;Ok(Scope::Include)};}
  let p=normalize(path)?;
  if let Self::Only(roots)=self{
   // `roots` is sorted and disjoint. Use binary search instead of O(R) linear scan.
   let idx=roots.partition_point(|r|r.as_str()<=p.as_str());
   if idx>0&&covers(&roots[idx-1],&p){Ok(Scope::Include)}
   else if idx<roots.len()&&covers(&p,&roots[idx]){Ok(Scope::TraverseOnly)}
   else{Ok(Scope::Exclude)}
  }else if let Self::Overrides{default_include,prefix}=self{
   let effective=prefix.iter().filter(|(r,_)|covers(r,&p)).max_by_key(|(r,_)|r.len()).map_or(*default_include,|(_,v)|*v);
   if effective{Ok(Scope::Include)}else if prefix.iter().any(|(r,v)|*v&&covers(&p,r)){Ok(Scope::TraverseOnly)}else{Ok(Scope::Exclude)}
  }else{Ok(Scope::Include)}
 }
}
impl Policy{
 pub fn revision(&self)->u64{self.revision}
 pub fn binding(&self)->&Binding{&self.binding}
 pub fn selection(&self)->&Selection{&self.selection}
 pub fn classify(&self,binding:&Binding,path:&str,excluded:bool)->Result<Scope>{
  if binding!=&self.binding{return Err(Error::WrongRoot)}
  self.selection.classify(path,excluded)
 }
 fn encode(&self)->Vec<u8>{
  let version=if matches!(&self.selection,Selection::Overrides{..}){"CS-SCOPE-2"}else{"CS-SCOPE-1"};
  let mut text=format!("{version}\n{}\n{}\n{}\n{}\n",self.binding.backend,self.binding.instance,self.binding.root,self.revision);
  match &self.selection{Selection::All=>text.push_str("all\n"),Selection::Only(roots)=>{text.push_str("only\n");for r in roots{text.push_str(r);text.push('\n')}},Selection::Overrides{default_include,prefix}=>{text.push_str(if *default_include{"rules:all\n"}else{"rules:none\n"});for(r,v)in prefix{text.push(if *v{'+'}else{'-'});text.push_str(r);text.push('\n')}}}
  text.into_bytes()
 }
 fn decode(raw:&[u8])->Result<Self>{
  if raw.len()>1024*1024{return Err(Error::Invalid)}
  let text=std::str::from_utf8(raw).map_err(|_|Error::Invalid)?;
  let mut lines=text.lines();let version=lines.next().ok_or(Error::Invalid)?;if version!="CS-SCOPE-1"&&version!="CS-SCOPE-2"{return Err(Error::Invalid)}
  let binding=Binding::new(lines.next().ok_or(Error::Invalid)?,lines.next().ok_or(Error::Invalid)?,lines.next().ok_or(Error::Invalid)?)?;
  let revision=lines.next().ok_or(Error::Invalid)?.parse().map_err(|_|Error::Invalid)?;
  let selection=match lines.next(){Some("all")if lines.next().is_none()=>Selection::All,Some("only")=>Selection::Only(lines.map(str::to_owned).collect()).checked()?,Some(mode@"rules:all")|Some(mode@"rules:none")=>{let prefix=lines.map(|l|{if let Some(x)=l.strip_prefix('+'){Ok((x.to_owned(),true))}else if let Some(x)=l.strip_prefix('-'){Ok((x.to_owned(),false))}else{Err(Error::Invalid)}}).collect::<Result<Vec<_>>>()?;Selection::Overrides{default_include:mode=="rules:all",prefix}.checked()?},_=>return Err(Error::Invalid)};
  let value=Self{binding,revision,selection};
  if value.encode()!=raw{return Err(Error::Invalid)}
  Ok(value)
 }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="action",content="selection",rename_all="snake_case",deny_unknown_fields)]
pub enum Proposal{Cancel,Replace(Selection)}
#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
#[serde(tag="result",content="revision",rename_all="snake_case")]
pub enum Outcome{Cancelled,Committed(u64),Unchanged(u64)}
#[cfg(test)]
static NONCE:AtomicU64=AtomicU64::new(0);
pub struct LocalPolicyStore{directory:PathBuf,binding:Binding}
impl LocalPolicyStore{
 // Directory must already be a trusted, configured local client policy directory.
 // Never use an arbitrary user scope path as the policy store directory.
 pub fn open(directory:PathBuf,binding:Binding)->Result<Self>{
  let binding=Binding::new(&binding.backend,&binding.instance,&binding.root)?;
  let store=Self{directory,binding};store.verify_directory()?;Ok(store)
 }
 fn verify_directory(&self)->Result<()>{
  let m=fs::symlink_metadata(&self.directory)?;if !m.is_dir()||m.file_type().is_symlink(){return Err(Error::Invalid)}
  #[cfg(windows)] {use std::os::windows::fs::MetadataExt;if m.file_attributes()&0x400!=0{return Err(Error::Invalid)}}
  Ok(())
 }
 fn generation_path(&self,n:u64)->PathBuf{self.directory.join(format!(".cloudsync-allowroots-{n:020}"))}
 fn ordinary_generation(m:&fs::Metadata)->Result<()> {
  if !m.is_file()||m.file_type().is_symlink()||m.len()>1024*1024{return Err(Error::Invalid)}
  #[cfg(windows)]{use std::os::windows::fs::MetadataExt;if m.file_attributes()&0x400!=0{return Err(Error::Invalid)}}
  Ok(())
 }
 fn open_generation(path:&std::path::Path)->Result<fs::File>{
  let prior=fs::symlink_metadata(path)?;Self::ordinary_generation(&prior)?;
  let mut opts=fs::OpenOptions::new();opts.read(true);
  #[cfg(windows)]{use std::os::windows::fs::OpenOptionsExt;use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ};opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).share_mode(FILE_SHARE_READ);}
  #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.custom_flags(libc::O_NOFOLLOW);}
  let f=opts.open(path)?;let opened=f.metadata()?;Self::ordinary_generation(&opened)?;
  if Self::generation_identity(&f,&opened)?!=crate::model::file_key(path,&prior){return Err(Error::Invalid)}
  Ok(f)
 }
 fn generation_identity(f:&fs::File,m:&fs::Metadata)->Result<String>{
  #[cfg(windows)]{use std::os::windows::io::AsRawHandle;use windows_sys::Win32::{Foundation::HANDLE,Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION}};let _=m;let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};if unsafe{GetFileInformationByHandle(f.as_raw_handle() as HANDLE,&mut info)}==0{return Err(Error::from(io::Error::last_os_error()))}return Ok(format!("{:x}:{:x}",info.dwVolumeSerialNumber,(u64::from(info.nFileIndexHigh)<<32)|u64::from(info.nFileIndexLow)));}
  #[cfg(unix)]{let _=f;use std::os::unix::fs::MetadataExt;return Ok(format!("{}:{}",m.dev(),m.ino()));}
  #[cfg(not(any(windows,unix)))]{let _=(f,m);Err(Error::Invalid)}
 }
 // Editor-side veto only. Never use this to bind a synchronization engine.
 #[doc(hidden)] pub fn permits_rule(directory:&std::path::Path,path:&str)->Result<bool>{
  let initial=directory.join(".cloudsync-allowroots-00000000000000000001");
  if !initial.try_exists()?{
   for entry in fs::read_dir(directory)?{
    if entry?.file_name().to_string_lossy().starts_with(".cloudsync-allowroots-"){return Err(Error::Invalid)}
   }
   return Ok(true);
  }
  let mut raw=Vec::new();
  Self::open_generation(&initial)?.take(1024*1024+1).read_to_end(&mut raw)?;
  let original=Policy::decode(&raw)?;
  let policy=Self::open(directory.to_owned(),original.binding)?.load()?;
  Ok(policy.selection.classify(path,false)?==Scope::Include)
 }
 pub fn load(&self)->Result<Policy>{
  self.verify_directory()?;
  let initial_dir=fs::symlink_metadata(&self.directory)?;let directory_id=crate::model::file_key(&self.directory,&initial_dir);if directory_id.is_empty(){return Err(Error::Invalid)}
  let mut n=0;let mut count=0u64;
  for entry in fs::read_dir(&self.directory)?{
   let entry=entry?;let name=entry.file_name();let name=name.to_str().ok_or(Error::Invalid)?;
   if let Some(s)=name.strip_prefix(".cloudsync-allowroots-"){
    if s.len()!=20||!s.bytes().all(|b|b.is_ascii_digit())||!entry.file_type()?.is_file(){return Err(Error::Invalid)}
    Self::ordinary_generation(&fs::symlink_metadata(entry.path())?)?;
    let value=s.parse::<u64>().map_err(|_|Error::Invalid)?;if value==0{return Err(Error::Invalid)}
    n=n.max(value);count=count.checked_add(1).ok_or(Error::Invalid)?;
   }
  }
  self.verify_directory()?;if crate::model::file_key(&self.directory,&fs::symlink_metadata(&self.directory)?)!=directory_id{return Err(Error::Invalid)}
  if n==0{return Ok(Policy{binding:self.binding.clone(),revision:0,selection:Selection::All})}
  // Reject malformed/missing parent instead of reconstructing a new policy.
  if n!=count{return Err(Error::Invalid)}
  let path=self.generation_path(n);let mut f=Self::open_generation(&path)?;let opened=f.metadata()?;let opened_id=Self::generation_identity(&f,&opened)?;
  let mut raw=Vec::new();(&mut f).take(1024*1024+1).read_to_end(&mut raw)?;if raw.len()>1024*1024{return Err(Error::Invalid)}
  let current=fs::symlink_metadata(&path)?;Self::ordinary_generation(&current)?;self.verify_directory()?;if crate::model::file_key(&path,&current)!=opened_id||crate::model::file_key(&self.directory,&fs::symlink_metadata(&self.directory)?)!=directory_id{return Err(Error::Invalid)}
  let p=Policy::decode(&raw)?;
  if p.binding!=self.binding{return Err(Error::WrongRoot)}
  if p.revision!=n{return Err(Error::Invalid)}
  Ok(p)
 }
 pub fn apply(&self,expected:u64,binding:&Binding,proposal:Proposal)->Result<Outcome>{
  if let Proposal::Cancel=proposal{return Ok(Outcome::Cancelled)} // no storage access
  if binding!=&self.binding{return Err(Error::WrongRoot)}
  let Proposal::Replace(selection)=proposal else{unreachable!()};
  let selection=selection.checked()?;
  let current=self.load()?;
  if current.revision!=expected{return Err(Error::Conflict)}
  if current.selection==selection{return Ok(Outcome::Unchanged(expected))}
  let revision=expected.checked_add(1).ok_or(Error::Invalid)?;
  let policy=Policy{binding:binding.clone(),revision,selection};
  let bytes=policy.encode();if bytes.len()>1024*1024{return Err(Error::Invalid)}
  self.verify_directory()?;
  let mut stage=tempfile::NamedTempFile::new_in(&self.directory)?;
  stage.write_all(&bytes)?;stage.as_file().sync_all()?;
  stage.persist_noclobber(self.generation_path(revision)).map_err(|e|Error::from(e.error))?;
  sync_dir(&self.directory).map_err(|_|Error::Io(io::ErrorKind::Other))?;
  Ok(Outcome::Committed(revision))
 }
}
#[cfg(test)]mod tests{
 use super::*;use std::process::{Command,Stdio};
 fn bind()->Binding{Binding::new("test","instance-a","authorized-root").unwrap()}
 fn fixture()->PathBuf{
  let root=std::env::temp_dir().join(format!("dot-allowroots-proof-{}-{}",std::process::id(),NONCE.fetch_add(1,Ordering::Relaxed)));
  assert!(!root.exists());fs::create_dir(&root).unwrap();root
 }
 fn inventory(dir:&Path)->Vec<(String,Vec<u8>)>{let mut v=fs::read_dir(dir).unwrap().map(|e|{let e=e.unwrap();(e.file_name().into_string().unwrap(),fs::read(e.path()).unwrap())}).collect::<Vec<_>>();v.sort();v}
 #[test]fn generation_rejects_untrusted_type_and_size(){
  let d=fixture();let bound=bind();let store=LocalPolicyStore::open(d.clone(),bound.clone()).unwrap();let path=store.generation_path(1);
  fs::create_dir(&path).unwrap();assert!(store.load().is_err());fs::remove_dir(&path).unwrap();
  fs::write(&path,vec![0u8;1024*1024+1]).unwrap();assert!(store.load().is_err());fs::remove_file(&path).unwrap();
  let target=d.join("fixture-target");fs::write(&target,b"synthetic not a policy").unwrap();
  #[cfg(windows)]{match std::os::windows::fs::symlink_file(&target,&path){Ok(())=>{assert!(store.load().is_err());assert_eq!(fs::read(&target).unwrap(),b"synthetic not a policy");fs::remove_file(&path).unwrap();println!("actual file symlink rejected");},Err(e)=>println!("actual file symlink fixture unavailable: {}",e.kind())}}
  #[cfg(unix)]{std::os::unix::fs::symlink(&target,&path).unwrap();assert!(store.load().is_err());assert_eq!(fs::read(&target).unwrap(),b"synthetic not a policy");fs::remove_file(&path).unwrap();}
  assert_eq!(store.load().unwrap().revision(),0);assert_eq!(fs::read(&target).unwrap(),b"synthetic not a policy");
 }
 #[test]fn policy_root_revision_and_cancel_zero_write(){
  let d=fixture();let b=bind();let s=LocalPolicyStore::open(d.clone(),b.clone()).unwrap();
  fs::write(d.join("exclusions.manual.txt"),b"path:Data/private\n").unwrap();
  let before=inventory(&d);
  assert_eq!(s.load().unwrap().selection,Selection::All);assert_eq!(s.load().unwrap().revision,0);
  assert_eq!(s.apply(999,&b,Proposal::Cancel),Ok(Outcome::Cancelled));assert_eq!(inventory(&d),before);
  let other=Binding::new("test","instance-b","authorized-root").unwrap();
  assert_eq!(s.apply(0,&other,Proposal::Replace(Selection::Only(vec![]))),Err(Error::WrongRoot));assert_eq!(inventory(&d),before);
  assert_eq!(s.apply(0,&b,Proposal::Replace(Selection::All)),Ok(Outcome::Unchanged(0)));assert_eq!(inventory(&d),before);
  let r=Selection::Only(vec!["Data/Project".into(),"DATA/PROJECT/sub".into(),"Data/Other".into()]);
  assert_eq!(s.apply(0,&b,Proposal::Replace(r)),Ok(Outcome::Committed(1)));
  let p=s.load().unwrap();assert_eq!(p.classify(&b,"Data",false),Ok(Scope::TraverseOnly));
  assert_eq!(p.classify(&b,"Data/Project/a",false),Ok(Scope::Include));
  assert_eq!(p.classify(&b,"Data/Project2",false),Ok(Scope::Exclude));
  assert_eq!(p.classify(&b,"Data/Project/a",true),Ok(Scope::Exclude));
  assert_eq!(p.classify(&other,"Data/Project",false),Err(Error::WrongRoot));
  assert_eq!(s.apply(0,&b,Proposal::Replace(Selection::All)),Err(Error::Conflict));
  assert_eq!(s.apply(1,&b,Proposal::Replace(Selection::Only(vec![]))),Ok(Outcome::Committed(2)));
  assert_eq!(s.load().unwrap().classify(&b,"Data/Project",false),Ok(Scope::Exclude));
  assert_eq!(fs::read(d.join("exclusions.manual.txt")).unwrap(),b"path:Data/private\n");
 }
 #[test]fn race_worker(){
  let Ok(d)=std::env::var("CS_ALLOWROOTS_SYNTHETIC")else{return};
  let b=bind();let s=LocalPolicyStore::open(PathBuf::from(d),b.clone()).unwrap();
  let mode=std::env::var("CS_ALLOWROOTS_MODE").unwrap();
  if mode=="reader"{let p=s.load().unwrap();assert_eq!(p.revision,1);assert!(p.selection==Selection::Only(vec!["alpha".into()])||p.selection==Selection::Only(vec!["beta".into()]));println!("READ_OK");return}
  match s.apply(0,&b,Proposal::Replace(Selection::Only(vec![mode]))){Ok(Outcome::Committed(1))=>println!("WIN"),Err(Error::Conflict)=>println!("CONFLICT"),x=>panic!("{x:?}")}
 }
 #[test]fn two_processes_revision_conflict_and_new_reader(){
  let d=fixture();let exe=std::env::current_exe().unwrap();
  let run=|m:&str|Command::new(&exe).args(["--exact","allow_roots::tests::race_worker","--nocapture"]).env("CS_ALLOWROOTS_SYNTHETIC",&d).env("CS_ALLOWROOTS_MODE",m).stdout(Stdio::piped()).spawn().unwrap();
  let (a,b)=(run("alpha"),run("beta"));let out=[a.wait_with_output().unwrap(),b.wait_with_output().unwrap()];assert!(out.iter().all(|v|v.status.success()));
  assert_eq!(out.iter().filter(|v|String::from_utf8_lossy(&v.stdout).contains("WIN")).count(),1);
  assert_eq!(out.iter().filter(|v|String::from_utf8_lossy(&v.stdout).contains("CONFLICT")).count(),1);
  let reader=run("reader").wait_with_output().unwrap();assert!(reader.status.success()&&String::from_utf8_lossy(&reader.stdout).contains("READ_OK"));
  println!("two competing processes plus independent reader, evidence={}",d.display());
 }
 #[test]fn lazy_override_preserves_unseen_siblings_and_legacy_format(){
  let b=bind();let d=fixture();let st=LocalPolicyStore::open(d.clone(),b.clone()).unwrap();
  let old=Selection::Only(vec!["docs".into()]);
  assert_eq!(st.apply(0,&b,Proposal::Replace(old.clone())),Ok(Outcome::Committed(1)));
  assert_eq!(st.load().unwrap().selection,old);
  let next=Selection::Overrides{default_include:true,prefix:vec![("Docs/private".into(),false),("docs/private/keep".into(),true),("docs/private/keep/sub".into(),true)]};
  assert_eq!(st.apply(1,&b,Proposal::Replace(next)),Ok(Outcome::Committed(2)));
  let p=st.load().unwrap();
  assert_eq!(p.classify(&b,"docs/private",false),Ok(Scope::TraverseOnly));
  assert_eq!(p.classify(&b,"docs/private/secret.txt",false),Ok(Scope::Exclude));
  assert_eq!(p.classify(&b,"docs/private/keep",false),Ok(Scope::Include));
  assert_eq!(p.classify(&b,"docs/private/keep/file",true),Ok(Scope::Exclude));
  for n in ["docs/public","docs/unloaded_sibling","unseen_at_root","docs/private2"]{assert_eq!(p.classify(&b,n,false),Ok(Scope::Include));}
  let conflict=Selection::Overrides{default_include:false,prefix:vec![("X".into(),true),("x".into(),false)]};
  let before=inventory(&d);assert_eq!(st.apply(2,&b,Proposal::Replace(conflict)),Err(Error::Invalid));assert_eq!(inventory(&d),before);
  assert_eq!(st.apply(2,&b,Proposal::Cancel),Ok(Outcome::Cancelled));assert_eq!(inventory(&d),before);
 }
 #[test]fn wire_schema_and_real_fixture(){
  let b=bind();let d=fixture();let st=LocalPolicyStore::open(d.clone(),b.clone()).unwrap();
  let proposal:Proposal=serde_json::from_str(r#"{"action":"replace","selection":{"mode":"overrides","value":{"default_include":true,"prefix":[["data/private",false]]}}}"#).unwrap();
  assert_eq!(st.apply(0,&b,proposal),Ok(Outcome::Committed(1)));
  let policy=st.load().unwrap();let wire=serde_json::to_value(&policy).unwrap();
  assert_eq!(wire["revision"],1);
  assert_eq!(wire["selection"]["mode"],"overrides");
  let f=fixture();let local=f.join("local");let remote=f.join("remote");
  for root in [&local,&remote]{fs::create_dir_all(root.join("data/private")).unwrap();fs::create_dir_all(root.join("data/public")).unwrap();}
  fs::write(local.join("data/private/keep.txt"),b"local old").unwrap();fs::write(remote.join("data/private/keep.txt"),b"remote old").unwrap();
  fs::write(local.join("data/public/update.txt"),b"new bytes").unwrap();fs::write(remote.join("data/public/update.txt"),b"old bytes").unwrap();
  for p in ["data/private/keep.txt","data/public/update.txt"]{if policy.classify(&b,p,false)==Ok(Scope::Include){fs::copy(local.join(p),remote.join(p)).unwrap();}}
  assert_eq!(fs::read(remote.join("data/private/keep.txt")).unwrap(),b"remote old");
  assert_eq!(fs::read(local.join("data/private/keep.txt")).unwrap(),b"local old");
  assert_eq!(fs::read(remote.join("data/public/update.txt")).unwrap(),b"new bytes");
  assert!(serde_json::from_str::<Binding>(r#"{"backend":"x","instance":"y","root":"z","unknown":1}"#).is_err());
  println!("physical policy fixture (no real sync engine): {}",f.display());
 }
 #[test]fn rejects_bad_paths_and_oversized_and_preserves_separate_rules(){
  for p in ["../x","a/../x","/abs","C:/file","x//y","a\\b","a\0","foo.","bar ",".cloudsync-work/x"]{assert_eq!(Selection::Only(vec![p.into()]).checked(),Err(Error::Invalid));}
  assert_eq!(Selection::Only(vec!["".into()]).checked(),Ok(Selection::All));
  let b=bind();let d=fixture();let s=LocalPolicyStore::open(d.clone(),b.clone()).unwrap();
  let black=Selection::Only((0..4097).map(|i|format!("folder-{i}")).collect());
  let before=inventory(&d);assert_eq!(s.apply(0,&b,Proposal::Replace(black)),Err(Error::Invalid));assert_eq!(inventory(&d),before);
 }
}
