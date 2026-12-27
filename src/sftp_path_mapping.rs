//! Validated lexical SFTP/SSH root configuration. This is not remote
//! identity evidence and is intentionally not connected to any shell,
//! file operation, or storage offload. Future use must verify both roots.
use anyhow::{ensure,Result};
use std::collections::BTreeMap;
const VISIBLE:&str="sftp_mapping_root";
const HOST:&str="ssh_mapping_root";
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct LexicalMapping{
 selected:Vec<String>,visible:Vec<String>,host:Vec<String>,
}
fn segments(text:&str,absolute:bool)->Result<Vec<String>>{
 ensure!(text.starts_with('/')==absolute&&!text.contains(['\\',':'])&&!text.chars().any(char::is_control),"invalid SFTP mapping path");
 if absolute&&text=="/"{return Ok(Vec::new())}
 let body=if absolute{text.strip_prefix('/').unwrap()}else{text};
 let body=if absolute{body.strip_suffix('/').unwrap_or(body)}else{body};
 let parts:Vec<_>=body.split('/').collect();
 ensure!(!parts.is_empty()&&parts.iter().all(|p|!p.is_empty()&&*p!="."&&*p!=".."),"invalid SFTP mapping path");
 Ok(parts.into_iter().map(str::to_owned).collect())
}
impl LexicalMapping{
 pub(crate) fn from_options(backend:&str,options:&BTreeMap<String,String>,credentials:&BTreeMap<String,String>)->Result<Option<Self>>{
  ensure!(!credentials.contains_key(VISIBLE)&&!credentials.contains_key(HOST),"SFTP mapping roots must be explicit path options");
  let(v,h)=(options.get(VISIBLE),options.get(HOST));
  let(v,h)=match(v,h){
   (None,None)=>return Ok(None),
   (Some(v),Some(h))=>(v,h),
   _=>anyhow::bail!("Configure both SFTP and SSH mapping roots or leave both empty"),
  };
  ensure!(backend=="sftp","SFTP mapping roots are only valid for SFTP");
  ensure!(!credentials.contains_key("root"),"SFTP mapping requires an explicit selected remote root");
  let selected=segments(options.get("root").ok_or_else(||anyhow::anyhow!("SFTP mapping requires an explicit selected remote root"))?,true)?;
  let visible=segments(v,true)?;let host=segments(h,true)?;
  ensure!(selected.starts_with(&visible),"SFTP selected folder is outside the configured mapping root");
  Ok(Some(Self{selected,visible,host}))
 }
 // This returns a lexical path only; callers pair it with live SFTP
 // canonicalization/metadata checks before trusting dual-namespace scope.
 pub(crate) fn visible_root(&self)->String{if self.visible.is_empty(){"/".into()}else{format!("/{}",self.visible.join("/"))}}
 pub(crate) fn host_root(&self)->String{if self.host.is_empty(){"/".into()}else{format!("/{}",self.host.join("/"))}}
 pub(crate) fn selected_root(&self)->String{if self.selected.is_empty(){"/".into()}else{format!("/{}",self.selected.join("/"))}}
 pub(crate) fn mapped_root(&self)->Result<String>{self.lexical_absolute(&self.selected_root())}
 pub(crate) fn lexical_absolute(&self,path:&str)->Result<String>{
  let file=segments(path,true)?;
  ensure!(file.starts_with(&self.selected),"SFTP path is outside the selected mapped root");
  let rest=file.strip_prefix(self.visible.as_slice()).ok_or_else(||anyhow::anyhow!("SFTP path is outside the configured mapping root"))?;
  let mut result=self.host.clone();result.extend_from_slice(rest);
  Ok(format!("/{}",result.join("/")))
 }
 pub(crate) fn lexical_relative(&self,path:&str)->Result<String>{
  let mut file=self.selected.clone();file.extend(segments(path,false)?);
  self.lexical_absolute(&format!("/{}",file.join("/")))
 }
}
#[cfg(test)] mod tests{
 use super::*;
 fn cfg(root:&str,v:&str,h:&str)->BTreeMap<String,String>{BTreeMap::from([("root".into(),root.into()),(VISIBLE.into(),v.into()),(HOST.into(),h.into())])}
 #[test]fn sftp_mapping_legacy_absent_and_exact_unicode_paths(){
  assert!(LexicalMapping::from_options("sftp",&BTreeMap::new(),&BTreeMap::new()).unwrap().is_none());
  let m=LexicalMapping::from_options("sftp",&cfg("/documents/课题","/documents/","/volume1/share/"),&BTreeMap::new()).unwrap().unwrap();
  assert_eq!(m.lexical_relative("实验/数据.txt").unwrap(),"/volume1/share/课题/实验/数据.txt");
  assert_eq!(m.lexical_absolute("/documents/课题/实验/数据.txt").unwrap(),"/volume1/share/课题/实验/数据.txt");
 }
 #[test]fn sftp_mapping_invalid_partial_non_sftp_and_env_rejected(){
  let mut a=cfg("/docs","/docs","/volume/docs");a.remove(HOST);
  assert!(LexicalMapping::from_options("sftp",&a,&BTreeMap::new()).is_err());
  let b=cfg("/docs","/docs","/volume/docs");
  assert!(LexicalMapping::from_options("ftp",&b,&BTreeMap::new()).is_err());
  assert!(LexicalMapping::from_options("sftp",&b,&BTreeMap::from([(VISIBLE.into(),"UNREAD_FIXTURE".into())])).is_err());
  assert!(LexicalMapping::from_options("sftp",&b,&BTreeMap::from([("root".into(),"UNREAD_FIXTURE".into())])).is_err());
 }
 #[test]fn sftp_mapping_rejects_ambiguous_and_outside_selected_paths(){
  let empty=BTreeMap::new();
  for (r,v,h) in [("/docs-other","/docs","/vol"),("/docs","docs","/vol"),("/docs","/docs","/vol/../x"),("/docs","/docs//","/vol"),("/docs","/docs","C:/vol"),("/docs","/docs","/vol//x")]{
   assert!(LexicalMapping::from_options("sftp",&cfg(r,v,h),&empty).is_err());
  }
  let m=LexicalMapping::from_options("sftp",&cfg("/docs/selected","/docs","/vol"),&empty).unwrap().unwrap();
  for p in ["../file","/absolute","a//b","a/./b","a\\b","a:b","a\0b",""]{assert!(m.lexical_relative(p).is_err());}
  for p in ["/docs/other/file","/docs/selected-other/file","/docs/selected/../other","/outside/file","docs/selected/a"]{assert!(m.lexical_absolute(p).is_err());}
 }
}
