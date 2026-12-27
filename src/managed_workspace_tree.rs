//! Read-only workspace/catalog name inventory, separate from the catalog-only
//! selection tree and saved draft. This is a comparison observation, not a grant.
use std::collections::BTreeMap;
use anyhow::{ensure,Result};
use serde::{Deserialize,Serialize};
use crate::{allow_roots::{Selection,Scope},local_managed_repository::{CatalogDirectoryInfo,CatalogFileInfo}};
use super::{reserved_index,valid_path,ManagedSelectionContext};

const MAX:usize=8192;
const PAGE_MAX:usize=256;
const ROW_BUDGET:usize=1024*1024-32*1024;
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedWorkspaceContext{
 pub schema:u32,
 pub catalog:ManagedSelectionContext,
 // Name/kind inventory only: not content, physical identity or write authority.
 pub local_inventory:String,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
enum Kind{Directory,File}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
enum Presence{Local,Remote,Both}
#[derive(Debug,Serialize)]
struct Row{
 path:String,label:String,kind:Kind,presence:Presence,
 local_explicit:bool,remote_explicit:bool,has_children:bool,
}
#[derive(Debug,Serialize)]
pub(super) struct Page{
 schema:u32,context:ManagedWorkspaceContext,parent:String,entries:Vec<Row>,
 next_offset:Option<usize>,selection_commit:bool,synced_or_deleted:bool,
}
type Names=BTreeMap<String,String>;
fn eligible(path:&str)->bool{valid_path(path)&&!reserved_index(path)}
pub(super) fn context(catalog:ManagedSelectionContext,local:&(Names,Names))->Result<ManagedWorkspaceContext>{
 ensure!(catalog.schema==1&&catalog.generation>0,"managed workspace catalog context");
 ensure!(local.0.len().checked_add(local.1.len()).is_some_and(|n|n<=MAX),"managed workspace local bound");
 let mut hash=blake3::Hasher::new();
 hash.update(b"CloudSync/managed-workspace-name-inventory-v1");
 for (kind,paths) in [(0u8,&local.0),(1u8,&local.1)]{
   hash.update(&[kind]);hash.update(&(paths.len() as u64).to_le_bytes());
   for (folded,path) in paths{
     ensure!(eligible(path)&&*folded==path.to_lowercase(),"invalid managed workspace inventory");
     hash.update(&(path.len() as u64).to_le_bytes());hash.update(path.as_bytes());
   }
 }
 Ok(ManagedWorkspaceContext{schema:1,catalog,local_inventory:hash.finalize().to_hex().to_string()})
}
#[derive(Default)]
struct Sides{local:Option<(String,bool)>,remote:Option<(String,bool)>,kind:Option<Kind>,children:bool}
fn offer_side(side:&mut Option<(String,bool)>,path:String,explicit:bool)->Result<()>{
 if let Some((old,was_explicit))=side{
    ensure!(!(*was_explicit&&explicit),"managed workspace duplicate path");
    if explicit||(!*was_explicit&&path<*old){*old=path;*was_explicit=explicit;}
 }else{*side=Some((path,explicit));}
 Ok(())
}
fn inventory(local:&(Names,Names),remote_files:&[CatalogFileInfo],remote_dirs:&[CatalogDirectoryInfo])->Result<BTreeMap<String,(Kind,u8)>>{
 ensure!(local.0.len().checked_add(local.1.len()).is_some_and(|n|n<=MAX),"managed workspace local bound");
 ensure!(remote_files.len().checked_add(remote_dirs.len()).is_some_and(|n|n<=MAX),"managed workspace remote bound");
 // Verify the explicit union before projection. A file may not be a parent
 // of any local or remote object. Cross-side case-equivalent spelling is OK,
 // but conflicting kinds are HOLD, even outside the requested page.
 let mut inventory=BTreeMap::<String,(Kind,u8)>::new();
 let mut register=|path:&str,kind:Kind,side:u8|->Result<()>{
   let entry=inventory.entry(path.to_lowercase()).or_insert((kind,0));
   ensure!(entry.0==kind&&entry.1&side==0,"managed workspace path collision");
   entry.1|=side;Ok(())
 };
 for p in local.0.values(){register(p,Kind::File,1)?;}
 for p in local.1.values(){register(p,Kind::Directory,1)?;}
 for f in remote_files{if eligible(&f.path){register(&f.path,Kind::File,2)?;}}
 for d in remote_dirs{if eligible(&d.path){register(&d.path,Kind::Directory,2)?;}}
 drop(register);
 for (p,(kind,_)) in &inventory{
   if *kind==Kind::File{
     let prefix=format!("{p}/");
     ensure!(!inventory.range(prefix.clone()..).next().is_some_and(|(k,_)|k.starts_with(&prefix)),"managed workspace file/directory collision");
   }
 }
 Ok(inventory)
}
pub(super) fn project(current:ManagedWorkspaceContext,expected:Option<&ManagedWorkspaceContext>,parent:&str,offset:usize,page_size:usize,
 local:&(Names,Names),remote_files:&[CatalogFileInfo],remote_dirs:&[CatalogDirectoryInfo])->Result<Page>{
 ensure!(current.schema==1&&expected.is_none_or(|e|e==&current),"managed workspace catalog or inventory changed");
 ensure!(offset==0||expected.is_some(),"managed workspace continuation needs exact context");
 ensure!(parent.is_empty()||eligible(parent),"invalid managed workspace parent");
 ensure!((1..=PAGE_MAX).contains(&page_size)&&offset<=MAX*2,"managed workspace page bound");
 ensure!(remote_files.len().checked_add(remote_dirs.len()).is_some_and(|n|n<=MAX),"managed workspace remote bound");
 let _=inventory(local,remote_files,remote_dirs)?;
 let parent_parts:Vec<_>=if parent.is_empty(){vec![]}else{parent.split('/').map(str::to_lowercase).collect()};
 let depth=parent_parts.len();
 let mut found=parent.is_empty();
 let mut children=BTreeMap::<String,Sides>::new();
 let mut offer=|path:&str,is_dir:bool,remote:bool|->Result<()>{
   if !eligible(path){return Ok(());}
   let parts:Vec<_>=path.split('/').collect();
   if parts.len()<depth||parts.iter().take(depth).zip(&parent_parts).any(|(p,w)|p.to_lowercase()!=*w){return Ok(());}
   found=true;
   if parts.len()==depth{ensure!(is_dir,"managed workspace parent is file");return Ok(());}
   let explicit=parts.len()==depth+1;
   let kind=if explicit&&!is_dir{Kind::File}else{Kind::Directory};
   let entry=children.entry(parts[depth].to_lowercase()).or_default();
   ensure!(entry.kind.is_none_or(|k|k==kind),"managed workspace path collision");
   entry.kind=Some(kind);entry.children|=!explicit;
   let side=if remote{&mut entry.remote}else{&mut entry.local};
   offer_side(side,parts[..=depth].join("/"),explicit)
 };
 for p in local.1.values(){offer(p,true,false)?;}
 for p in local.0.values(){offer(p,false,false)?;}
 for d in remote_dirs{offer(&d.path,true,true)?;}
 for f in remote_files{offer(&f.path,false,true)?;}
 drop(offer);
 ensure!(found,"managed workspace parent absent");
 let mut entries:Vec<_>=children.into_values().map(|e|{
   let presence=match(e.local.is_some(),e.remote.is_some()){(true,true)=>Presence::Both,(true,false)=>Presence::Local,_=>Presence::Remote};
   let local_explicit=e.local.as_ref().is_some_and(|(_,v)|*v);
   let remote_explicit=e.remote.as_ref().is_some_and(|(_,v)|*v);
   let path=e.remote.or(e.local).expect("entry always has a source").0;
   let label=path.rsplit('/').next().expect("nonempty path").to_owned();
   Row{path,label,kind:e.kind.expect("entry kind"),presence,local_explicit,remote_explicit,has_children:e.children}
 }).collect();
 entries.sort_by(|a,b|(a.kind==Kind::File).cmp(&(b.kind==Kind::File)).then_with(||a.label.to_lowercase().cmp(&b.label.to_lowercase())));
 ensure!(offset<=entries.len(),"managed workspace offset beyond directory");
 let mut end=offset;let mut bytes=0usize;
 for row in entries.iter().skip(offset).take(page_size){
   let n=serde_json::to_vec(row)?.len().checked_add(1).ok_or_else(||anyhow::anyhow!("managed workspace row size"))?;
   let next=bytes.checked_add(n).ok_or_else(||anyhow::anyhow!("managed workspace page size"))?;
   if next>ROW_BUDGET{break;}bytes=next;end+=1;
 }
 ensure!(end>offset||offset==entries.len(),"managed workspace row exceeds page budget");
 let next_offset=(end<entries.len()).then_some(end);
 Ok(Page{schema:1,context:current,parent:parent.to_owned(),entries:entries.drain(offset..end).collect(),next_offset,selection_commit:false,synced_or_deleted:false})
}

/// Independent workspace-observation draft; not compatible with the
/// catalog-only persisted draft and never consumed by the sync engine.
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedWorkspaceSelectionDraft{
 pub context:ManagedWorkspaceContext,
 pub selection:Selection,
}
#[derive(Clone,Debug,Default,Serialize,PartialEq,Eq)]
pub struct ManagedWorkspaceSelectionCounts{
 pub included:usize,pub traverse_only:usize,pub excluded:usize,
}
impl ManagedWorkspaceSelectionCounts{
 fn add(&mut self,scope:Scope){match scope{Scope::Include=>self.included+=1,Scope::TraverseOnly=>self.traverse_only+=1,Scope::Exclude=>self.excluded+=1}}
}
#[derive(Clone,Debug,Default,Serialize,PartialEq,Eq)]
pub struct ManagedWorkspacePresenceCounts{
 pub local:ManagedWorkspaceSelectionCounts,
 pub remote:ManagedWorkspaceSelectionCounts,
 pub both:ManagedWorkspaceSelectionCounts,
}
impl ManagedWorkspacePresenceCounts{
 fn add(&mut self,side:u8,scope:Scope)->Result<()>{
  match side{1=>self.local.add(scope),2=>self.remote.add(scope),3=>self.both.add(scope),_=>anyhow::bail!("managed workspace unknown presence")};Ok(())
 }
}
#[derive(Clone,Debug,Serialize)]
pub struct ManagedWorkspaceSelectionPreview{
 pub context:ManagedWorkspaceContext,pub selection:Selection,
 pub files:ManagedWorkspacePresenceCounts,
 // Explicit directory objects only (not invented catalog identities).
 pub explicit_directories:ManagedWorkspacePresenceCounts,
 pub selection_commit:bool,pub synced_or_deleted:bool,
}
pub(super) fn preview(current:ManagedWorkspaceContext,draft:ManagedWorkspaceSelectionDraft,
 local:&(Names,Names),remote_files:&[CatalogFileInfo],remote_dirs:&[CatalogDirectoryInfo])->Result<ManagedWorkspaceSelectionPreview>{
 ensure!(current.schema==1&&current==draft.context,"managed workspace draft context changed; review again");
 let inventory=inventory(local,remote_files,remote_dirs)?;
 let mut count=0usize;let mut raw=0usize;let mut folded=0usize;
 let mut rule=|path:&str|->Result<()>{
  ensure!(eligible(path),"invalid managed workspace draft directory");
  count+=1;let key=path.to_lowercase();
  raw=raw.checked_add(path.len()).ok_or_else(||anyhow::anyhow!("managed workspace draft byte bound"))?;
  folded=folded.checked_add(key.len()).ok_or_else(||anyhow::anyhow!("managed workspace draft byte bound"))?;
  ensure!(count<=4096&&raw<=1024*1024&&folded<=1024*1024,"managed workspace draft bound");
  if let Some((kind,_))=inventory.get(&key){ensure!(*kind==Kind::Directory,"managed workspace draft path is file");}
  else{let prefix=format!("{key}/");ensure!(inventory.range(prefix.clone()..).next().is_some_and(|(p,_)|p.starts_with(&prefix)),"managed workspace draft directory absent");}
  Ok(())
 };
 // Examine the original rule set before canonicalization or redundant-rule pruning.
 match &draft.selection{
  Selection::All=>{},
  Selection::Only(roots)=>{ensure!(roots.len()<=4096,"managed workspace draft rule bound");for p in roots{rule(p)?;}},
  Selection::Overrides{prefix,..}=>{ensure!(prefix.len()<=4096,"managed workspace draft rule bound");for(p,_)in prefix{rule(p)?;}},
 }
 let selection=draft.selection.checked().map_err(|e|anyhow::anyhow!("invalid managed workspace draft: {e:?}"))?;
 let(mut files,mut dirs)=(ManagedWorkspacePresenceCounts::default(),ManagedWorkspacePresenceCounts::default());
 for(path,(kind,side))in inventory{
  let state=selection.classify(&path,false).map_err(|e|anyhow::anyhow!("managed workspace draft: {e:?}"))?;
  if kind==Kind::File{ensure!(state!=Scope::TraverseOnly,"managed workspace file cannot be a traversal directory");files.add(side,state)?;}
  else{dirs.add(side,state)?;}
 }
 Ok(ManagedWorkspaceSelectionPreview{context:current,selection,files,explicit_directories:dirs,selection_commit:false,synced_or_deleted:false})
}
#[cfg(test)]
mod tests{
 use super::*;
 fn names(p:&[&str])->Names{p.iter().map(|s|(s.to_lowercase(),s.to_string())).collect()}
 fn f(p:&str)->CatalogFileInfo{CatalogFileInfo{id:"fixture".into(),path:p.into(),size:0,digest:"fixture".into()}}
 fn d(p:&str)->CatalogDirectoryInfo{CatalogDirectoryInfo{id:"fixture".into(),path:p.into()}}
 fn ctx(local:&(Names,Names))->ManagedWorkspaceContext{context(ManagedSelectionContext{schema:1,profile_scope:"fixture".into(),generation:7},local).unwrap()}
 #[test]
 fn workspace_union_observes_local_remote_both_and_implicit_parents()->Result<()>{
   let local=(names(&["Local/a.txt","shared/b.txt"]),names(&["Local","shared","Empty"]));
   let rf=vec![f("Shared/b.txt"),f("Remote/nested/c.txt")];let rd=vec![d("Shared")];let c=ctx(&local);
   let p=project(c.clone(),None,"",0,2,&local,&rf,&rd)?;
   assert_eq!(p.entries.iter().map(|r|(&*r.path,r.presence)).collect::<Vec<_>>(),vec![("Empty",Presence::Local),("Local",Presence::Local)]);
   assert_eq!(p.next_offset,Some(2));
   let p=project(c.clone(),Some(&c),"",2,2,&local,&rf,&rd)?;
   assert_eq!(p.entries.iter().map(|r|(&*r.path,r.presence)).collect::<Vec<_>>(),vec![("Remote",Presence::Remote),("Shared",Presence::Both)]);
   assert!(!p.entries[0].remote_explicit&&p.entries[0].has_children);
   assert!(p.entries[1].local_explicit&&p.entries[1].remote_explicit);
   let p=project(c.clone(),Some(&c),"remote",0,10,&local,&rf,&rd)?;
   assert_eq!(p.entries[0].path,"Remote/nested");
   let p=project(c,None,"shared",0,10,&local,&rf,&rd)?;
   assert_eq!(p.entries[0].presence,Presence::Both);assert!(!p.selection_commit&&!p.synced_or_deleted);
   Ok(())
 }
 #[test]
 fn workspace_union_holds_collision_and_changed_context()->Result<()>{
   let local=(names(&["Name"]),names(&[]));let c=ctx(&local);
   assert!(project(c.clone(),None,"",0,10,&local,&[],&[d("name")]).is_err());
   assert!(project(c.clone(),None,"",0,10,&local,&[f("NAME/child")],&[]).is_err());
   assert!(project(c.clone(),None,"",1,10,&local,&[],&[]).is_err());
   let changed=(names(&["Other"]),names(&[]));assert!(project(ctx(&changed),Some(&c),"",0,10,&changed,&[],&[]).is_err());
   let mut generation=c.clone();generation.catalog.generation+=1;
   assert!(project(generation,Some(&c),"",0,10,&local,&[],&[]).is_err());
   Ok(())
 }
 #[test]
 fn workspace_recursive_draft_local_only_and_snapshot_drift()->Result<()>{
   let local=(names(&["Local/a.txt","Shared/b.txt","Local-other/c.txt"]),names(&["Local","Shared","Local-other"]));
   let rf=vec![f("Shared/b.txt"),f("Remote/legacy/d.txt")];let rd=vec![d("Shared")];let c=ctx(&local);
   let draft=ManagedWorkspaceSelectionDraft{context:c.clone(),selection:Selection::Only(vec!["Local".into(),"Shared".into()])};
   let p=preview(c.clone(),draft.clone(),&local,&rf,&rd)?;
   assert_eq!(p.files.local.included,1);assert_eq!(p.files.local.excluded,1);
   assert_eq!(p.files.both.included,1);assert_eq!(p.files.remote.excluded,1);
   assert_eq!(p.explicit_directories.local.included,1);assert_eq!(p.explicit_directories.both.included,1);
   assert!(!p.selection_commit&&!p.synced_or_deleted);
   let implicit=ManagedWorkspaceSelectionDraft{context:c.clone(),selection:Selection::Only(vec!["Remote/legacy".into()])};
   assert_eq!(preview(c.clone(),implicit,&local,&rf,&rd)?.files.remote.included,1);
   let wrong=ManagedWorkspaceSelectionDraft{context:c.clone(),selection:Selection::Only(vec!["Local/a.txt".into()])};
   assert!(preview(c.clone(),wrong,&local,&rf,&rd).is_err());
   let changed=(names(&["Local/new.txt"]),names(&["Local"]));
   assert!(preview(ctx(&changed),draft,&changed,&rf,&rd).is_err());Ok(())
 }
}