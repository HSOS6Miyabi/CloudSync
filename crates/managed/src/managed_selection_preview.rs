 //! In-memory preview of a recursive Managed selection draft. Never persists or
 //! applies scope, authorizes an operation, or modifies the existing sync engine.
 use anyhow::{ensure,Result};
 use serde::{Serialize,Deserialize};
 use std::collections::BTreeSet;
 use cloudsync_base::allow_roots::{Selection,Scope};
 use crate::local_managed_repository::{CatalogFileInfo,CatalogDirectoryInfo};
 use super::{valid_path,reserved_index};
 const MAX_ENTRIES:usize=8192;
 const MAX_RULES:usize=4096;
 const MAX_RULE_BYTES:usize=1024*1024;

 /// An authenticated read observation of one *local* profile and repository catalog.
 /// The digest is a comparison token, not an authorization, secret or durable policy.
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 pub struct ManagedSelectionContext{
   pub schema:u32,
   pub profile_scope:String,
   pub generation:u64,
 }
 #[derive(Clone,Debug,Serialize,Deserialize)]
 #[serde(deny_unknown_fields)]
 pub struct ManagedSelectionDraft{
   pub context:ManagedSelectionContext,
   pub selection:Selection,
 }
 #[derive(Clone,Debug,Default,Serialize,PartialEq,Eq)]
 pub struct SelectionCounts{
   pub included:usize,
   pub traverse_only:usize,
   pub excluded:usize,
 }
 impl SelectionCounts{
   fn add(&mut self,scope:Scope){
      match scope{Scope::Include=>self.included+=1,Scope::TraverseOnly=>self.traverse_only+=1,Scope::Exclude=>self.excluded+=1}
   }
 }
 #[derive(Clone,Debug,Serialize)]
 pub struct ManagedSelectionPreview{
   pub context:ManagedSelectionContext,
   pub selection:Selection,
   pub files:SelectionCounts,
   // Explicit authenticated directories only. Legacy implicit parents remain
   // available in the tree but are not counted as catalog directory objects.
   pub explicit_directories:SelectionCounts,
   pub selection_commit:bool,
   pub manual_exclusions_applied:bool,
   pub synced_or_deleted:bool,
 }
 fn eligible(path:&str)->bool{valid_path(path)&&!reserved_index(path)}
 fn context_matches(current:&ManagedSelectionContext,proposed:&ManagedSelectionContext)->Result<()>{
   ensure!(current.schema==1&&current.generation>0&&current==proposed,"managed selection draft profile or generation changed");
   Ok(())
 }
 // Lowercase path indexes of the actual authenticated catalog. Do not derive
 // logical object IDs for implicit parents, or trust paths from wire files.
 struct Index{
   files:BTreeSet<String>,
   dirs:BTreeSet<String>,
 }
 impl Index{
   fn new(files:&[CatalogFileInfo],dirs:&[CatalogDirectoryInfo])->Result<Self>{
     ensure!(files.len().checked_add(dirs.len()).is_some_and(|n|n<=MAX_ENTRIES),"managed selection preview catalog bound");
     let mut index=Self{files:BTreeSet::new(),dirs:BTreeSet::new()};
     for f in files{if eligible(&f.path){ensure!(index.files.insert(f.path.to_lowercase()),"managed selection preview duplicate file");}}
     for d in dirs{if eligible(&d.path){let path=d.path.to_lowercase();ensure!(!index.files.contains(&path)&&index.dirs.insert(path),"managed selection preview duplicate directory");}}
     Ok(index)
   }
   fn directory(&self,path:&str)->bool{
      if self.files.contains(path){return false;}
      if self.dirs.contains(path){return true;}
      let prefix=format!("{path}/");
      self.files.range(prefix.clone()..).next().is_some_and(|p|p.starts_with(&prefix))
      ||self.dirs.range(prefix.clone()..).next().is_some_and(|p|p.starts_with(&prefix))
   }
 }
 pub(super) fn preview(current:ManagedSelectionContext,draft:ManagedSelectionDraft,files:&[CatalogFileInfo],dirs:&[CatalogDirectoryInfo])->Result<ManagedSelectionPreview>{
   context_matches(&current,&draft.context)?;
   let index=Index::new(files,dirs)?;
   let mut rule_count=0usize;let mut rule_bytes=0usize;
   let mut check=|path:&str|->Result<()>{
     rule_count+=1;rule_bytes=rule_bytes.checked_add(path.len()).ok_or_else(||anyhow::anyhow!("managed selection draft size"))?;
     ensure!(rule_count<=MAX_RULES&&rule_bytes<=MAX_RULE_BYTES,"managed selection draft bound");
     // Validate every original rule, even if canonicalization would prune it
     // as redundant. Root inclusion must be the explicit Selection::All.
     ensure!(eligible(path),"invalid managed selection draft directory");
     ensure!(index.directory(&path.to_lowercase()),"managed selection draft directory absent");
     Ok(())
   };
   match &draft.selection{
     Selection::All=>{},
     Selection::Only(roots)=>{ensure!(roots.len()<=MAX_RULES,"managed selection draft rule count");for path in roots{check(path)?;}},
     Selection::Overrides{prefix,..}=>{ensure!(prefix.len()<=MAX_RULES,"managed selection draft rule count");for (path,_)in prefix{check(path)?;}},
   }
   let selection=draft.selection.checked().map_err(|e|anyhow::anyhow!("invalid managed selection draft: {e:?}"))?;
   let mut file_counts=SelectionCounts::default();
   let mut dir_counts=SelectionCounts::default();
   for path in &index.files{
      let scope=selection.classify(path,false).map_err(|e|anyhow::anyhow!("managed selection preview: {e:?}"))?;
      ensure!(scope!=Scope::TraverseOnly,"managed selection file cannot be a traversal directory");
      file_counts.add(scope);
   }
   for path in &index.dirs{
      dir_counts.add(selection.classify(path,false).map_err(|e|anyhow::anyhow!("managed selection preview: {e:?}"))?);
   }
   Ok(ManagedSelectionPreview{context:current,selection,files:file_counts,explicit_directories:dir_counts,
      selection_commit:false,manual_exclusions_applied:false,synced_or_deleted:false})
 }

 #[cfg(test)]
 mod tests{
  use super::*;
  fn file(path:&str)->CatalogFileInfo{CatalogFileInfo{id:"fixture".into(),path:path.into(),size:0,digest:"fixture".into()}}
  fn dir(path:&str)->CatalogDirectoryInfo{CatalogDirectoryInfo{id:"fixture".into(),path:path.into()}}
  fn ctx(scope:&str,generation:u64)->ManagedSelectionContext{ManagedSelectionContext{schema:1,profile_scope:scope.into(),generation}}
  fn draft(context:ManagedSelectionContext,selection:Selection)->ManagedSelectionDraft{ManagedSelectionDraft{context,selection}}
  #[test]
  fn managed_recursive_draft_preview_distinguishes_traversal_and_prefix_neighbors()->Result<()>{
    let files=vec![file("资料/嵌套/a.txt"),file("资料/私密/b.txt"),file("资料/私密/可见/c.txt"),file("资料-other/a.txt"),file("Legacy/Implicit/d.txt")];
    let dirs=vec![dir("资料"),dir("资料/嵌套"),dir("资料/私密"),dir("资料/私密/可见"),dir("资料-other"),dir("Empty")];
    let current=ctx("local-profile",7);
    let selection=Selection::Overrides{default_include:false,prefix:vec![("资料".into(),true),("资料/私密".into(),false),("资料/私密/可见".into(),true)]};
    let p=preview(current.clone(),draft(current.clone(),selection),&files,&dirs)?;
    assert_eq!(p.files,SelectionCounts{included:2,traverse_only:0,excluded:3});
    assert_eq!(p.explicit_directories,SelectionCounts{included:3,traverse_only:1,excluded:2});
    assert!(!p.selection_commit&&!p.manual_exclusions_applied&&!p.synced_or_deleted);
    assert_eq!(p.selection.classify("资料/嵌套/future.txt",false),Ok(Scope::Include));
    assert_eq!(p.selection.classify("资料-other/future.txt",false),Ok(Scope::Exclude));
    let implicit=preview(current.clone(),draft(current.clone(),Selection::Only(vec!["legacy/implicit".into()])),&files,&dirs)?;
    assert_eq!(implicit.files.included,1);assert_eq!(implicit.explicit_directories.included,0);
    let all=preview(current.clone(),draft(current.clone(),Selection::All),&files,&dirs)?;
    assert_eq!(all.files.included,5);assert_eq!(all.explicit_directories.included,6);
    let none=preview(current.clone(),draft(current,Selection::Only(vec![])),&files,&dirs)?;
    assert_eq!(none.files.excluded,5);assert_eq!(none.explicit_directories.excluded,6);
    Ok(())
  }
  #[test]
  fn managed_draft_refuses_stale_wrong_profile_invalid_or_pruned_unknown_rules(){
    let files=vec![file("Docs/same.txt")];let dirs=vec![dir("Docs")];let current=ctx("profile-a",3);
    for (context,selection) in [
      (ctx("profile-a",2),Selection::All),
      (ctx("profile-b",3),Selection::All),
      (current.clone(),Selection::Only(vec!["Docs/same.txt".into()])),
      (current.clone(),Selection::Only(vec!["Docs".into(),"Docs/missing".into()])),
      (current.clone(),Selection::Only(vec!["..".into()])),
      (current.clone(),Selection::Only(vec!["".into()])),
      (current.clone(),Selection::Overrides{default_include:false,prefix:vec![("Docs".into(),true),("docs".into(),false)]}),
    ]{assert!(preview(current.clone(),draft(context,selection),&files,&dirs).is_err());}
  }
 }
