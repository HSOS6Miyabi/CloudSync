 //! Read-only, request-local projection of an already authenticated Managed catalog.
 //! It is not an AllowRoots policy, write recipe, or durable selection grant.
 use std::collections::BTreeMap;
 use anyhow::{ensure, Result};
 use serde::Serialize;
 use crate::local_managed_repository::{CatalogDirectoryInfo,CatalogFileInfo};
 use super::{reserved_index,valid_path,Compression};

 const PAGE_MAX:usize=256;
 const CATALOG_MAX:usize=8192;
 const ROW_WIRE_BUDGET:usize=1024*1024-32*1024;

 #[derive(Clone,Debug,Serialize,PartialEq,Eq)]
 #[serde(rename_all="snake_case")]
 enum Kind{Directory,File}
 #[derive(Clone,Debug,Serialize,PartialEq,Eq)]
 struct Node{
   path:String,
   label:String,
   kind:Kind,
   explicit:bool,
   has_children:bool,
 }
 #[derive(Serialize)]
 pub(super) struct Page{
    schema:u32,
    generation:u64,
    parent:String,
    entries:Vec<Node>,
    next_offset:Option<usize>,
    capabilities:Capabilities,
    configured_global:Global,
 }
 #[derive(Serialize)]
 struct Capabilities{
    logical_tree_read:bool,
    selection_commit:bool,
    per_item_processor_edit:bool,
    encrypted_names:bool,
    small_file_pack:bool,
    large_file_split:bool,
 }
 #[derive(Serialize)]
 struct Global{compression:Compression,content_crypt:bool}
 fn eligible(path:&str)->bool{valid_path(path)&&!reserved_index(path)}
 fn fold(s:&str)->String{s.to_lowercase()}

 /// The catalog has already validated its identities and casefold collisions.
 /// Legacy implicit ancestors are synthesized only for browsing, not assigned
 /// a logical ID. An explicit path spelling wins over an implicit ancestor.
 pub(super) fn project(generation:u64,parent:&str,expected:Option<u64>,offset:usize,page_size:usize,
    files:&[CatalogFileInfo],dirs:&[CatalogDirectoryInfo],compression:Compression,content_crypt:bool)->Result<Page>{
    ensure!(generation>0&&expected.is_none_or(|g|g==generation),"managed selection catalog changed");
    ensure!(offset==0||expected.is_some(),"managed selection continuation needs catalog generation");
    ensure!((1..=PAGE_MAX).contains(&page_size)&&offset<=CATALOG_MAX,"managed selection page bound");
    ensure!(files.len().checked_add(dirs.len()).is_some_and(|n|n<=CATALOG_MAX),"managed selection catalog bound");
    ensure!(parent.is_empty()||eligible(parent),"invalid managed selection parent");
    let parent_parts:Vec<_>=if parent.is_empty(){vec![]}else{parent.split('/').map(fold).collect()};
    let depth=parent_parts.len();
    let mut parent_found=parent.is_empty();
    let mut children=BTreeMap::<String,Node>::new();

    let mut offer=|path:&str,is_dir:bool|->Result<()>{
       if !eligible(path){return Ok(());}
       let parts:Vec<_>=path.split('/').collect();
       if parts.len()<depth||parts.iter().take(depth).zip(&parent_parts).any(|(part,want)|fold(part)!=*want){return Ok(());}
       if parts.len()==depth {
          ensure!(is_dir,"managed selection parent is a file");
          parent_found=true;
          return Ok(());
       }
       parent_found=true;
       let leaf=parts[depth];
       let explicit=parts.len()==depth+1;
       let kind=if !explicit||is_dir{Kind::Directory}else{Kind::File};
       let node=Node{path:parts[..=depth].join("/"),label:leaf.to_owned(),kind,explicit,has_children:!explicit};
       match children.entry(fold(leaf)){
          std::collections::btree_map::Entry::Vacant(v)=>{v.insert(node);}
          std::collections::btree_map::Entry::Occupied(mut e)=>{
             let old=e.get_mut();
             ensure!(old.kind==node.kind&&!(old.explicit&&node.explicit),"managed selection path collision");
             let has_children=old.has_children||node.has_children;
             if node.explicit||(!old.explicit&&node.path<old.path){*old=node;}
             old.has_children=has_children;
          }
       }
       Ok(())
    };
    for d in dirs{offer(&d.path,true)?;}
    for f in files{offer(&f.path,false)?;}
    drop(offer);
    ensure!(parent_found,"managed selection directory absent");
    ensure!(offset<=children.len(),"managed selection offset beyond directory");
    let mut entries:Vec<_>=children.into_values().collect();
    // Folder-first, then the same folded label ordering used for the page.
    entries.sort_by(|a,b| (a.kind==Kind::File).cmp(&(b.kind==Kind::File)).then_with(||fold(&a.label).cmp(&fold(&b.label))));
    let mut end=offset;
    let mut bytes=0usize;
    for node in entries.iter().skip(offset).take(page_size){
       let size=serde_json::to_vec(node)?.len().checked_add(1).ok_or_else(||anyhow::anyhow!("managed selection row size"))?;
       let next=bytes.checked_add(size).ok_or_else(||anyhow::anyhow!("managed selection page size"))?;
       if next>ROW_WIRE_BUDGET{break;}
       bytes=next;end+=1;
    }
    ensure!(end>offset||offset==entries.len(),"managed selection row exceeds page budget");
    let next_offset=(end<entries.len()).then_some(end);
    let entries=entries.drain(offset..end).collect();
    Ok(Page{schema:1,generation,parent:parent.to_owned(),entries,next_offset,
       capabilities:Capabilities{logical_tree_read:true,selection_commit:false,per_item_processor_edit:false,
           encrypted_names:false,small_file_pack:false,large_file_split:false},
       configured_global:Global{compression,content_crypt}})
 }

 #[cfg(test)]
 mod tests{
   use super::*;
   fn file(path:&str)->CatalogFileInfo{CatalogFileInfo{id:"fixture".into(),path:path.into(),size:0,digest:"fixture".into()}}
   fn dir(path:&str)->CatalogDirectoryInfo{CatalogDirectoryInfo{id:"fixture".into(),path:path.into()}}
   #[test]
   fn encrypted_managed_logical_tree_projection_keeps_implicit_ancestors_and_pages()->Result<()>{
      let files=vec![file("文档/嵌套/同名.txt"),file("文档/同名.txt"),file("文档-other/同名.txt"),file("文件.bin"),file("Legacy/nested/secret.txt"),file(".cloudsync-managed-state/hidden.txt")];
      let dirs=vec![dir("文档"),dir("Empty"),dir("legacy/NESTED")];
      let root=project(7,"",None,0,2,&files,&dirs,Compression::Zstd,true)?;
      assert_eq!(root.entries.iter().map(|x|x.path.as_str()).collect::<Vec<_>>(),vec!["Empty","Legacy"]);
      assert_eq!(root.next_offset,Some(2));assert!(!root.entries[0].has_children);
      let later=project(7,"",Some(7),2,256,&files,&dirs,Compression::Zstd,true)?;
      assert!(later.entries.iter().any(|x|x.path=="文档"&&x.explicit&&x.has_children));
      assert!(later.entries.iter().any(|x|x.path=="文件.bin"&&x.kind==Kind::File));
      assert!(!later.entries.iter().any(|x|x.path.contains(".cloudsync-managed-state")));
      let sub=project(7,"文档",Some(7),0,256,&files,&dirs,Compression::Zstd,true)?;
      assert_eq!(sub.entries.iter().map(|x|x.path.as_str()).collect::<Vec<_>>(),vec!["文档/嵌套","文档/同名.txt"]);
      assert!(!sub.entries[0].explicit&&sub.entries[0].has_children);
      let legacy=project(7,"Legacy",Some(7),0,256,&files,&dirs,Compression::Zstd,true)?;
      assert_eq!(legacy.entries[0].path,"legacy/NESTED");assert!(legacy.entries[0].explicit&&legacy.entries[0].has_children);
      assert!(project(8,"",Some(7),2,2,&files,&dirs,Compression::Zstd,true).is_err());
      assert!(project(7,"",None,2,2,&files,&dirs,Compression::Zstd,true).is_err());
      assert!(project(7,"文件.bin",Some(7),0,2,&files,&dirs,Compression::Zstd,true).is_err());
      assert!(project(7,"../escape",Some(7),0,2,&files,&dirs,Compression::Zstd,true).is_err());
      assert!(project(7,"不存在",Some(7),0,2,&files,&dirs,Compression::Zstd,true).is_err());
      let v=serde_json::to_value(root)?;assert_eq!(v["configured_global"]["content_crypt"],true);
      for k in ["selection_commit","per_item_processor_edit","encrypted_names","small_file_pack","large_file_split"]{assert_eq!(v["capabilities"][k],false);}
      Ok(())
   }
   #[test]
   fn logical_tree_page_has_wire_budget_and_stable_generation()->Result<()>{
      let parent="目录".repeat(700);
      let files=(0..256).map(|i|file(&format!("{parent}/{}-{i:03}.txt","文".repeat(800)))).collect::<Vec<_>>();
      let page=project(4,&parent,Some(4),0,256,&files,&[],Compression::Raw,false)?;
      let next=page.next_offset.expect("byte budget must split a large directory page");
      assert!(next>0&&next<256);
      assert!(serde_json::to_vec(&page)?.len()<=1024*1024);
      let tail=project(4,&parent,Some(4),next,256,&files,&[],Compression::Raw,false)?;
      assert!(!tail.entries.is_empty()&&tail.entries[0].path!=page.entries.last().unwrap().path);
      assert!(serde_json::to_vec(&tail)?.len()<=1024*1024);
      Ok(())
   }
 }

 #[cfg(test)]
 mod managed_logical_selection_fixture {
  use super::super::*;
  #[test]
  fn managed_logical_tree_reads_encrypted_catalog_without_materializing()->Result<()>{
   let temp=security::existing_dir(&std::env::temp_dir())?;
   let t=tempfile::Builder::new().prefix("managed-logical-tree-").tempdir_in(&temp)?;
   let base=t.path().canonicalize()?.join("private");security::create_private(&base)?;
   let workspace=security::new_path(&base.join("workspace"))?;security::create_private(&workspace)?;
   let repo_path=security::new_path(&base.join("repo"))?;let state=security::new_path(&base.join("state"))?;
   validate_locations(&workspace,&repo_path,&state)?;
   let id=random_id()?;let public=PublicProfile{schema:1,mode:"managed_local_v1".into(),binding:Binding::new("managed-local",&id,&id).map_err(|_|anyhow::anyhow!("fixture binding"))?,repo_id:id,parameters:PublicParameters::generate(1)?,compression:Compression::Zstd,content_crypt:true};
   let master="synthetic managed logical tree fixture only";
   let keys=keys(&public,master)?;let authority=profile_authority(workspace.clone(),repo_path.clone(),&public,None,true)?;
   let repo=LocalManagedRepository::initialize(&repo_path,public.binding.clone(),&public.repo_id,&authority)?;
   let genesis=repo.initialize_catalog(&keys.catalog)?;write_new(&public_path(&repo_path),&public)?;
   new_profile_state(&state,workspace.clone(),repo_path.clone(),public.clone())?;drop(repo);drop(keys);
   let session=ManagedSession::open_owned_master(&state,Zeroizing::new(master.into()))?;
   let created=session.execute(Action::MakeDirectory{path:"资料".into(),expected:genesis.generation()})?;
   let generation=created["generation"].as_u64().context("directory generation")?;
   security::create_private(&workspace.join("资料"))?;
   let path="资料/原始文件.txt";let source=workspace.join(path);
   security::fixture_write_owned_file(&source,b"synthetic compressed and encrypted file bytes")?;
   let put=session.execute(Action::Put{path:path.into(),expected:generation})?;
   ensure!(put["status"]=="committed","fixture put failed");
   let generation=put["generation"].as_u64().context("put generation")?;
   fs::remove_file(&source)?;
   let before=session.execute(Action::List)?;
   let root=session.selection_tree_json("",Some(generation),0,128)?;
   assert_eq!(root["entries"][0]["path"],"资料");
   assert_eq!(root["configured_global"]["content_crypt"],true);
   assert_eq!(root["capabilities"]["selection_commit"],false);
   let sub=session.selection_tree_json("资料",Some(generation),0,128)?;
   assert_eq!(sub["entries"].as_array().unwrap().len(),1);
   assert_eq!(sub["entries"][0]["path"],path);
   assert_eq!(sub["entries"][0]["kind"],"file");
   assert!(session.selection_tree_json("资料",Some(generation-1),0,128).is_err());
   assert!(!source.exists());assert_eq!(session.execute(Action::List)?,before);
   Ok(())
  }
 }
