//! Exact selected native-trash member metadata only. Never enumerate an
//! account-wide trash or infer original logical membership from a name.
use super::{http::{Client,json},listing::{FIELDS,validate_metadata},valid_id,Item,Scope};
use anyhow::{ensure,Context,Result};
use cloudsync_base::remote_recycle::{NativeTrashPathSegment,UnqualifiedNativeTrashMember,NativeDeletionObservation};
use serde::Deserialize;
use std::collections::HashSet;

const MAX_ANCESTORS:usize=128;
#[derive(Deserialize)]
struct NativeTrashItem{
 #[serde(flatten)] item:Item,
 #[serde(rename="explicitlyTrashed")] explicitly_trashed:bool,
}
impl NativeTrashItem{
 fn same(&self,other:&Self)->bool{self.explicitly_trashed==other.explicitly_trashed&&self.item.same(&other.item)}
}
impl Client{
 fn native_trash_metadata(&self,id:&str)->Result<NativeTrashItem>{
  ensure!(valid_id(id)&&id!="root","exact native trash object ID required");
  let route=format!("/drive/v3/files/{id}");
  let fields=format!("{FIELDS},explicitlyTrashed");
  let response=self.get_with_refresh(&route,&[("supportsAllDrives","true"),("fields",fields.as_str())])?;
  let observed:NativeTrashItem=json(response)?;
  validate_metadata(&observed.item)?;
  ensure!(observed.item.id==id,"native trash object ID changed");
  Ok(observed)
 }
 pub(super) fn observe_native_trash_member(&self,scope:&Scope,account:&str,object_id:&str,object_version:&str,parent_id:&str)->Result<UnqualifiedNativeTrashMember>{
  ensure!(valid_id(object_id)&&valid_id(parent_id)&&object_id!=scope.root_id
    &&!object_version.is_empty()&&valid_id(account)&&self.account_id()?==account,
    "native trash authenticated owner or prior object expectation differs");
  let mut id=object_id.to_owned();let mut seen=HashSet::new();let mut chain=Vec::new();
  for _ in 0..MAX_ANCESTORS{
   ensure!(seen.insert(id.clone()),"cyclic native trash ancestry");
   let observed=self.native_trash_metadata(&id)?;
   ensure!(observed.item.drive_id==scope.drive_id,"native trash member outside selected drive");
   if chain.is_empty(){
    ensure!(observed.item.trashed&&observed.item.version==object_version&&observed.item.parents.as_slice()==[parent_id],
      "native trash prior object/version/parent differs");
   }else{ensure!(observed.item.folder(),"native trash ancestor is not a folder");}
   let at_root=id==scope.root_id;
   if at_root{
    ensure!(!observed.item.trashed&&!observed.explicitly_trashed,"selected root is unavailable or itself trashed");
    chain.push(observed);break;
   }
   ensure!(observed.item.parents.len()==1,"native trash member lacks an exact parent");
   id=observed.item.parents[0].clone();chain.push(observed);
  }
  ensure!(chain.last().is_some_and(|v|v.item.id==scope.root_id),"native trash ancestry does not reach selected root");
  // Bracket the selected chain in reverse order. Any readback drift holds.
  // This is not a provider transactional snapshot or namespace CAS.
  for saved in chain.iter().rev(){ensure!(self.native_trash_metadata(&saved.item.id)?.same(saved),"native trash ancestry changed during readback");}
  ensure!(self.account_id()?==account,"native trash account changed during readback");
  let stored_bytes=chain.first().context("native trash leaf missing")?.item.size.as_deref().map(str::parse::<u64>).transpose()?;
  let mut inherited=false;let mut first_explicit=None;
  for saved in chain.iter().rev(){
   if saved.explicitly_trashed&&first_explicit.is_none(){first_explicit=Some(saved.item.id.clone());}
   inherited|=saved.explicitly_trashed;
   ensure!(saved.item.trashed==inherited,"native trash direct/inherited metadata contradicts selected ancestor chain");
  }
  ensure!(inherited,"native trash explicit ancestor absent");
  let chain=chain.into_iter().rev().map(|saved|{
   let directory=saved.item.folder();
   NativeTrashPathSegment{object_id:saved.item.id,object_version:saved.item.version,display_name:saved.item.name,
    directory,deleted_or_trashed:saved.item.trashed,explicitly_trashed:Some(saved.explicitly_trashed)}
  }).collect();
  Ok(UnqualifiedNativeTrashMember{root_id:scope.root_id.clone(),chain,stored_bytes,
   first_explicit_trash_id:Some(first_explicit.context("native trash direct ancestor unavailable")?),observation:NativeDeletionObservation::ProviderTrash})
 }
}
