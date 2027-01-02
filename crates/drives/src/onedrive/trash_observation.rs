//! Microsoft Graph v1.0 includeDeletedItems is supported only by ID on
//! OneDrive Personal. Deleted facet alone does not promise a restorable
//! recycle item, and Graph does not provide GD's explicitlyTrashed field.
use super::{Drive,fetch_drive_info,http,id,parse_item,Item};
use anyhow::{ensure,Context,Result};
use cloudsync_base::remote_recycle::{NativeDeletionObservation,NativeTrashPathSegment,UnqualifiedNativeTrashMember};
use reqwest::{Method,StatusCode};
use serde_json::Value;
use std::collections::HashSet;

const MAX_ANCESTORS:usize=128;
struct DeletedObservation{item:Item,deleted_facet:Option<Value>,parent_drive:Option<String>}
impl DeletedObservation{
 fn same(&self,other:&Self)->Result<bool>{
  // Preserve every native field the existing ordinary parser retained, plus
  // actual deletion facet and drive identity. eTag is metadata, not CAS.
  Ok(self.deleted_facet==other.deleted_facet&&self.parent_drive==other.parent_drive
    &&serde_json::to_vec(&self.item)?==serde_json::to_vec(&other.item)?)
 }
}
impl Drive{
 fn require_personal_own_drive(&self)->Result<()>{
  ensure!(self.actual_drive_type()==Some("personal"),"native deleted item ID read requires actual OneDrive Personal");
  // /me/drive must be this very own personal drive, not delegated access to
  // another account's drive with the same displayed root name.
  let (current,kind,_)=fetch_drive_info(&self.http,None,"personal","OneDrive deleted item owner observation","invalid OneDrive deleted item owner response")?;
  ensure!(kind=="personal"&&current==self.drive_id,"OneDrive deleted item authenticated drive changed");Ok(())
 }
 fn deleted_item_metadata(&self,object_id:&str)->Result<DeletedObservation>{
  ensure!(id(&Value::String(object_id.into()))?==object_id,"invalid exact OneDrive deleted item ID");
  let response=self.http.request(Method::GET,&format!("{}?includeDeletedItems=true",self.item_url(object_id)),|r|r)?;
  let status=response.status();ensure!(status==StatusCode::OK,"OneDrive deleted item metadata unavailable ({status})");
  let mut raw:Value=http::read_json_bounded(response,http::MAX_META_JSON,"invalid OneDrive deleted item metadata")?;
  ensure!(id(&raw["id"])?==object_id,"OneDrive deleted item ID changed");
  let facet=match raw.get("deleted"){None|Some(Value::Null)=>None,Some(v) if v.is_object()=>Some(v.clone()),_=>anyhow::bail!("OneDrive deleted facet invalid")};
  let parent_drive=match raw.get("parentReference").and_then(|v|v.get("driveId")){
   Some(v)=>Some(id(v)?),None=>None,
  };
  if object_id==self.drive_root_id{
   ensure!(raw["root"].is_object()&&parent_drive.as_deref().is_none_or(|v|v==self.drive_id),"OneDrive drive-root identity differs");
  }else{ensure!(parent_drive.as_deref()==Some(self.drive_id.as_str()),"OneDrive deleted item parent drive unavailable or foreign");}
  // Do not loosen the ordinary live parser. For this explicitly deleted-
  // metadata-only route, retain the actual facet separately, then reuse
  // ordinary structural identity/name/size/eTag validation. Sparse ambiguous
  // or unsupported records remain HOLD.
  if facet.is_some(){raw["deleted"]=Value::Null;}
  let item=parse_item(raw)?;
  ensure!(!item.etag.starts_with("W/"),"OneDrive exact deleted item eTag unavailable");
  Ok(DeletedObservation{item,deleted_facet:facet,parent_drive})
 }
 pub(super) fn observe_native_deleted_member(&self,object_id:&str,object_version:&str,parent_id:&str)->Result<UnqualifiedNativeTrashMember>{
  ensure!(object_id!=self.root_id&&!object_version.is_empty()&&!parent_id.is_empty(),"OneDrive exact prior deleted item expectation absent");
  self.require_personal_own_drive()?;
  let mut next=object_id.to_owned();let mut seen=HashSet::new();let mut chain=Vec::new();
  for _ in 0..MAX_ANCESTORS{
   ensure!(seen.insert(next.clone()),"cyclic OneDrive deleted item ancestry");
   let observed=self.deleted_item_metadata(&next)?;
   if chain.is_empty(){ensure!(observed.deleted_facet.is_some()&&observed.item.etag==object_version
     &&observed.item.parent_id==parent_id,"OneDrive deleted item version, facet or prior parent differs");}
   else{
    // Graph cannot attest explicit versus inherited trash; don't infer
    // original member lineage through deleted ancestor metadata.
    ensure!(observed.item.folder&&observed.deleted_facet.is_none(),"OneDrive deleted ancestor provenance unavailable");
   }
   let at_root=next==self.root_id;
   next=observed.item.parent_id.clone();chain.push(observed);
   if at_root{break}
   ensure!(!next.is_empty(),"OneDrive deleted item outside selected root");
  }
  ensure!(chain.last().is_some_and(|v|v.item.id==self.root_id),"OneDrive deleted item ancestry does not reach selected root");
  for saved in chain.iter().rev(){ensure!(self.deleted_item_metadata(&saved.item.id)?.same(saved)?,"OneDrive deleted item ancestry changed during readback");}
  self.require_personal_own_drive()?;
  let leaf=chain.first().context("OneDrive deleted member missing")?;
  let stored_bytes=(!leaf.item.folder).then_some(leaf.item.size);
  let chain=chain.into_iter().rev().map(|saved|NativeTrashPathSegment{
   object_id:saved.item.id,object_version:saved.item.etag,display_name:saved.item.name,directory:saved.item.folder,
   deleted_or_trashed:saved.deleted_facet.is_some(),explicitly_trashed:None,
  }).collect();
  Ok(UnqualifiedNativeTrashMember{root_id:self.root_id.clone(),chain,first_explicit_trash_id:None,stored_bytes,
   observation:NativeDeletionObservation::DeletedFacetOnly})
 }
}
