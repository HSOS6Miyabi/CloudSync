//! Bounded metadata-only selection for authenticated immutable Data Pack
//! generations. No payload, mutation, provider capability or GC authority.
//! An actual caller must independently prove the complete current Head and
//! local live projection; a missing or stale inventory is never empty.
use super::reference_lifecycle::{MemberReference,ReferenceClass,ReferenceManifest};
use cloudsync_base::allow_roots::{Selection,Scope};
use crate::s3_data_pack_head::Head;
use anyhow::{ensure,Context,Result};
use cloudsync_base::remote_recycle::{inventory_cursor,inventory_cursor_parts,RecycledGroupOrigin};
use serde::{Deserialize,Serialize};
use std::collections::BTreeMap;

pub const REFERENCE_PAGE_ROWS:u16=128;
const REFERENCE_PAGE_BYTES:usize=700*1024;
const ORIGIN:&str="cloudsync_owned_pack_reference";

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="query",rename_all="snake_case",deny_unknown_fields)]
pub enum ReferencePageQuery{
 HistoryVersions{logical_id:Option<String>},
 HistoryMember{logical_id:String,version_token:String},
 TrashGroups,
 TrashMembers{group_token:String},
}
impl ReferencePageQuery{
 pub fn validate(&self)->Result<()>{
  match self{
   Self::HistoryVersions{logical_id}=>ensure!(logical_id.as_deref().is_none_or(exact_token),"invalid reference logical ID"),
   Self::HistoryMember{logical_id,version_token}=>ensure!(exact_token(logical_id)&&exact_token(version_token),"invalid reference history selection token"),
   Self::TrashMembers{group_token}=>ensure!(exact_token(group_token),"invalid reference group token"),
   _=>{}
  }Ok(())
 }
}
fn exact_token(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&s.bytes().any(|b|b!=b'0')}
fn token(value:impl Serialize)->Result<String>{
 let mut h=blake3::Hasher::new();serde_json::to_writer(&mut h,&value)?;Ok(h.finalize().to_hex().to_string())
}
// Catalog construction and authenticated wire decode canonicalize by
// (logical_id,revision); all successor planners preserve that ordering.
// Borrow the exact contiguous logical range, never allocate/sort a new Vec.
fn logical_range<'a>(refs:&'a [MemberReference],id:&str)->&'a [MemberReference]{
 let first=refs.partition_point(|r|r.member.identity.logical_id.as_str()<id);
 let end=first+refs[first..].partition_point(|r|r.member.identity.logical_id.as_str()==id);
 &refs[first..end]
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
#[serde(tag="kind",rename_all="snake_case")]
pub enum ReferenceMetadataRow{
 HistoryVersion{logical_id:String,version_token:String,relative:String,revision:u64,logical_bytes:u64},
 TrashGroup{group_token:String,relative:String,members:usize,stored_bytes:Option<u64>,recycled_unix_ms:Option<u64>},
 TrashMember{logical_id:String,member_token:String,relative:String,revision:u64,was_current:bool,logical_bytes:u64},
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
pub struct ReferenceMetadataPage{
 pub origin:RecycledGroupOrigin,
 pub reference_origin:&'static str,
 pub head_generation:u64,
 pub head_pointer_digest:String,
 pub complete_for_selected_scope:bool,
 pub rows:Vec<ReferenceMetadataRow>,
 pub next_cursor:Option<String>,
 pub selected_history_versions:usize,
 pub selected_trash_groups:usize,
 pub selected_trash_members:usize,
 pub content_preview_qualified:bool,
 pub restore_qualified:bool,
 pub permanent_delete_qualified:bool,
}
/// Test-only counters describe actual view work, not inferred timing or
/// allocations. They are compiled out of production.
#[cfg(any(test,feature="test-fixtures"))]
#[derive(Clone,Copy,Debug,Default)]
#[doc(hidden)] pub struct ReferencePageWork{
 pub census_records:usize,pub census_groups:usize,pub count_visits:usize,
 pub projection_visits:usize,pub group_token_checks:usize,pub candidate_rows:usize,
}
#[cfg(any(test,feature="test-fixtures"))]
std::thread_local!{static LAST_PAGE_WORK:std::cell::Cell<Option<ReferencePageWork>>=const{std::cell::Cell::new(None)};}
#[cfg(any(test,feature="test-fixtures"))]
#[doc(hidden)] pub fn take_reference_page_work()->Option<ReferencePageWork>{LAST_PAGE_WORK.with(|w|w.take())}

#[derive(Default)]
struct Group<'a>{total:usize,selected:usize,current:Option<&'a MemberReference>}
#[doc(hidden)] pub struct ScopedReferenceView<'a>{
 head:&'a Head,combined:&'a ReferenceManifest,selection:&'a Selection,scope:String,
 history:usize,groups:BTreeMap<&'a str,Group<'a>>,selected_members:usize,selected_groups:usize,
 first_history_at:Option<(usize,usize)>,
 #[cfg(any(test,feature="test-fixtures"))] group_token_checks:std::cell::Cell<usize>,
}
impl<'a> ScopedReferenceView<'a>{
 pub(crate) fn new(head:&'a Head,combined:&'a ReferenceManifest,selection:&'a Selection,actual_owner_scope:&str)->Result<Self>{
  Self::with_live_guard(head,combined,selection,actual_owner_scope,|_|Ok(()))
 }
 pub(crate) fn with_live_guard(head:&'a Head,combined:&'a ReferenceManifest,selection:&'a Selection,actual_owner_scope:&str,guard:impl FnMut(&MemberReference)->Result<()>)->Result<Self>{
  Self::with_live_guard_page(head,combined,selection,actual_owner_scope,None,guard)
 }
 /// When the caller already knows an exact global history page cursor,
 /// record just its raw slice offset during the required complete census.
 /// No extra reference index, retained snapshot/cache or additional scan.
 #[doc(hidden)] pub fn with_live_guard_page(head:&'a Head,combined:&'a ReferenceManifest,selection:&'a Selection,
    actual_owner_scope:&str,page_hint:Option<(&ReferencePageQuery,Option<&str>)>,
    mut guard:impl FnMut(&MemberReference)->Result<()>)->Result<Self>{
  ensure!(exact_token(actual_owner_scope)&&head.valid()&&head.manifest.generation==combined.manifest().generation,"reference metadata unknown owner/head");
  // Bind every cursor and member token to the same actual selected route.
  let scope=token(("CS/Pack/readonly-selected-scope/v1",actual_owner_scope,selection,&head.pointer_digest))?;
  let requested_history_offset=match page_hint{
   Some((query@ReferencePageQuery::HistoryVersions{logical_id:None},cursor))=>{
    let i=if let Some(cursor)=cursor{
     let(index,digest)=inventory_cursor_parts(cursor)?;
     ensure!(token(("CS/Pack/readonly-page/v1",&scope,(query,index)))?==digest,
       "reference page owner/head/selection changed");
     usize::try_from(index)?
    }else{0};
    Some(i)
   },
   _=>None,
  };
  let mut out=Self{head,combined,selection,scope,history:0,groups:BTreeMap::new(),selected_members:0,selected_groups:0,first_history_at:None,#[cfg(any(test,feature="test-fixtures"))]group_token_checks:std::cell::Cell::new(0)};
  for (raw_index,r) in combined.catalog().references().iter().enumerate(){
   if r.class==ReferenceClass::Live{guard(r)?;}
   let included=out.included(r)?;
   match &r.class{
    ReferenceClass::History if included=>{
     if requested_history_offset==Some(out.history){out.first_history_at=Some((out.history,raw_index));}
     out.history+=1;
    },
    ReferenceClass::Trash{group_id,was_current}=>{
     let g=out.groups.entry(group_id.as_str()).or_default();
     g.total+=1;if included{g.selected+=1;out.selected_members+=1}
     if *was_current{ensure!(g.current.replace(r).is_none(),"multiple reference group current members");}
    },
    _=>{}
   }
  }
  if let Some(offset)=requested_history_offset{
   ensure!(offset<=out.history,"reference metadata page offset");
   if offset==out.history{out.first_history_at=Some((offset,combined.catalog().references().len()));}
   ensure!(out.first_history_at.is_some(),"reference history cursor census incomplete");
  }
  for g in out.groups.values(){
   ensure!(g.current.is_some()&&(g.selected==0||g.selected==g.total),"reference selected recycle group incomplete");
   if g.selected>0{out.selected_groups+=1;}
  }
  Ok(out)
 }
 fn included(&self,r:&MemberReference)->Result<bool>{Ok(self.selection.classify(&r.relative,false).map_err(|e|anyhow::anyhow!("reference selection: {e:?}"))?==Scope::Include)}
 #[doc(hidden)] pub fn counts(&self)->(usize,usize,usize){(self.history,self.selected_groups,self.selected_members)}
 fn correlate(&self,domain:&str,value:impl Serialize)->Result<String>{token((domain,&self.scope,value))}
 fn group_token(&self,id:&str,current:&MemberReference)->Result<String>{
  self.correlate("CS/Pack/readonly-group/v1",(id,&current.member.identity.logical_id,current.member.identity.logical_revision))
 }
 fn member_token(&self,r:&MemberReference)->Result<String>{
  self.correlate("CS/Pack/readonly-member/v1",(&r.member.identity.logical_id,r.member.identity.logical_revision,&r.class,&r.member.identity.plain_digest))
 }
 fn group_for_token(&self,wanted:&str)->Result<(&str,&Group<'a>)>{
  for(id,g)in &self.groups{
   #[cfg(any(test,feature="test-fixtures"))] if g.selected>0{self.group_token_checks.set(self.group_token_checks.get()+1);}
   if g.selected>0&&self.group_token(id,g.current.context("reference current missing")?)?==wanted{return Ok((*id,g))}
  }
  anyhow::bail!("reference group token absent, stale or outside selection")
 }
 fn history_row(&self,r:&MemberReference)->Result<ReferenceMetadataRow>{
  Ok(ReferenceMetadataRow::HistoryVersion{logical_id:r.member.identity.logical_id.clone(),version_token:self.member_token(r)?,relative:r.relative.clone(),revision:r.member.identity.logical_revision,logical_bytes:r.member.identity.plain_len})
 }
 #[doc(hidden)] pub fn page(&self,query:&ReferencePageQuery,cursor:Option<&str>,limit:u16)->Result<ReferenceMetadataPage>{
  query.validate()?;ensure!((1..=REFERENCE_PAGE_ROWS).contains(&limit),"reference metadata page limit");
  #[cfg(any(test,feature="test-fixtures"))] let(mut count_visits,mut projection_visits,mut candidate_rows)=(0usize,0usize,0usize);
  #[cfg(any(test,feature="test-fixtures"))] self.group_token_checks.set(0);
  // Resolve each scoped query once against the same authenticated view.
  // Global census/live projection above remains complete, including every
  // group; only this second-stage row projection is bounded more tightly.
  let refs=self.combined.catalog().references();
  let mut query_refs=refs;
  let mut exact_history=None;
  let mut trash_id=None;
  let total=match query{
   ReferencePageQuery::HistoryVersions{logical_id:None}=>self.history,
   ReferencePageQuery::HistoryVersions{logical_id:Some(id)}=>{
    query_refs=logical_range(refs,id);
    let mut seen=false;let mut count=0;
    for r in query_refs{
     #[cfg(any(test,feature="test-fixtures"))]{count_visits+=1;}
     if self.included(r)?{seen=true;if r.class==ReferenceClass::History{count+=1;}}
    }
    ensure!(seen,"reference history logical ID absent or outside selected scope");count
   },
   ReferencePageQuery::HistoryMember{logical_id,version_token}=>{
    query_refs=logical_range(refs,logical_id);
    for r in query_refs{
     #[cfg(any(test,feature="test-fixtures"))]{count_visits+=1;}
     if r.class==ReferenceClass::History&&self.included(r)?&&self.member_token(r)?==*version_token{
      ensure!(exact_history.replace(r).is_none(),"multiple reference history member tokens");
     }
    }
    ensure!(exact_history.is_some(),"reference history member token absent or stale");1
   },
   ReferencePageQuery::TrashGroups=>self.selected_groups,
   ReferencePageQuery::TrashMembers{group_token}=>{
    let(id,g)=self.group_for_token(group_token)?;
    let current=g.current.context("reference current missing")?;
    query_refs=logical_range(refs,&current.member.identity.logical_id);
    trash_id=Some(id);
    g.total
   },
  };
  // Existing cursor wire and digest are unchanged. No earlier or later
  // Head, owner, selection or query can resume against this new view.
  let start=if let Some(cursor)=cursor{
   let(index,digest)=inventory_cursor_parts(cursor)?;
   ensure!(self.correlate("CS/Pack/readonly-page/v1",(query,index))?==digest,"reference page owner/head/selection changed");
   usize::try_from(index)?
  }else{0};
  ensure!(start<=total,"reference metadata page offset");
  let mut rows=Vec::with_capacity((limit as usize).min(total-start));
  let mut seen=0usize;let mut bytes=0usize;
  let mut push=|row:ReferenceMetadataRow|->Result<bool>{
   #[cfg(any(test,feature="test-fixtures"))]{candidate_rows+=1;}
   if rows.len()==limit as usize{return Ok(false)}
   let size=serde_json::to_vec(&row)?.len().saturating_add(1);
   ensure!(size<=REFERENCE_PAGE_BYTES,"reference metadata row exceeds response budget");
   if bytes.saturating_add(size)>REFERENCE_PAGE_BYTES{return Ok(false)}
   bytes+=size;rows.push(row);Ok(true)
  };
  match query{
   ReferencePageQuery::HistoryVersions{..}=>{
    // If exact global history hint was authenticated during census, the
    // page starts at the discovered raw offset instead of replaying skip.
    if matches!(query,ReferencePageQuery::HistoryVersions{logical_id:None}){
     if let Some((offset,raw_index))=self.first_history_at{
      if offset==start{query_refs=&refs[raw_index..];seen=start;}
     }
    }
    for r in query_refs{
     #[cfg(any(test,feature="test-fixtures"))]{projection_visits+=1;}
     if r.class!=ReferenceClass::History||!self.included(r)?{continue}
     if seen<start{seen+=1;continue}
     if !push(self.history_row(r)?)?{break}
    }
   },
   ReferencePageQuery::HistoryMember{..}=>{
    if start==0{
     let r=exact_history.context("reference history member missing")?;
     #[cfg(any(test,feature="test-fixtures"))]{projection_visits+=1;}
     ensure!(push(self.history_row(r)?)?,"reference exact history row exceeds budget");
    }
   },
   ReferencePageQuery::TrashGroups=>{
    for(id,g)in &self.groups{
     #[cfg(any(test,feature="test-fixtures"))]{projection_visits+=1;}
     if g.selected==0{continue}
     if seen<start{seen+=1;continue}
     let current=g.current.context("reference current missing")?;
     if !push(ReferenceMetadataRow::TrashGroup{group_token:self.group_token(id,current)?,relative:current.relative.clone(),members:g.total,stored_bytes:None,recycled_unix_ms:None})?{break}
    }
   },
   ReferencePageQuery::TrashMembers{..}=>{
    let id=trash_id.context("reference group selection missing")?;
    for r in query_refs{
     #[cfg(any(test,feature="test-fixtures"))]{projection_visits+=1;}
     let ReferenceClass::Trash{group_id,was_current}=&r.class else{continue};
     if group_id!=id{continue}
     if seen<start{seen+=1;continue}
     if !push(ReferenceMetadataRow::TrashMember{logical_id:r.member.identity.logical_id.clone(),member_token:self.member_token(r)?,relative:r.relative.clone(),revision:r.member.identity.logical_revision,was_current:*was_current,logical_bytes:r.member.identity.plain_len})?{break}
    }
   },
  }
  let end=start.checked_add(rows.len()).context("reference metadata page overflow")?;
  ensure!(end<=total&&(end==total||end>start),"reference selected metadata page incomplete");
  let next_cursor=if end<total{let i=u64::try_from(end)?;Some(inventory_cursor(i,&self.correlate("CS/Pack/readonly-page/v1",(query,i))?)?)}else{None};
  #[cfg(any(test,feature="test-fixtures"))] LAST_PAGE_WORK.with(|w|w.set(Some(ReferencePageWork{census_records:self.combined.catalog().references().len(),census_groups:self.groups.len(),count_visits,projection_visits,group_token_checks:self.group_token_checks.get(),candidate_rows})));
  Ok(ReferenceMetadataPage{origin:RecycledGroupOrigin::Managed,reference_origin:ORIGIN,head_generation:self.head.manifest.generation,
   head_pointer_digest:self.head.pointer_digest.clone(),complete_for_selected_scope:true,rows,next_cursor,
   selected_history_versions:self.history,selected_trash_groups:self.selected_groups,selected_trash_members:self.selected_members,
   content_preview_qualified:false,restore_qualified:false,permanent_delete_qualified:false})
 }
}

#[cfg(test)]
mod projection_token_compatibility_tests{
 use super::*;
 #[test]
 fn streaming_token_preserves_previous_json_commitment()->Result<()>{
  let scope="09".repeat(32);
  let query=ReferencePageQuery::HistoryVersions{logical_id:Some("ab".repeat(32))};
  let input=("CS/Pack/readonly-page/v1",&scope,(&query,4096u64));
  assert_eq!(token(input)?,blake3::hash(&serde_json::to_vec(&input)?).to_hex().to_string());
  Ok(())
 }
}
