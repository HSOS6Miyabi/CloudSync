//! Read-only namespace classification before generic reserved-name filters.
//! The name alone never proves ownership. Unknown/missing/replaced owned
//! evidence must become a conflict, not hidden data or a cleanup grant.
use super::*;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum ManagementNamespaceKind{History,Trash}
impl ManagementNamespaceKind{
 fn module(self)->&'static str{match self{Self::History=>"remote_history",Self::Trash=>"remote_recycle_root"}}
 fn table(self)->&'static str{match self{Self::History=>"remote_history_root",Self::Trash=>"remote_recycle_root"}}
 fn name(self)->&'static str{match self{Self::History=>cloudsync_base::remote_history::HISTORY_ROOT,Self::Trash=>cloudsync_base::remote_recycle::RECYCLE_ROOT}}
}
/// Adapter supplies actual selected remote-root and live marker observation,
/// not a lookup guessed from the name. Positive owner receipt must match it.
pub(crate) enum ManagementRootObservation{Absent{actual_absence:[u8;32]},History(ScopeProof),Trash(TrashRootProof),PresentUnqualified,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum ManagementRootState{Absent,Owned,ConflictHold}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum ManagementPathRoute{Ordinary,OwnedInternal,ConflictHold}
/// Does not create a schema, marker, directory or operation; can run before
/// workspace management policy generation 1. This is scan presentation
/// authority only; mutating operations still require actual per-operation
/// owner and transport qualification with exact held root.
pub(crate) fn classify_observed_management_root(conn:&Connection,scope:[u8;32],owner:[u8;32],actual_root_id:&str,kind:ManagementNamespaceKind,observed:&ManagementRootObservation)->Result<ManagementRootState>{
 ensure!(scope!=[0;32]&&owner!=[0;32]&&identity(actual_root_id),"management root actual owner absent");
 if matches!(observed,ManagementRootObservation::PresentUnqualified|ManagementRootObservation::Unknown){return Ok(ManagementRootState::ConflictHold)}
 let schema:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_versions')",[],|r|r.get(0))?;
 let module:Option<i64>=if schema{conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[kind.module()],|r|r.get(0)).optional()?}else{None};
 let table:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",[kind.table()],|r|r.get(0))?;
 if module.is_none(){
  return Ok(if !table&&matches!(observed,ManagementRootObservation::Absent{actual_absence} if *actual_absence!=[0;32]){ManagementRootState::Absent}else{ManagementRootState::ConflictHold})
 }
 if module!=Some(1)||!table{return Ok(ManagementRootState::ConflictHold)}
 // Fixed internal table names only; no user input in SQL source.
 let row:Option<(String,i64,Option<Vec<u8>>,Option<String>)>=conn.query_row(&format!("SELECT owner,phase,proof,proof_b3 FROM {} WHERE scope=?1",kind.table()),params![hex(scope)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
 let Some((saved_owner,phase,raw,b3))=row else{return Ok(if matches!(observed,ManagementRootObservation::Absent{actual_absence} if *actual_absence!=[0;32]){ManagementRootState::Absent}else{ManagementRootState::ConflictHold})};
 if saved_owner!=hex(owner)||phase!=2{return Ok(ManagementRootState::ConflictHold)}
 let (Some(raw),Some(b3))=(raw,b3) else{return Ok(ManagementRootState::ConflictHold)};
 let exact=match(kind,observed){
  (ManagementNamespaceKind::History,ManagementRootObservation::History(actual))=>actual.root_id==actual_root_id&&decode::<ScopeProof>(&raw,&b3)?==*actual,
  (ManagementNamespaceKind::Trash,ManagementRootObservation::Trash(actual))=>actual.root_id==actual_root_id&&decode::<TrashRootProof>(&raw,&b3)?==*actual,
  _=>false
 };
 Ok(if exact{ManagementRootState::Owned}else{ManagementRootState::ConflictHold})
}
/// Call before generic SDK .cloudsync* reserved filtering. A nested or
/// differently-cased unknown root is never silently classified as owned;
/// a provider with verified equivalent canonical names may canonicalize
/// its actual root before invoking this portable policy.
pub(crate) fn classify_management_path(relative:&str,history:ManagementRootState,trash:ManagementRootState)->ManagementPathRoute{
 for(index,segment)in relative.split('/').enumerate(){
  let candidate=if segment.eq_ignore_ascii_case(ManagementNamespaceKind::History.name()){Some((ManagementNamespaceKind::History,history))}
   else if segment.eq_ignore_ascii_case(ManagementNamespaceKind::Trash.name()){Some((ManagementNamespaceKind::Trash,trash))}else{None};
  if let Some((kind,state))=candidate{return if index==0&&segment==kind.name()&&state==ManagementRootState::Owned{ManagementPathRoute::OwnedInternal}else{ManagementPathRoute::ConflictHold}}
 }
 ManagementPathRoute::Ordinary
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn reserved_name_is_not_ownership(){
  use ManagementRootState::*;use ManagementPathRoute as R;
  assert_eq!(classify_management_path(".cloudsync-history/file",Owned,Absent),R::OwnedInternal);
  assert_eq!(classify_management_path(".cloudsync-history/file",ConflictHold,Absent),R::ConflictHold);
  assert_eq!(classify_management_path(".cloudsync-trash/file",Owned,Absent),R::ConflictHold);
  assert_eq!(classify_management_path("other/.cloudsync-history/file",Owned,Owned),R::ConflictHold);
  assert_eq!(classify_management_path(".CloudSync-History/file",Owned,Owned),R::ConflictHold);
  assert_eq!(classify_management_path("ordinary/.config",Absent,Absent),R::Ordinary);
 }
}
