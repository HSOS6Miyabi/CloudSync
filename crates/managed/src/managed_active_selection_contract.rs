//! Prospective active Managed selection review/record boundary.
//! Separate from catalog-only saved drafts, existing default synchronization,
//! and backend authorization. No store writes, activation, CLI, or engine caller.
use anyhow::{ensure,Result};
use serde::{Serialize,Deserialize};
use cloudsync_base::allow_roots::Selection;
use crate::managed_local_profile::{
  ManagedSession,ManagedWorkspaceContext,ManagedWorkspaceSelectionDraft,ManagedWorkspaceSelectionPreview,
};
const INPUT_LIMIT:usize=1024*1024;
pub(crate) const ACTIVE_RECORD_LIMIT:usize=INPUT_LIMIT+65536;
pub(crate) const ACTIVE_REVISION_LIMIT:u64=4096;
pub(crate) const ACTIVE_PREFIX:&str=".cloudsync-managed-active-selection-v1-";
fn hex(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn blake3_hex(raw:&[u8])->String{blake3::hash(raw).to_hex().to_string()}
fn context_ok(c:&ManagedWorkspaceContext)->bool{
 c.schema==1&&c.catalog.schema==1&&c.catalog.generation>0&&hex(&c.catalog.profile_scope)&&hex(&c.local_inventory)
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum ActivationIntent{
 ActivateSelected,
 RestoreAll,
}
fn intent_for(selection:&Selection)->Result<ActivationIntent>{
 match selection{
  Selection::Only(roots) if !roots.is_empty()&&roots.iter().all(|r|!r.is_empty())=>Ok(ActivationIntent::ActivateSelected),
  Selection::All=>Ok(ActivationIntent::RestoreAll),
  _=>anyhow::bail!("managed active scope supports reviewed nonempty roots or explicit all"),
 }
}
fn parse_draft(raw:&[u8])->Result<ManagedWorkspaceSelectionDraft>{
 ensure!(raw.len()<=INPUT_LIMIT,"managed active review input exceeds bound");
 let draft:ManagedWorkspaceSelectionDraft=serde_json::from_slice(raw).map_err(|_|anyhow::anyhow!("invalid managed active review input"))?;
 ensure!(context_ok(&draft.context),"invalid managed active review context");
 intent_for(&draft.selection)?;Ok(draft)
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReviewReceipt{
 pub context:ManagedWorkspaceContext,
 pub active_revision:u64,
 pub prior_digest:Option<String>,
 pub submitted_blake3:String,
 pub review_blake3:String,
 pub intent:ActivationIntent,
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActivationConfirmation{
 pub expected_revision:u64,
 pub receipt:ReviewReceipt,
}
// This opaque observation is constructed from the actual current session
// only. Client JSON/receipt alone cannot mint it. The future caller must
// retain the existing sync lock from re-review through publication/readback.
pub(crate) struct ReviewedScope{
 receipt:ReviewReceipt,
 selection:Selection,
 preview:ManagedWorkspaceSelectionPreview,
}
impl ReviewedScope{
 pub(crate) fn observe(session:&ManagedSession,submitted:&[u8],prior:Option<&ActiveSelectionRecord>)->Result<Self>{
    let draft=parse_draft(submitted)?;
    // Actual profile, authority, authenticated catalog and repeated workspace
    // inventory verification in the existing read-only preview path.
    let preview=session.preview_workspace_selection(draft.clone())?;
    Self::from_observed_preview(submitted,draft,preview,prior)
 }
 fn from_observed_preview(submitted:&[u8],draft:ManagedWorkspaceSelectionDraft,preview:ManagedWorkspaceSelectionPreview,prior:Option<&ActiveSelectionRecord>)->Result<Self>{
    ensure!(draft.context==preview.context&&context_ok(&preview.context)&&!preview.selection_commit&&!preview.synced_or_deleted,"managed active review does not match current observation");
    let intent=intent_for(&draft.selection)?;
    let canonical=draft.selection.checked().map_err(|_|anyhow::anyhow!("invalid managed active selection"))?;
    ensure!(canonical==preview.selection&&intent_for(&canonical)?==intent,"managed active review canonical selection mismatch");
    // Digest includes exact side-specific preview counts, canonical selection,
    // full local-profile/catalog context and mutation flags. Raw submitted
    // bytes have their own independent hash so equivalent JSON isn't silently
    // substituted after a person has reviewed a concrete proposal.
    if let Some(old)=prior{old.check_shape()?;ensure!(old.reviewed.catalog.profile_scope==preview.context.catalog.profile_scope,"managed active selection profile changed");}
    let active_revision=prior.map_or(0,|r|r.revision);let prior_digest=prior.map(|r|r.digest.clone());
    let review_bytes=serde_json::to_vec(&("CloudSync/managed-active-selection-review-v1",active_revision,&prior_digest,&preview))?;
    ensure!(review_bytes.len()<=ACTIVE_RECORD_LIMIT,"managed active review exceeds bound");
    let receipt=ReviewReceipt{context:preview.context.clone(),active_revision,prior_digest,submitted_blake3:blake3_hex(submitted),review_blake3:blake3_hex(&review_bytes),intent};
    Ok(Self{receipt,selection:canonical,preview})
 }
 pub(crate) fn receipt(&self)->&ReviewReceipt{&self.receipt}
 pub(crate) fn preview(&self)->&ManagedWorkspaceSelectionPreview{&self.preview}
 // A candidate record is not active. A future independently reviewed
 // immutable no-replace CAS store must publish it under existing sync.lock
 // and verify exact durable history/identity before the engine can consume.
 pub(crate) fn successor(&self,confirmation:&ActivationConfirmation,prior:Option<&ActiveSelectionRecord>)->Result<ActiveSelectionRecord>{
    ensure!(confirmation.receipt==self.receipt,"managed active selection requires re-review");
    if let Some(old)=prior{old.check_shape()?;ensure!(old.reviewed.catalog.profile_scope==self.receipt.context.catalog.profile_scope,"managed active selection profile changed");}
    if self.receipt.intent==ActivationIntent::RestoreAll{ensure!(prior.is_some_and(|old|old.intent==ActivationIntent::ActivateSelected),"managed full scope restoration requires selected active revision");}
    let revision=prior.map_or(0,|v|v.revision);
    ensure!(confirmation.expected_revision==revision&&self.receipt.active_revision==revision&&self.receipt.prior_digest.as_deref()==prior.map(|r|r.digest.as_str()),"managed active selection revision changed");
    let next=revision.checked_add(1).context("managed active revision overflow")?;
    ensure!(next<=ACTIVE_REVISION_LIMIT,"managed active revision bound");
    let mut candidate=ActiveSelectionRecord{schema:1,revision:next,reviewed:self.receipt.context.clone(),
       selection:self.selection.clone(),intent:self.receipt.intent,submitted_blake3:self.receipt.submitted_blake3.clone(),
       review_blake3:self.receipt.review_blake3.clone(),previous_digest:prior.map(|v|v.digest.clone()),digest:String::new()};
    candidate.digest=candidate.digest_for()?;candidate.check_link(prior)?;
    Ok(candidate)
 }
}
use anyhow::Context;
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActiveSelectionRecord{
 schema:u32,
 revision:u64,
 reviewed:ManagedWorkspaceContext,
 selection:Selection,
 intent:ActivationIntent,
 submitted_blake3:String,
 review_blake3:String,
 previous_digest:Option<String>,
 digest:String,
}
impl ActiveSelectionRecord{
 fn digest_for(&self)->Result<String>{
   let raw=serde_json::to_vec(&("CloudSync/managed-active-selection-record-v1",self.schema,self.revision,&self.reviewed,
       &self.selection,self.intent,&self.submitted_blake3,&self.review_blake3,&self.previous_digest))?;
   ensure!(raw.len()<=ACTIVE_RECORD_LIMIT,"managed active record exceeds bound");
   Ok(blake3::hash(&raw).to_hex().to_string())
 }
 fn check_shape(&self)->Result<()>{
   ensure!(self.schema==1&&self.revision>0&&self.revision<=ACTIVE_REVISION_LIMIT&&context_ok(&self.reviewed)
      &&hex(&self.submitted_blake3)&&hex(&self.review_blake3)&&hex(&self.digest)
      &&self.previous_digest.as_ref().is_none_or(|d|hex(d))&&(self.revision==1)==self.previous_digest.is_none()
      &&!(self.revision==1&&self.intent==ActivationIntent::RestoreAll),
      "invalid managed active selection record");
   ensure!(self.selection.clone().checked().map_err(|_|anyhow::anyhow!("invalid managed active selection"))?==self.selection
      &&intent_for(&self.selection)?==self.intent&&self.digest_for()?==self.digest,"managed active selection record mismatch");
   Ok(())
 }
 pub(crate) fn check_link(&self,prior:Option<&Self>)->Result<()>{
   self.check_shape()?;
   if let Some(old)=prior{old.check_shape()?;ensure!(self.reviewed.catalog.profile_scope==old.reviewed.catalog.profile_scope
       &&old.revision.checked_add(1)==Some(self.revision)&&self.previous_digest.as_ref()==Some(&old.digest)
       &&(self.intent!=ActivationIntent::RestoreAll||old.intent==ActivationIntent::ActivateSelected),"managed active selection history mismatch");}
   else{ensure!(self.revision==1&&self.previous_digest.is_none(),"managed active selection history gap");}
   Ok(())
 }
 pub(crate) fn decode_bounded(raw:&[u8])->Result<Self>{
   ensure!(raw.len()>0&&raw.len()<=ACTIVE_RECORD_LIMIT,"managed active selection record bound");
   let value:Self=serde_json::from_slice(raw).map_err(|_|anyhow::anyhow!("invalid managed active selection record"))?;
   value.check_shape()?;Ok(value)
 }
 // Reviewed generation/inventory prove activation-time review, not a
 // forever-frozen workspace. Normal admitted changes can legitimately advance
 // the catalog/inventory. Future engine must separately observe current
 // authority, current history, local/remote identities and pending operations.
 pub(crate) fn same_local_profile(&self,current:&ManagedWorkspaceContext)->bool{
   self.check_shape().is_ok()&&context_ok(current)&&self.reviewed.catalog.profile_scope==current.catalog.profile_scope
 }
 pub(crate) fn profile_scope(&self)->&str{&self.reviewed.catalog.profile_scope}
 pub(crate) fn revision(&self)->u64{self.revision}
 pub(crate) fn digest(&self)->&str{&self.digest}
 pub(crate) fn selection(&self)->&Selection{&self.selection}
}
#[cfg(test)]
mod tests{
 use super::*;
 use crate::managed_local_profile::{ManagedSelectionContext,ManagedWorkspacePresenceCounts};
 fn context(scope:char,generation:u64,local:char)->ManagedWorkspaceContext{
  ManagedWorkspaceContext{schema:1,catalog:ManagedSelectionContext{schema:1,profile_scope:scope.to_string().repeat(64),generation},local_inventory:local.to_string().repeat(64)}
 }
 fn review(c:ManagedWorkspaceContext,selection:Selection,prior:Option<&ActiveSelectionRecord>)->Result<ReviewedScope>{
   let draft=ManagedWorkspaceSelectionDraft{context:c.clone(),selection:selection.clone()};let submitted=serde_json::to_vec(&draft)?;
   let preview=ManagedWorkspaceSelectionPreview{context:c,selection:selection.checked().unwrap(),files:ManagedWorkspacePresenceCounts::default(),
      explicit_directories:ManagedWorkspacePresenceCounts::default(),selection_commit:false,synced_or_deleted:false};
   ReviewedScope::from_observed_preview(&submitted,draft,preview,prior)
 }
 #[test]
 fn active_selection_record_requires_exact_review_revision_and_profile()->Result<()>{
   let current=context('a',7,'b');let reviewed=review(current.clone(),Selection::Only(vec!["Shared/Child".into(),"SHARED".into()]),None)?;
   let confirm=ActivationConfirmation{expected_revision:0,receipt:reviewed.receipt().clone()};
   let first=reviewed.successor(&confirm,None)?;assert_eq!(first.revision(),1);assert_eq!(first.selection(),&Selection::Only(vec!["shared".into()]));
   let mut wrong=confirm.clone();wrong.receipt.submitted_blake3="0".repeat(64);assert!(reviewed.successor(&wrong,None).is_err());
   wrong=confirm.clone();wrong.receipt.review_blake3="0".repeat(64);assert!(reviewed.successor(&wrong,None).is_err());
   wrong=confirm.clone();wrong.expected_revision=1;assert!(reviewed.successor(&wrong,None).is_err());
   assert!(reviewed.successor(&confirm,Some(&first)).is_err());
   let mut stale_revision=confirm.clone();stale_revision.expected_revision=1;assert!(reviewed.successor(&stale_revision,Some(&first)).is_err());
   let same_preview_new_revision=review(current.clone(),Selection::Only(vec!["Shared/Child".into(),"SHARED".into()]),Some(&first))?;
   assert_eq!(reviewed.receipt().submitted_blake3,same_preview_new_revision.receipt().submitted_blake3);
   assert_ne!(reviewed.receipt().review_blake3,same_preview_new_revision.receipt().review_blake3);
   assert!(same_preview_new_revision.successor(&stale_revision,Some(&first)).is_err());
   let newer=context('a',8,'c');assert!(first.same_local_profile(&newer));assert!(!first.same_local_profile(&context('d',8,'c')));
   let next_review=review(newer,Selection::All,Some(&first))?;let next_confirm=ActivationConfirmation{expected_revision:1,receipt:next_review.receipt().clone()};
   let second=next_review.successor(&next_confirm,Some(&first))?;assert_eq!(second.revision(),2);assert_eq!(second.selection(),&Selection::All);
   assert!(second.check_link(Some(&first)).is_ok()&&second.check_link(None).is_err());
   let bytes=serde_json::to_vec(&second)?;assert_eq!(ActiveSelectionRecord::decode_bounded(&bytes)?,second);
   let obsolete=String::from_utf8(bytes)?.replace("submitted_blake3","submitted_sha256");
   assert!(ActiveSelectionRecord::decode_bounded(obsolete.as_bytes()).is_err());
   let mut corrupt=second.clone();corrupt.selection=Selection::Only(vec!["elsewhere".into()]);assert!(ActiveSelectionRecord::decode_bounded(&serde_json::to_vec(&corrupt)?).is_err());
   let mut first_all=second.clone();first_all.revision=1;first_all.previous_digest=None;first_all.digest=first_all.digest_for()?;
   assert!(ActiveSelectionRecord::decode_bounded(&serde_json::to_vec(&first_all)?).is_err());
   let mut consecutive_all=second.clone();consecutive_all.revision=3;consecutive_all.previous_digest=Some(second.digest.clone());consecutive_all.digest=consecutive_all.digest_for()?;
   assert!(consecutive_all.check_link(Some(&second)).is_err());
   Ok(())
 }
 #[test]
 fn active_selection_review_rejects_unsupported_or_stale_inputs()->Result<()>{
   let c=context('a',7,'b');let draft=ManagedWorkspaceSelectionDraft{context:c.clone(),selection:Selection::Only(vec![])};
   assert!(parse_draft(&serde_json::to_vec(&draft)?).is_err());assert!(parse_draft(&vec![b' ';INPUT_LIMIT+1]).is_err());
   let draft=ManagedWorkspaceSelectionDraft{context:c.clone(),selection:Selection::Only(vec!["Shared".into()])};let raw=serde_json::to_vec(&draft)?;
   assert!(parse_draft(&raw).is_ok());
   let preview=ManagedWorkspaceSelectionPreview{context:context('a',8,'b'),selection:Selection::Only(vec!["shared".into()]),
      files:ManagedWorkspacePresenceCounts::default(),explicit_directories:ManagedWorkspacePresenceCounts::default(),selection_commit:false,synced_or_deleted:false};
   assert!(ReviewedScope::from_observed_preview(&raw,draft,preview,None).is_err());
   Ok(())
 }
}
