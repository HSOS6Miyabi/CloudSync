// Separate successor-only existing-registration intent. Compiled only through
// the existing test-only bridge. No Register, Connect, native SetAsync or ACK.
// A gen2 layout is never a fresh-root request. New projection root registration
// from gen2 would need an entirely separate user admission not modeled here.
use super::{Claim,PhysicalId,Record,RegistrationReadback,State,Token,digest,nonzero};
use super::super::{CurrentV4LayoutProof,primary_split};
use anyhow::{ensure,Result};

#[derive(Clone,Debug,PartialEq,Eq)]
struct PriorItemAck {
    // Existing independently durable registration plus actual per-item ACK,
    // not a catalog baseline or registration result alone.
    registration:Record,
    displayed_file:PhysicalId,
    displayed_relative_path:String,
    full_item_ack_digest:String,
}
#[derive(Clone,Debug,PartialEq,Eq)]
enum DesiredSplit { Present {parts:u32,wire_bytes:u64},Absent }
#[derive(Clone,Debug,PartialEq,Eq)]
struct ExistingRootSuccessorClaim {
    prior_catalog_digest:String,prior_baseline_digest:String,
    current_catalog_digest:String,current_baseline_digest:String,current_pending_digest:String,
    current_manifest_digest:String,current_census_digest:String,current_terminal_digest:String,
    current_proposal_id:String,current_storage_id:String,current_logical_digest:String,
    current_logical_bytes:u64,current_wire_digest:String,
    profile_digest:String,revision:u64,logical_id:String,path:String,
    binding:cloudsync_base::allow_roots::Binding,repo_id:String,
    source:PhysicalId,workspace:PhysicalId,repository:PhysicalId,
    display_root:PhysicalId,display_file:PhysicalId,display_relative_path:String,
    registration_generation:Token,registration_fqid:String,
    current_policy_digest:String,expected_prior_item_ack:String,
    generation:u64,desired:DesiredSplit,
}
impl ExistingRootSuccessorClaim {
    // Future independently qualified current owner must bind displayed identity
    // and current policy to this proof, not derive them from cap/config/stored
    // strings. This creates an observation model, not an OS dispatch grant.
    fn from_current(proof:&CurrentV4LayoutProof<'_>,display_root:PhysicalId,
        display_file:PhysicalId,display_relative_path:String,registration_generation:Token,
        registration_fqid:String,current_policy_digest:String,expected_prior_item_ack:String)->Result<Self>{
        ensure!(proof.generation()==2,"V4 successor intent only generation2");
        let prior_catalog=proof.previous_catalog_seal_digest().ok_or_else(||anyhow::anyhow!("missing predecessor catalog"))?;
        let prior_baseline=proof.previous_baseline_digest().ok_or_else(||anyhow::anyhow!("missing predecessor baseline"))?;
        let row=proof.row();let manifest=proof.manifest();
        ensure!(manifest.version==4&&manifest.proposal_id==row.proposal_id&&manifest.logical_name==row.path&&
            manifest.logical_bytes==row.logical_bytes&&manifest.logical_blake3==row.logical_digest,
            "V4 successor actual row/manifest association");
        let split=primary_split(&manifest.data_group)?;
        ensure!(proof.actual_split()==split.is_some()&&proof.data_wire_bytes()==manifest.data_group.wire_bytes,
            "V4 successor actual split classification mismatch");
        let desired=if let Some(s)=split{
            ensure!(s.parts==proof.data_parts(),"V4 successor actual split count mismatch");
            DesiredSplit::Present{parts:s.parts,wire_bytes:s.wire_bytes}
        }else{ensure!(proof.data_parts()==1,"V4 successor nonsplit count mismatch");DesiredSplit::Absent};
        Ok(Self{prior_catalog_digest:prior_catalog.into(),prior_baseline_digest:prior_baseline.into(),
            current_catalog_digest:proof.catalog_seal_digest().into(),current_baseline_digest:proof.baseline_digest().into(),
            current_pending_digest:proof.pending_digest().into(),current_manifest_digest:row.sealed_manifest_digest.clone(),
            current_census_digest:row.physical_census_digest.clone(),current_terminal_digest:row.terminal_receipt_digest.clone(),
            current_proposal_id:row.proposal_id.clone(),current_storage_id:row.storage_id.clone(),
            current_logical_digest:row.logical_digest.clone(),current_logical_bytes:row.logical_bytes,
            current_wire_digest:manifest.data_group.wire_blake3.clone(),profile_digest:proof.profile_digest().into(),
            revision:row.selection_revision,logical_id:row.logical_id.clone(),path:row.path.clone(),
            binding:manifest.binding.clone(),repo_id:manifest.repo_id.clone(),
            source:PhysicalId::parse(proof.source_file_id())?,workspace:PhysicalId::parse(proof.workspace_file_id())?,
            repository:PhysicalId::parse(proof.repository_file_id())?,display_root,display_file,display_relative_path,
            registration_generation,registration_fqid,current_policy_digest,expected_prior_item_ack,generation:2,desired})
    }
    fn validate_existing(&self,prior:&PriorItemAck,live:&RegistrationReadback)->Result<()>{
        let r=&prior.registration;let old:&Claim=&r.claim;
        let State::RegisteredObserved{attempt,observed}=&r.state else{anyhow::bail!("V4 prior root registration not observed")};
        old.validate()?;
        ensure!(r.format==1&&r.version>=3&&nonzero(attempt)&&old.catalog_generation==1&&self.generation==2&&
            observed.matches(old)&&live==observed&&self.display_root==old.projection.root&&
            self.registration_generation==old.projection.registration_generation&&self.registration_fqid==old.projection.registry_fqid,
            "V4 successor cannot re-register or use different root");
        ensure!(self.display_file==prior.displayed_file&&self.display_file!=self.display_root&&
            self.display_file!=self.source&&self.display_file!=self.workspace&&self.display_file!=self.repository&&
            self.display_file.volume!=0&&self.display_file.file!=0&&self.source.volume!=0&&self.source.file!=0&&
            self.display_relative_path==prior.displayed_relative_path&&!self.display_relative_path.is_empty()&&
            self.expected_prior_item_ack==prior.full_item_ack_digest&&nonzero(&self.registration_generation),
            "V4 successor current display item or prior ACK mismatch");
        ensure!(self.workspace==old.workspace&&self.repository==old.repository&&
            self.logical_id==old.logical_id&&self.path==old.path&&self.binding==old.binding&&self.repo_id==old.repo_id&&
            self.profile_digest==old.profile_digest&&self.revision==old.revision&&
            self.current_policy_digest==old.projection.policy_digest,
            "V4 successor current owner/policy mismatch");
        ensure!(self.prior_catalog_digest==old.catalog_digest&&self.prior_baseline_digest==old.baseline_digest&&
            self.current_catalog_digest!=old.catalog_digest&&self.current_baseline_digest!=old.baseline_digest&&
            self.current_pending_digest!=old.pending_digest&&self.current_manifest_digest!=old.manifest_digest&&
            self.current_census_digest!=old.census_digest&&
            self.current_terminal_digest!=old.terminal_digest&&self.current_proposal_id!=old.proposal_id&&
            self.current_storage_id!=old.storage_id,
            "V4 successor predecessor or actual replacement evidence mismatch");
        for s in [&self.prior_catalog_digest,&self.prior_baseline_digest,&self.current_catalog_digest,
            &self.current_baseline_digest,&self.current_pending_digest,&self.current_manifest_digest,
            &self.current_census_digest,&self.current_terminal_digest,&self.current_proposal_id,
            &self.current_storage_id,&self.current_logical_digest,&self.current_wire_digest,
            &self.expected_prior_item_ack,&self.current_policy_digest]{
            ensure!(digest(s),"V4 successor malformed current/previous digest");
        }
        match self.desired{
            DesiredSplit::Present{parts,wire_bytes}=>ensure!(parts>=2&&parts<=cloudsync_formats::large_file_streaming_chunk::LargeScaleLimits::standard_large().max_data_parts&&wire_bytes>0,"V4 successor split shape"),
            DesiredSplit::Absent=>{},
        }
        Ok(())
    }
}
#[derive(Debug,PartialEq,Eq)]
enum ExistingRootIntentDecision { ReviewKeepSplit, ReviewRemoveSplit }
// Only future independent owner provides a current claim and exact already
// registered root plus prior actual per-item ACK. No issuer implementation.
trait ExistingRootSuccessorOwner {
    fn observe_current(&mut self)->Result<ExistingRootSuccessorClaim>;
    fn read_existing_registration(&mut self)->Result<RegistrationReadback>;
    fn read_prior_item_ack(&mut self)->Result<PriorItemAck>;
}
fn review_existing_root_successor(owner:&mut impl ExistingRootSuccessorOwner)->Result<ExistingRootIntentDecision>{
    let current=owner.observe_current()?;
    let registration=owner.read_existing_registration()?;
    let prior=owner.read_prior_item_ack()?;
    current.validate_existing(&prior,&registration)?;
    ensure!(owner.observe_current()?==current&&owner.read_existing_registration()?==registration&&
        owner.read_prior_item_ack()?==prior,"V4 successor current owner/registration/ACK drift");
    // Pure review: no registry action or item clear, no new root/re-register.
    match current.desired{
        DesiredSplit::Present{..}=>Ok(ExistingRootIntentDecision::ReviewKeepSplit),
        DesiredSplit::Absent=>Ok(ExistingRootIntentDecision::ReviewRemoveSplit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::tests;
    struct Synthetic {claim:ExistingRootSuccessorClaim,prior:PriorItemAck,registration:RegistrationReadback}
    impl ExistingRootSuccessorOwner for Synthetic{
       fn observe_current(&mut self)->Result<ExistingRootSuccessorClaim>{Ok(self.claim.clone())}
       fn read_existing_registration(&mut self)->Result<RegistrationReadback>{Ok(self.registration.clone())}
       fn read_prior_item_ack(&mut self)->Result<PriorItemAck>{Ok(self.prior.clone())}
    }
    fn fixture()->Synthetic{
        let (prepared,owner)=tests::fixture();
        let observed=owner.readback;
        let old=&prepared.claim;let p=&old.projection;
        let prior_ack="c".repeat(64);let file=PhysicalId{volume:1,file:5};
        let claim=ExistingRootSuccessorClaim{prior_catalog_digest:old.catalog_digest.clone(),prior_baseline_digest:old.baseline_digest.clone(),
            current_catalog_digest:"b".repeat(64),current_baseline_digest:"b".repeat(64),current_pending_digest:"b".repeat(64),
            current_manifest_digest:"b".repeat(64),current_census_digest:"b".repeat(64),current_terminal_digest:"b".repeat(64),
            current_proposal_id:"b".repeat(64),current_storage_id:"b".repeat(64),current_logical_digest:"b".repeat(64),
            current_logical_bytes:20,current_wire_digest:"b".repeat(64),profile_digest:old.profile_digest.clone(),
            revision:old.revision,logical_id:old.logical_id.clone(),path:old.path.clone(),binding:old.binding.clone(),repo_id:old.repo_id.clone(),
            source:old.source.clone(),workspace:old.workspace.clone(),repository:old.repository.clone(),display_root:p.root.clone(),
            display_file:file.clone(),display_relative_path:"sample.bin".into(),registration_generation:p.registration_generation,
            registration_fqid:p.registry_fqid.clone(),current_policy_digest:p.policy_digest.clone(),expected_prior_item_ack:prior_ack.clone(),
            generation:2,desired:DesiredSplit::Present{parts:2,wire_bytes:39}};
        let armed=prepared.next(State::Armed{attempt:[4;16]}).unwrap();
        let registration=armed.next(State::RegisteredObserved{attempt:[4;16],observed:observed.clone()}).unwrap();
        let prior=PriorItemAck{registration,displayed_file:file,displayed_relative_path:"sample.bin".into(),full_item_ack_digest:prior_ack};
        Synthetic{claim,prior,registration:observed}
    }
    #[test]
    fn v4_gen2_existing_root_review_never_authorizes_fresh_registration(){
        let mut f=fixture();assert_eq!(review_existing_root_successor(&mut f).unwrap(),ExistingRootIntentDecision::ReviewKeepSplit);
        f.claim.display_root.file+=9;assert!(review_existing_root_successor(&mut f).is_err());
        f=fixture();f.claim.generation=1;assert!(review_existing_root_successor(&mut f).is_err());
        f=fixture();f.registration.definition_ids[6]=6;assert!(review_existing_root_successor(&mut f).is_err());
    }
    #[test]
    fn v4_gen2_remove_review_requires_exact_predecessor_and_same_displayed_item(){
        let mut f=fixture();f.claim.desired=DesiredSplit::Absent;
        assert_eq!(review_existing_root_successor(&mut f).unwrap(),ExistingRootIntentDecision::ReviewRemoveSplit);
        f.claim.prior_baseline_digest="d".repeat(64);assert!(review_existing_root_successor(&mut f).is_err());
        f=fixture();f.claim.desired=DesiredSplit::Absent;f.claim.expected_prior_item_ack="d".repeat(64);assert!(review_existing_root_successor(&mut f).is_err());
        f=fixture();f.claim.display_file.file+=1;assert!(review_existing_root_successor(&mut f).is_err());
        f=fixture();f.claim.current_manifest_digest=f.prior.registration.claim.manifest_digest.clone();assert!(review_existing_root_successor(&mut f).is_err());
    }
}
