// Detached test-only model. No native call, registration, persistence backend,
// exported ABI or production caller. "Durable CAS" is an abstract owner
// contract; the in-memory test double below does not establish real durability.
use super::{CurrentV4LayoutProof, PrimarySplit, primary_split, fresh_first_generation};
use anyhow::{ensure, Result};
use cloudsync_formats::large_file_streaming_chunk::LargeScaleLimits;

#[derive(Clone,Debug,PartialEq,Eq)]
struct PhysicalId { volume:u32, file:u64 }
impl PhysicalId {
    fn parse(s:&str)->Result<Self>{
        let (v,f)=s.split_once(':').ok_or_else(||anyhow::anyhow!("V4 intent physical ID"))?;
        ensure!(v.len()==8&&f.len()==16&&v.bytes().chain(f.bytes()).all(|x|
            x.is_ascii_digit()||(b'a'..=b'f').contains(&x)), "V4 intent canonical physical ID");
        let (volume,file)=(u32::from_str_radix(v,16)?,u64::from_str_radix(f,16)?);
        ensure!(volume!=0&&file!=0,"V4 intent zero physical ID");
        Ok(Self{volume,file})
    }
}
fn digest(s:&str)->bool{
    s.len()==64&&s.bytes().any(|x|x!=b'0')&&s.bytes().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(&x))
}
type Token=[u8;16];
fn nonzero(v:&Token)->bool{*v!=[0;16]}

// Future independently held native projection owner provides these fields.
// Not serde input; checks must be derived from actual empty ordinary NTFS
// root, no-delete ancestors, explicit current authorization and actual module.
#[derive(Clone,Debug,PartialEq,Eq)]
struct ProjectionWitness {
    root:PhysicalId, root_path:String, parent_chain_digest:String,
    policy_digest:String, owner_epoch:Token, registration_generation:Token,
    registry_fqid:String, module_file_id:String, module_blake3:String,
}
#[derive(Clone,Debug,PartialEq,Eq)]
struct Claim {
    source:PhysicalId,workspace:PhysicalId,repository:PhysicalId,
    binding:cloudsync_base::allow_roots::Binding, repo_id:String,
    profile_digest:String, baseline_digest:String,catalog_digest:String,pending_digest:String,
    revision:u64, catalog_generation:u64, logical_id:String, path:String,proposal_id:String,storage_id:String,
    logical_bytes:u64,logical_digest:String,manifest_digest:String,census_digest:String,terminal_digest:String,
    parts:u32,wire_bytes:u64,wire_digest:String,
    projection:ProjectionWitness,
}
impl Claim {
    // Only called from the genuine callback-scoped proof with a current
    // independent owner requalification; this record is descriptive not a grant.
    fn from_current(proof:&CurrentV4LayoutProof<'_>,projection:ProjectionWitness)->Result<Self>{
        ensure!(fresh_first_generation(proof.generation(),proof.previous_catalog_seal_digest(),proof.previous_baseline_digest()),
            "fresh V3 registration never accepts a successor generation");
        let row=proof.row();let manifest=proof.manifest();
        let Some(PrimarySplit{parts,wire_bytes})=primary_split(&manifest.data_group)? else{
            anyhow::bail!("V4 intent actual primary split absent");
        };
        ensure!(proof.actual_split()&&parts==proof.data_parts()&&wire_bytes==proof.data_wire_bytes()&&
            manifest.version==4&&manifest.proposal_id==row.proposal_id&&manifest.logical_name==row.path&&
            manifest.logical_blake3==row.logical_digest&&manifest.logical_bytes==row.logical_bytes,
            "V4 intent current manifest association");
        let claim=Self{
            source:PhysicalId::parse(proof.source_file_id())?,
            workspace:PhysicalId::parse(proof.workspace_file_id())?,
            repository:PhysicalId::parse(proof.repository_file_id())?,
            binding:manifest.binding.clone(),repo_id:manifest.repo_id.clone(),
            profile_digest:proof.profile_digest().into(),baseline_digest:proof.baseline_digest().into(),
            catalog_digest:proof.catalog_seal_digest().into(),pending_digest:proof.pending_digest().into(),
            // Exact current proof API is the first-generation-only route; successor
            // proof/version requires its own reviewed constructor and predecessor bind.
            revision:row.selection_revision,catalog_generation:1,logical_id:row.logical_id.clone(),path:row.path.clone(),
            proposal_id:row.proposal_id.clone(),storage_id:row.storage_id.clone(),logical_bytes:row.logical_bytes,
            logical_digest:row.logical_digest.clone(),manifest_digest:row.sealed_manifest_digest.clone(),
            census_digest:row.physical_census_digest.clone(),terminal_digest:row.terminal_receipt_digest.clone(),
            parts,wire_bytes,wire_digest:manifest.data_group.wire_blake3.clone(),projection,
        };
        claim.validate()?;Ok(claim)
    }
    fn validate(&self)->Result<()>{
        ensure!([&self.source,&self.workspace,&self.repository,&self.projection.root].iter().all(|id|id.volume!=0&&id.file!=0), "V4 intent zero physical ID");
        ensure!(self.source!=self.workspace&&self.source!=self.repository&&self.workspace!=self.repository&&
            self.projection.root!=self.source&&self.projection.root!=self.workspace&&
            self.projection.root!=self.repository,"V4 intent projection must be distinct physical root");
        ensure!(self.projection.root.volume!=0&&self.projection.root.file!=0&&
            self.revision!=0&&self.catalog_generation==1&&self.parts>=2&&self.parts<=LargeScaleLimits::standard_large().max_data_parts&&
            self.wire_bytes>0&&self.logical_bytes>0&& !self.path.is_empty()&&
            !self.projection.root_path.is_empty()&&!self.projection.registry_fqid.is_empty()&&
            !self.projection.module_file_id.is_empty()&&nonzero(&self.projection.owner_epoch)&&
            nonzero(&self.projection.registration_generation),"V4 intent missing current scope");
        for s in [&self.repo_id,&self.profile_digest,&self.baseline_digest,&self.catalog_digest,
            &self.pending_digest,&self.logical_id,&self.proposal_id,&self.storage_id,&self.logical_digest,
            &self.manifest_digest,&self.census_digest,&self.terminal_digest,&self.wire_digest,
            &self.projection.parent_chain_digest,&self.projection.policy_digest,&self.projection.module_blake3]{
            ensure!(digest(s),"V4 intent malformed digest");
        }
        Ok(())
    }
}
#[derive(Clone,Debug,PartialEq,Eq)]
struct RegistrationReadback {
    root:PhysicalId,generation:Token,fqid:String,
    registry_exact:bool, winrt_by_id_exact:bool, winrt_by_folder_exact:bool, cf_exact:bool,
    definition_ids:[u8;7], module_file_id:String,module_blake3:String,
}
impl RegistrationReadback {
    fn matches(&self,claim:&Claim)->bool{
        let p=&claim.projection;
        self.root==p.root&&self.generation==p.registration_generation&&self.fqid==p.registry_fqid&&
            self.registry_exact&&self.winrt_by_id_exact&&self.winrt_by_folder_exact&&self.cf_exact&&
            self.definition_ids==[1,2,3,4,5,6,7]&&
            self.module_file_id==p.module_file_id&&self.module_blake3==p.module_blake3
    }
}
#[derive(Clone,Debug,PartialEq,Eq)]
enum State {
    Prepared,
    Armed { attempt:Token },
    Uncertain { attempt:Token },
    RegisteredObserved { attempt:Token, observed:RegistrationReadback },
}
#[derive(Clone,Debug,PartialEq,Eq)]
struct Record { format:u32, intent:Token, version:u64, claim:Claim, state:State }
impl Record {
    fn prepared(intent:Token,claim:Claim)->Result<Self>{
        ensure!(nonzero(&intent),"V4 intent ID absent");claim.validate()?;
        Ok(Self{format:1,intent,version:1,claim,state:State::Prepared})
    }
    fn next(&self,state:State)->Result<Self>{
        let version=self.version.checked_add(1).ok_or_else(||anyhow::anyhow!("V4 intent version exhausted"))?;
        Ok(Self{format:self.format,intent:self.intent,version,claim:self.claim.clone(),state})
    }
    fn pending_attempt(&self)->Option<Token>{
        match &self.state {State::Armed{attempt}|State::Uncertain{attempt}=>Some(*attempt),_=>None}
    }
}
#[derive(Debug,PartialEq,Eq)]
enum Cas { Committed, Mismatch, Unknown }
// Future owner must implement atomic authenticated compare-and-swap under the
// exact current profile/root/selection lease, crash-durable before Committed.
// Before command exposure, a durable namespace must prevent duplicate intents
// for the same projection root/registration generation; there is no such backend here.
trait DurableIntentOwner {
    // Atomic unique insert by intent and exact projection root/generation.
    // Unknown insert also quarantines this namespace; a new intent ID is not a retry grant.
    fn insert_unique(&mut self,prepared:&Record)->Cas;
    // Unknown must quarantine this intent/projection across reopen until
    // independent durable observation. An unchanged Prepared read alone is never permission.
    fn compare_and_swap(&mut self,expected:&Record,next:&Record)->Cas;
    fn read_exact(&mut self,intent:Token)->Result<Option<Record>>;
}
// Future real owner must independently obtain this current claim from live
// CurrentV4LayoutProof and actual new root, not from a stored Record or JSON.
#[derive(Clone,Copy)]
enum Phase { FreshBeforeIntent, FreshBeforeArm, FreshArmed, RegistrationReadback }
trait CurrentClaimOwner {
    fn observe_current(&mut self,phase:Phase)->Result<Claim>;
    fn read_registration(&mut self)->Result<RegistrationReadback>;
}
// Move-only one-shot permission in the pure model. Actual native dispatch
// is absent; a future caller must have a contemporaneous real held owner loan.
struct DispatchPermit { armed:Record }
enum ArmDecision { Denied, StickyHold, Permit(DispatchPermit) }
fn prepare_once(store:&mut impl DurableIntentOwner,owner:&mut impl CurrentClaimOwner,intent:Token,claim:Claim)->Result<Cas>{
    let prepared=Record::prepared(intent,claim)?;
    if owner.observe_current(Phase::FreshBeforeIntent)?!=prepared.claim{return Ok(Cas::Mismatch)}
    let outcome=store.insert_unique(&prepared);
    if outcome!=Cas::Committed{return Ok(outcome)}
    if !store.read_exact(intent).is_ok_and(|record|record.as_ref()==Some(&prepared)){return Ok(Cas::Unknown)}
    Ok(Cas::Committed)
}
fn arm_once(store:&mut impl DurableIntentOwner,owner:&mut impl CurrentClaimOwner,
    expected:&Record,attempt:Token)->Result<ArmDecision>{
    if expected.format!=1||!nonzero(&expected.intent)||expected.state!=State::Prepared||expected.version!=1||!nonzero(&attempt)||attempt==expected.intent{
        return Ok(ArmDecision::Denied);
    }
    expected.claim.validate()?;
    if owner.observe_current(Phase::FreshBeforeArm)?!=expected.claim||store.read_exact(expected.intent)?.as_ref()!=Some(expected){
        return Ok(ArmDecision::Denied);
    }
    let armed=expected.next(State::Armed{attempt})?;
    // Unknown CAS can mean already durable: never dispatch/replay from it.
    match store.compare_and_swap(expected,&armed){
        Cas::Unknown=>return Ok(ArmDecision::StickyHold),Cas::Mismatch=>return Ok(ArmDecision::Denied),Cas::Committed=>{}
    }
    if !store.read_exact(expected.intent).is_ok_and(|record|record.as_ref()==Some(&armed))||
        !owner.observe_current(Phase::FreshArmed).is_ok_and(|claim|claim==armed.claim){
        return Ok(ArmDecision::StickyHold);
    }
    Ok(ArmDecision::Permit(DispatchPermit{armed}))
}
fn retain_unknown(store:&mut impl DurableIntentOwner,permit:DispatchPermit)->Result<Cas>{
    let armed=permit.armed;
    let attempt=armed.pending_attempt().ok_or_else(||anyhow::anyhow!("V4 exact armed attempt missing"))?;
    let uncertain=armed.next(State::Uncertain{attempt})?;
    // Regardless of return value, never use this path to reset to Prepared.
    Ok(store.compare_and_swap(&armed,&uncertain))
}
// Read-only native recovery (future actual owner), followed by exact durable
// observation CAS. Never generates a new attempt or writes the OS registration.
fn record_observed(store:&mut impl DurableIntentOwner,owner:&mut impl CurrentClaimOwner,
    pending:&Record)->Result<Cas>{
    let Some(attempt)=pending.pending_attempt() else{return Ok(Cas::Mismatch)};
    if pending.format!=1||pending.version<2||!nonzero(&attempt)||!nonzero(&pending.intent){return Ok(Cas::Mismatch)}
    pending.claim.validate()?;
    if owner.observe_current(Phase::RegistrationReadback)?!=pending.claim||store.read_exact(pending.intent)?.as_ref()!=Some(pending){
        return Ok(Cas::Mismatch);
    }
    let observed=owner.read_registration()?;
    if !observed.matches(&pending.claim)||owner.observe_current(Phase::RegistrationReadback)?!=pending.claim{
        return Ok(Cas::Mismatch);
    }
    let next=pending.next(State::RegisteredObserved{attempt,observed})?;
    Ok(store.compare_and_swap(pending,&next))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Clone)]struct Memory { current:Record, unknown_after_commit:bool }
    impl DurableIntentOwner for Memory{
        fn insert_unique(&mut self,_:&Record)->Cas{Cas::Mismatch}
        fn compare_and_swap(&mut self,expected:&Record,next:&Record)->Cas{
            if &self.current!=expected{return Cas::Mismatch}
            self.current=next.clone();
            if self.unknown_after_commit{Cas::Unknown}else{Cas::Committed}
        }
        fn read_exact(&mut self,intent:Token)->Result<Option<Record>>{
            Ok((self.current.intent==intent).then(||self.current.clone()))
        }
    }
    pub(super) struct FakeOwner { current:Claim, pub(super) readback:RegistrationReadback }
    impl CurrentClaimOwner for FakeOwner{
        fn observe_current(&mut self,_:Phase)->Result<Claim>{Ok(self.current.clone())}
        fn read_registration(&mut self)->Result<RegistrationReadback>{Ok(self.readback.clone())}
    }
    pub(super) fn fixture()->(Record,FakeOwner){
        let id=|file|PhysicalId{volume:1,file};
        let hash=||"a".repeat(64);
        let projection=ProjectionWitness{root:id(4),root_path:"synthetic-new-root".into(),
            parent_chain_digest:hash(),policy_digest:hash(),owner_epoch:[1;16],registration_generation:[2;16],
            registry_fqid:"synthetic-FQID".into(),module_file_id:"synthetic-module".into(),module_blake3:hash()};
        let claim=Claim{source:id(1),workspace:id(2),repository:id(3),
            binding:cloudsync_base::allow_roots::Binding::new("local","fixture","root").unwrap(),repo_id:hash(),
            profile_digest:hash(),baseline_digest:hash(),catalog_digest:hash(),pending_digest:hash(),
            revision:1,catalog_generation:1,logical_id:hash(),path:"sample.bin".into(),proposal_id:hash(),storage_id:hash(),
            logical_bytes:13,logical_digest:hash(),manifest_digest:hash(),census_digest:hash(),terminal_digest:hash(),
            parts:2,wire_bytes:21,wire_digest:hash(),projection};
        let p=&claim.projection;
        let readback=RegistrationReadback{root:p.root.clone(),generation:p.registration_generation,fqid:p.registry_fqid.clone(),
            registry_exact:true,winrt_by_id_exact:true,winrt_by_folder_exact:true,cf_exact:true,
            definition_ids:[1,2,3,4,5,6,7],module_file_id:p.module_file_id.clone(),module_blake3:p.module_blake3.clone()};
        (Record::prepared([3;16],claim.clone()).unwrap(),FakeOwner{current:claim,readback})
    }
    struct EmptyMemory { current:Option<Record> }
    impl DurableIntentOwner for EmptyMemory{
        fn insert_unique(&mut self,prepared:&Record)->Cas{
            if self.current.is_some(){return Cas::Mismatch}
            self.current=Some(prepared.clone());Cas::Committed
        }
        fn compare_and_swap(&mut self,expected:&Record,next:&Record)->Cas{
            if self.current.as_ref()!=Some(expected){return Cas::Mismatch}
            self.current=Some(next.clone());Cas::Committed
        }
        fn read_exact(&mut self,intent:Token)->Result<Option<Record>>{
            Ok(self.current.as_ref().filter(|r|r.intent==intent).cloned())
        }
    }
    #[test]
    fn v4_id7_intent_unique_preparation_is_not_registration(){
        let (prepared,mut owner)=fixture();let mut store=EmptyMemory{current:None};
        owner.current.projection.policy_digest="b".repeat(64);
        assert_eq!(prepare_once(&mut store,&mut owner,prepared.intent,prepared.claim.clone()).unwrap(),Cas::Mismatch);
        assert!(store.current.is_none());
        owner.current=prepared.claim.clone();
        assert_eq!(prepare_once(&mut store,&mut owner,prepared.intent,prepared.claim.clone()).unwrap(),Cas::Committed);
        assert_eq!(store.current.as_ref(),Some(&prepared));
        assert_eq!(prepare_once(&mut store,&mut owner,[7;16],prepared.claim.clone()).unwrap(),Cas::Mismatch);
        assert_eq!(store.current.as_ref(),Some(&prepared));
    }
    #[test]
    fn v4_id7_intent_requires_distinct_root_and_one_shot_cas(){
        let (prepared,mut owner)=fixture();
        let mut wrong=prepared.claim.clone();wrong.projection.root=wrong.workspace.clone();assert!(wrong.validate().is_err());
        let mut store=Memory{current:prepared.clone(),unknown_after_commit:false};
        owner.current.revision+=1;assert!(matches!(arm_once(&mut store,&mut owner,&prepared,[4;16]).unwrap(),ArmDecision::Denied));
        assert_eq!(store.current,prepared);
        owner.current=prepared.claim.clone();
        let ArmDecision::Permit(first)=arm_once(&mut store,&mut owner,&prepared,[4;16]).unwrap() else{panic!("expected exact permit")};
        assert!(matches!(arm_once(&mut store,&mut owner,&prepared,[5;16]).unwrap(),ArmDecision::Denied));
        assert_eq!(retain_unknown(&mut store,first).unwrap(),Cas::Committed);
        let pending=store.current.clone();
        assert!(matches!(pending.state,State::Uncertain{attempt} if attempt==[4;16]));
        assert!(matches!(arm_once(&mut store,&mut owner,&pending,[5;16]).unwrap(),ArmDecision::Denied));
        owner.readback.definition_ids[6]=6;
        assert_eq!(record_observed(&mut store,&mut owner,&pending).unwrap(),Cas::Mismatch);
        assert_eq!(store.current,pending);
        owner.readback.definition_ids[6]=7;
        assert_eq!(record_observed(&mut store,&mut owner,&pending).unwrap(),Cas::Committed);
        assert!(matches!(store.current.state,State::RegisteredObserved{attempt,..} if attempt==[4;16]));
        assert!(matches!(arm_once(&mut store,&mut owner,&prepared,[5;16]).unwrap(),ArmDecision::Denied));
    }
    #[test]
    fn v4_id7_unknown_cas_retains_arm_without_dispatch_or_replay(){
        let (prepared,mut owner)=fixture();let mut store=Memory{current:prepared.clone(),unknown_after_commit:true};
        assert!(matches!(arm_once(&mut store,&mut owner,&prepared,[4;16]).unwrap(),ArmDecision::StickyHold));
        let pending=store.current.clone();
        assert!(matches!(pending.state,State::Armed{attempt} if attempt==[4;16]));
        store.unknown_after_commit=false;
        assert!(matches!(arm_once(&mut store,&mut owner,&prepared,[5;16]).unwrap(),ArmDecision::Denied));
        assert!(matches!(arm_once(&mut store,&mut owner,&pending,[5;16]).unwrap(),ArmDecision::Denied));
        owner.readback.cf_exact=false;
        assert_eq!(record_observed(&mut store,&mut owner,&pending).unwrap(),Cas::Mismatch);
        assert_eq!(store.current,pending);
    }
}

#[path = "managed_streaming_catalog_v4_explorer_successor_intent.rs"]
mod successor_intent;
