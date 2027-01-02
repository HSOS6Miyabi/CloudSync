//! Detached append-only WPS Data/preview head protocol model.
//! A provider without conditional create/replace cannot implement an atomic
//! distributed CAS merely by naming heads or polling listings. Two exact
//! authenticated stable observations support a read candidate, NOT authority
//! to write, overwrite, delete, GC or elect a winner. Live publication stays
//! HOLD until provider unique-object/no-replace admission is proven. No
//! provider caller, account, filesystem mutation or old catalog migration.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use protocol_digest::{Digest,Sha1};
use std::{collections::{BTreeMap,BTreeSet},io::Read,sync::Arc,time::{Duration,Instant}};

const MAX_HEADS:usize=4096;
const MAX_OBJECTS:usize=4096;
const MAX_CENSUS_OBJECT_REFS:usize=65536;
const MAX_HEAD_BYTES:usize=1024*1024;
fn lower_hex(s:&str,n:usize)->bool{
    s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum Namespace { Data, Preview }
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HeadScope {
    pub(crate) binding:String,pub(crate) namespace:Namespace,pub(crate) group:i64,
    pub(crate) root:i64,pub(crate) head_folder:i64,pub(crate) object_folder:i64,
}
impl HeadScope {
    fn validate(&self)->Result<()>{
        ensure!(lower_hex(&self.binding,64)&&self.group>0&&self.root>0&&self.head_folder>0
            &&self.object_folder>0&&self.root!=self.head_folder&&self.root!=self.object_folder
            &&self.head_folder!=self.object_folder,"WPS exact append-only namespace unavailable");
        Ok(())
    }
}
/// Caller must derive these limits from its explicit trusted local/transport
/// quota. No fixed 1 GiB ceiling; valid large objects can be admitted only
/// within a finite authorized aggregate and duration. A blocking Read must
/// still have an independently enforced transport timeout: pure code checks
/// before/after each read and never accepts an expired result.
#[derive(Clone,Copy,Debug)]
pub(crate) struct ReadLimits{
    pub(crate) max_object_bytes:u64,pub(crate) max_total_bytes:u64,
    pub(crate) max_reads:usize,pub(crate) max_duration:Duration,
}
pub(crate) struct ReadBudget {
    limits:ReadLimits,identity:Arc<()>,deadline:Instant,last_check:Instant,
    reserved:u64,observed:u64,count:usize,round:u64,retired:bool,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct RoundProof{identity:Arc<()>,number:u64}
impl ReadBudget {
    pub(crate) fn new(limits:ReadLimits)->Result<Self>{Self::new_at(limits,Instant::now())}
    fn new_at(limits:ReadLimits,now:Instant)->Result<Self>{
        ensure!(limits.max_object_bytes>0&&limits.max_total_bytes>limits.max_object_bytes
            &&limits.max_reads>0&&limits.max_reads<=MAX_CENSUS_OBJECT_REFS+2*MAX_HEADS
            &&!limits.max_duration.is_zero()&&limits.max_duration<=Duration::from_secs(86400),
            "WPS explicit read budget invalid");
        let deadline=now.checked_add(limits.max_duration).context("WPS read deadline overflow")?;
        Ok(Self{limits,identity:Arc::new(()),deadline,last_check:now,reserved:0,observed:0,count:0,round:0,retired:false})
    }
    fn check_at(&mut self,now:Instant)->Result<()>{
        if now<self.last_check||now>=self.deadline{self.retired=true}
        self.last_check=now;
        ensure!(!self.retired,"WPS read budget retired or expired");Ok(())
    }
    fn check(&mut self)->Result<()>{self.check_at(Instant::now())}
    pub(crate) fn begin_snapshot(&mut self)->Result<RoundProof>{
        self.check()?;self.round=self.round.checked_add(1).context("WPS snapshot round overflow")?;
        Ok(RoundProof{identity:self.identity.clone(),number:self.round})
    }
    fn owns(&self,round:&RoundProof)->bool{Arc::ptr_eq(&self.identity,&round.identity)&&round.number>0&&round.number<=self.round}
    fn reserve(&mut self,round:&RoundProof,bytes:u64)->Result<()>{
        self.check()?;
        // Reserve an additional byte for exact EOF probe before any read.
        let total=self.reserved.checked_add(bytes).and_then(|v|v.checked_add(1));
        if !self.owns(round)||round.number!=self.round||bytes>self.limits.max_object_bytes
            ||self.count>=self.limits.max_reads||total.is_none_or(|n|n>self.limits.max_total_bytes){
            self.retired=true;anyhow::bail!("WPS pre-read object/count/aggregate extent exceeds budget");
        }
        self.reserved=total.unwrap();self.count+=1;Ok(())
    }
    fn observe(&mut self,bytes:usize)->Result<()>{
        let total=self.observed.checked_add(bytes as u64);
        if total.is_none_or(|v|v>self.reserved||v>self.limits.max_total_bytes){
            self.retired=true;anyhow::bail!("WPS actual read extent exceeds admitted budget");
        }
        self.observed=total.unwrap();self.check()
    }
    fn retire_on<T>(&mut self,result:Result<T>)->Result<T>{
        if result.is_err(){self.retired=true} result
    }
}
/// Exact current provider-generated object identity, not just a filename.
/// A future live owner must acquire and retain a separate verified readback
/// on that exact ID/version/parent and group. A listing alone is insufficient.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObjectRef {
    pub(crate) group:i64,pub(crate) parent:i64,pub(crate) id:i64,pub(crate) version:i64,
    pub(crate) name:String,pub(crate) bytes:u64,pub(crate) blake3:String,pub(crate) sha1:String,
}
impl ObjectRef {
    fn validate(&self,scope:&HeadScope,parent:i64)->Result<()>{
        ensure!(self.group==scope.group&&self.parent==parent&&self.id>0&&self.version>0
            &&self.id!=scope.root&&self.id!=scope.head_folder&&self.id!=scope.object_folder
            &&cloudsync_base::model::valid_path(&self.name)&&!self.name.contains('/')
            &&lower_hex(&self.blake3,64)&&lower_hex(&self.sha1,40),"WPS immutable object identity unqualified");
        Ok(())
    }
}
/// Private proof constructor: verify the exact caller-held immutable stream
/// through a fixed 64 KiB buffer, exact extent+EOF and both digests. Caller
/// must prove current authenticated metadata/handle and keep it held.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct HeldObject{reference:ObjectRef,round:RoundProof}
impl HeldObject {
    pub(crate) fn qualify(scope:&HeadScope,budget:&mut ReadBudget,round:&RoundProof,reference:ObjectRef,mut wire:impl Read)->Result<Self>{
        let result=(||->Result<Self>{
            scope.validate()?;reference.validate(scope,scope.object_folder)?;
            budget.reserve(round,reference.bytes)?;
            let mut b3=blake3::Hasher::new();let mut s1=Sha1::new();
            let mut left=reference.bytes;let mut buffer=[0u8;65536];
            while left!=0{
                let n=(left.min(buffer.len() as u64)) as usize;
                budget.check()?;
                let got=wire.read(&mut buffer[..n])?;
                budget.observe(got)?;
                ensure!(got>0,"WPS immutable object shorter than extent");
                b3.update(&buffer[..got]);s1.update(&buffer[..got]);left-=got as u64;
            }
            let mut extra=[0u8;1];budget.check()?;let got=wire.read(&mut extra)?;
            budget.observe(got)?;ensure!(got==0,"WPS immutable object extent changed");
            ensure!(b3.finalize().to_hex().as_str()==reference.blake3&&::hex::encode(s1.finalize())==reference.sha1,
                "WPS immutable object readback differs");
            Ok(Self{reference,round:round.clone()})
        })();
        budget.retire_on(result)
    }
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HeadBody {
    schema:u8,scope:HeadScope,operation:String,generation:u64,
    parent_head:Option<String>,objects:Vec<ObjectRef>,
}
impl HeadBody {
    /// Caller supplies a fresh unpredictable 128-bit operation nonce. This
    /// only proposes a name, not a remotely reserved identity. The provider
    /// may still race, alias or replace a name; do NOT perform writes based
    /// on this deterministic model.
    pub(crate) fn proposal(scope:HeadScope,operation:&str,generation:u64,
        parent_head:Option<String>,mut objects:Vec<ObjectRef>)->Result<Self>{
        objects.sort_by_key(|o|o.id);
        let body=Self{schema:1,scope,operation:operation.into(),generation,parent_head,objects};
        body.validate()?;Ok(body)
    }
    fn validate(&self)->Result<()>{
        self.scope.validate()?;
        ensure!(self.schema==1&&lower_hex(&self.operation,32)&&self.generation>0
            &&self.objects.len()<=MAX_OBJECTS,"WPS append head shape invalid");
        match &self.parent_head{
            None=>ensure!(self.generation==1,"WPS genesis generation differs"),
            Some(parent)=>ensure!(self.generation>1&&lower_hex(parent,64),"WPS append parent invalid"),
        }
        let mut prev=0;let mut names=BTreeSet::new();
        for object in &self.objects{
            object.validate(&self.scope,self.scope.object_folder)?;
            ensure!(object.id>prev&&names.insert(object.name.to_lowercase()),"WPS duplicate immutable payload identity");
            prev=object.id;
        }
        Ok(())
    }
    pub(crate) fn proposed_name(&self)->String{format!("head-{}.json",self.operation)}
    pub(crate) fn scope(&self)->&HeadScope{&self.scope}
    pub(crate) fn generation(&self)->u64{self.generation}
    pub(crate) fn parent_head(&self)->Option<&str>{self.parent_head.as_deref()}
    pub(crate) fn objects(&self)->&[ObjectRef]{&self.objects}
    pub(crate) fn operation(&self)->&str{&self.operation}
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedHead { body:HeadBody, tag:String }
fn head_tag(key:&[u8;32],body:&HeadBody)->Result<blake3::Hash>{
    body.validate()?;
    let canonical=serde_json::to_vec(body)?;
    ensure!(canonical.len()<=MAX_HEAD_BYTES,"WPS head body exceeds bound");
    let mut h=blake3::Hasher::new_keyed(key);h.update(b"CloudSync/WPS/append-only-head/v1\0");h.update(&canonical);
    Ok(h.finalize())
}
pub(crate) fn seal_proposal(key:&[u8;32],body:HeadBody)->Result<Vec<u8>>{
    let tag=head_tag(key,&body)?.to_hex().to_string();
    let bytes=serde_json::to_vec(&SealedHead{body,tag})?;
    ensure!(bytes.len()<=MAX_HEAD_BYTES,"WPS sealed head exceeds bound");Ok(bytes)
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct ObservedHead {
    reference:ObjectRef, digest:String, tag:String, body:HeadBody, round:RoundProof,
}
impl ObservedHead {
    pub(crate) fn reference(&self)->&ObjectRef{&self.reference}
    pub(crate) fn digest(&self)->&str{&self.digest}
    pub(crate) fn body(&self)->&HeadBody{&self.body}
    /// Actual held head bytes and independently observed payloads. The
    /// ordered payload census must exactly match the authenticated head;
    /// provider-generated ID and version are retained distinct from name.
    pub(crate) fn qualify(scope:&HeadScope,key:&[u8;32],budget:&mut ReadBudget,round:&RoundProof,
        reference:ObjectRef,mut wire:impl Read,mut payloads:Vec<HeldObject>)->Result<Self>{
        let result=(||->Result<Self>{
            scope.validate()?;reference.validate(scope,scope.head_folder)?;
            ensure!(reference.bytes<=MAX_HEAD_BYTES as u64,"WPS head extent differs");
            budget.reserve(round,reference.bytes)?;
            let mut bytes=Vec::with_capacity(reference.bytes as usize);
            let mut left=reference.bytes;let mut buf=[0u8;65536];
            while left!=0{
                budget.check()?;let n=left.min(buf.len() as u64) as usize;
                let got=wire.read(&mut buf[..n])?;budget.observe(got)?;
                ensure!(got>0,"WPS head body shorter than extent");bytes.extend_from_slice(&buf[..got]);left-=got as u64;
            }
            let mut extra=[0u8;1];budget.check()?;let got=wire.read(&mut extra)?;
            budget.observe(got)?;ensure!(got==0,"WPS head body longer than extent");
            let digest=blake3::hash(&bytes).to_hex().to_string();
            ensure!(digest==reference.blake3&&::hex::encode(Sha1::digest(&bytes))==reference.sha1,
                "WPS head actual readback digest differs");
            let sealed:SealedHead=serde_json::from_slice(&bytes)?;
            let canonical=serde_json::to_vec(&sealed)?;
            ensure!(canonical==bytes&&sealed.body.scope==*scope,"WPS exact head envelope or scope differs");
            ensure!(lower_hex(&sealed.tag,64),"WPS head authentication tag invalid");
            let supplied=blake3::Hash::from_hex(&sealed.tag).context("WPS head authentication tag invalid")?;
            ensure!(supplied==head_tag(key,&sealed.body)?&&reference.name==sealed.body.proposed_name(),
                "WPS authenticated head identity differs");
            ensure!(payloads.iter().all(|p|budget.owns(&p.round)&&p.round.number==round.number),
                "WPS held payload proof belongs to a different observation round");
            payloads.sort_by_key(|p|p.reference.id);
            ensure!(payloads.into_iter().map(|p|p.reference).eq(sealed.body.objects.iter().cloned()),
                "WPS authenticated payload census differs from held readbacks");
            Ok(Self{reference,digest,tag:sealed.tag,body:sealed.body,round:round.clone()})
        })();
        budget.retire_on(result)
    }
}
/// Two separately acquired complete exact terminal observations of only the
/// dedicated head namespace. Caller must HOLD on any unknown/foreign entry,
/// incomplete pagination or missing held readback. Complete is a historical
/// statement, not an atomic provider generation or lock.
pub(crate) struct HeadSnapshot {
    pub(crate) complete:bool,pub(crate) unknown_entries:bool,pub(crate) heads:Vec<ObservedHead>,pub(crate) round:RoundProof,
}
fn qualified_set(scope:&HeadScope,key:&[u8;32],budget:&ReadBudget,snapshot:HeadSnapshot)->Result<BTreeMap<String,ObservedHead>>{
    scope.validate()?;
    ensure!(budget.owns(&snapshot.round)&&snapshot.complete&&!snapshot.unknown_entries&&snapshot.heads.len()<=MAX_HEADS,
        "WPS head census incomplete or unknown");
    let mut map=BTreeMap::new();let mut ids=BTreeSet::new();let mut ops=BTreeSet::new();let mut names=BTreeSet::new();
    // Reuse of an immutable payload across append heads is allowed only for
    // the exact same actual provider ID+version+stored bytes and name.
    let mut payload_ids:BTreeMap<i64,ObjectRef>=BTreeMap::new();
    let mut payload_names:BTreeMap<String,i64>=BTreeMap::new();
    let mut refs=0usize;
    for head in snapshot.heads{
        ensure!(budget.owns(&head.round)&&head.round.number==snapshot.round.number,"WPS held head belongs to different observation round");
        refs=refs.checked_add(head.body.objects.len()).context("WPS append census ref count overflow")?;
        ensure!(refs<=MAX_CENSUS_OBJECT_REFS,"WPS append census ref count exceeds bound");
        let tag=blake3::Hash::from_hex(&head.tag).context("WPS retained head tag invalid")?;
        ensure!(head_tag(key,&head.body)?==tag,"WPS current authenticated head key differs");
        ensure!(head.body.scope==*scope&&ids.insert(head.reference.id)&&ops.insert(head.body.operation.clone())
            &&names.insert(head.reference.name.to_lowercase()),"WPS duplicate/aliased head identity");
        for object in &head.body.objects{
            if let Some(prior)=payload_ids.get(&object.id){ensure!(prior==object,"WPS immutable payload revision changed");}
            else{payload_ids.insert(object.id,object.clone());}
            if let Some(prior)=payload_names.insert(object.name.to_lowercase(),object.id){
                ensure!(prior==object.id,"WPS immutable payload namespace alias");
            }
        }
        ensure!(map.insert(head.digest.clone(),head).is_none(),"WPS duplicate authenticated head digest");
    }
    ensure!(ids.iter().all(|id|!payload_ids.contains_key(id)),"WPS head and payload ID alias");
    Ok(map)
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct KnownAnchor {
    pub(crate) digest:String,pub(crate) reference:ObjectRef,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) enum HeadReadObservation {
    EmptyObserved,
    SingleTipReadCandidate{digest:String,generation:u64},
    ConcurrentTipsHold{digests:Vec<String>},
}
/// Validate two stable, complete snapshots and a previously retained anchor.
/// Single tip is a read candidate ONLY; another writer may append unseen.
/// Concurrent tips are reported, never resolved by timestamps, generation,
/// listing order or a destructive head overwrite. No cleanup/GC authority.
pub(crate) fn inspect_heads(scope:&HeadScope,key:&[u8;32],budget:&mut ReadBudget,prior:Option<&KnownAnchor>,
    first:HeadSnapshot,second:HeadSnapshot)->Result<HeadReadObservation>{
    let result=(||->Result<HeadReadObservation>{
    budget.check()?;
    ensure!(budget.owns(&first.round)&&budget.owns(&second.round)&&first.round.number<second.round.number,
        "WPS independent ordered snapshot rounds unavailable");
    let a=qualified_set(scope,key,budget,first)?;let b=qualified_set(scope,key,budget,second)?;
    ensure!(a.len()==b.len()&&a.iter().all(|(id,head)|b.get(id).is_some_and(|other|
        head.reference==other.reference&&head.digest==other.digest&&head.tag==other.tag&&head.body==other.body)),
        "WPS append head census drift; retain");
    if let Some(prior)=prior{
        ensure!(a.get(&prior.digest).is_some_and(|head|head.reference==prior.reference),
            "WPS retained head anchor missing or replaced");
    }
    if a.is_empty(){budget.check()?;return Ok(HeadReadObservation::EmptyObserved)}
    let mut non_tips=BTreeSet::new();
    for head in a.values(){
        if let Some(parent)=&head.body.parent_head{
            let p=a.get(parent).context("WPS append parent absent; retain")?;
            ensure!(p.body.generation.checked_add(1)==Some(head.body.generation),"WPS append generation drift");
            non_tips.insert(parent.clone());
        }
    }
    let tips:Vec<_>=a.keys().filter(|id|!non_tips.contains(*id)).cloned().collect();
    ensure!(!tips.is_empty(),"WPS append graph invalid");
    if tips.len()!=1{budget.check()?;return Ok(HeadReadObservation::ConcurrentTipsHold{digests:tips})}
    let digest=tips[0].clone();
    let mut cursor=&digest;
    let mut reached=prior.is_none();
    loop{
        if prior.is_some_and(|p|p.digest==*cursor){reached=true}
        let head=a.get(cursor).context("WPS append chain incomplete")?;
        match &head.body.parent_head{Some(parent)=>cursor=parent,None=>break}
    }
    ensure!(reached,"WPS retained anchor not in observed tip ancestry");
    budget.check()?;
    Ok(HeadReadObservation::SingleTipReadCandidate{generation:a[&digest].body.generation,digest})
    })();
    budget.retire_on(result)
}

#[cfg(test)]
mod tests{
    use super::*;
    fn reference(parent:i64,id:i64,name:&str,bytes:&[u8])->ObjectRef{
        ObjectRef{group:7,parent,id,version:1,name:name.into(),bytes:bytes.len() as u64,
            blake3:blake3::hash(bytes).to_hex().to_string(),sha1: ::hex::encode(Sha1::digest(bytes))}
    }
    fn limits()->ReadLimits{ReadLimits{max_object_bytes:1024*1024,max_total_bytes:32*1024*1024,
        max_reads:200,max_duration:Duration::from_secs(60)}}
    struct StoredHead{reference:ObjectRef,bytes:Vec<u8>}
    fn snapshot(scope:&HeadScope,key:&[u8;32],budget:&mut ReadBudget,heads:&[&StoredHead],
        object:&ObjectRef,payload:&[u8])->Result<HeadSnapshot>{
        let round=budget.begin_snapshot()?;
        let mut actual=Vec::new();
        for head in heads{
            let proof=HeldObject::qualify(scope,budget,&round,object.clone(),payload)?;
            actual.push(ObservedHead::qualify(scope,key,budget,&round,head.reference.clone(),
                &head.bytes[..],vec![proof])?);
        }
        Ok(HeadSnapshot{complete:true,unknown_entries:false,heads:actual,round})
    }
    #[test]
    fn wps_append_only_heads_detect_concurrency_drift_and_no_rollback()->Result<()>{
        let scope=HeadScope{binding:"a".repeat(64),namespace:Namespace::Data,group:7,root:6,head_folder:8,object_folder:9};
        let key=[7u8;32];let payload=b"synthetic held payload";
        let obj=reference(9,101,"data-unique",payload);
        let make=|operation:&str,generation:u64,parent:Option<String>,id:i64|->Result<StoredHead>{
            let body=HeadBody::proposal(scope.clone(),operation,generation,parent,vec![obj.clone()])?;
            let name=body.proposed_name();let bytes=seal_proposal(&key,body)?;
            Ok(StoredHead{reference:reference(8,id,&name,&bytes),bytes})
        };
        let root=make(&"1".repeat(32),1,None,201)?;
        let first=make(&"2".repeat(32),2,Some(root.reference.blake3.clone()),202)?;
        let concurrent=make(&"3".repeat(32),2,Some(root.reference.blake3.clone()),203)?;
        let anchor=KnownAnchor{digest:root.reference.blake3.clone(),reference:root.reference.clone()};
        let newer_anchor=KnownAnchor{digest:first.reference.blake3.clone(),reference:first.reference.clone()};
        let inspect_pair=|left:&[&StoredHead],right:&[&StoredHead],prior:Option<&KnownAnchor>,current_key:&[u8;32]|->Result<HeadReadObservation>{
            let mut budget=ReadBudget::new(limits())?;
            let one=snapshot(&scope,&key,&mut budget,left,&obj,payload)?;
            let two=snapshot(&scope,&key,&mut budget,right,&obj,payload)?;
            inspect_heads(&scope,current_key,&mut budget,prior,one,two)
        };
        assert_eq!(inspect_pair(&[&root,&first],&[&first,&root],Some(&anchor),&key)?,
            HeadReadObservation::SingleTipReadCandidate{digest:first.reference.blake3.clone(),generation:2});
        assert!(matches!(inspect_pair(&[&root,&first,&concurrent],&[&first,&concurrent,&root],Some(&anchor),&key)?,
            HeadReadObservation::ConcurrentTipsHold{digests} if digests.len()==2));
        assert!(inspect_pair(&[&root,&first],&[&root],Some(&anchor),&key).is_err());
        assert!(inspect_pair(&[&root,&first],&[&root,&first],Some(&anchor),&[8u8;32]).is_err());
        assert!(inspect_pair(&[&first],&[&first],Some(&anchor),&key).is_err());
        assert!(inspect_pair(&[&root],&[&root],Some(&newer_anchor),&key).is_err());
        {
            let mut budget=ReadBudget::new(limits())?;
            let mut partial=snapshot(&scope,&key,&mut budget,&[],&obj,payload)?;partial.complete=false;
            let empty=snapshot(&scope,&key,&mut budget,&[],&obj,payload)?;
            assert!(inspect_heads(&scope,&key,&mut budget,None,partial,empty).is_err());
        }
        assert_eq!(inspect_pair(&[],&[],None,&key)?,HeadReadObservation::EmptyObserved);
        {
            let mut budget=ReadBudget::new(limits())?;let round=budget.begin_snapshot()?;
            assert!(HeldObject::qualify(&scope,&mut budget,&round,obj.clone(),&b"wrong"[..]).is_err());
            assert!(budget.retired);
        }
        {
            let mut budget=ReadBudget::new(limits())?;let round=budget.begin_snapshot()?;
            let held=HeldObject::qualify(&scope,&mut budget,&round,obj.clone(),&payload[..])?;
            assert!(ObservedHead::qualify(&scope,&[8u8;32],&mut budget,&round,first.reference.clone(),
                &first.bytes[..],vec![held]).is_err());
        }
        {
            let preview=HeadScope{namespace:Namespace::Preview,..scope.clone()};
            let mut budget=ReadBudget::new(limits())?;let round=budget.begin_snapshot()?;
            let held=HeldObject::qualify(&preview,&mut budget,&round,obj.clone(),&payload[..])?;
            assert!(ObservedHead::qualify(&preview,&key,&mut budget,&round,first.reference.clone(),
                &first.bytes[..],vec![held]).is_err());
        }

        // Deterministic pre-read rejection, strict aggregate charging, expiry.
        struct NeverRead;
        impl Read for NeverRead{fn read(&mut self,_:&mut[u8])->std::io::Result<usize>{panic!("read before admission")}}
        let n=payload.len() as u64;
        let mut budget=ReadBudget::new(ReadLimits{max_object_bytes:n-1,max_total_bytes:n+1,max_reads:2,max_duration:Duration::from_secs(60)})?;
        let round=budget.begin_snapshot()?;
        assert!(HeldObject::qualify(&scope,&mut budget,&round,obj.clone(),NeverRead).is_err());
        assert_eq!(budget.observed,0);
        let mut budget=ReadBudget::new(ReadLimits{max_object_bytes:n,max_total_bytes:n+1,max_reads:2,max_duration:Duration::from_secs(60)})?;
        let round=budget.begin_snapshot()?;
        HeldObject::qualify(&scope,&mut budget,&round,obj.clone(),&payload[..])?;
        assert_eq!((budget.reserved,budget.observed,budget.count),(n+1,n,1));
        assert!(HeldObject::qualify(&scope,&mut budget,&round,obj.clone(),NeverRead).is_err());
        let now=Instant::now();
        let mut budget=ReadBudget::new_at(limits(),now)?;
        let round=budget.begin_snapshot()?;
        assert!(budget.check_at(now+Duration::from_secs(60)).is_err());
        assert!(HeldObject::qualify(&scope,&mut budget,&round,obj,NeverRead).is_err());
        Ok(())
    }
}
