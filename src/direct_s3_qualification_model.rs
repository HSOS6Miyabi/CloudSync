// Detached qualification model: no provider, filesystem, credentials, worker
// or publication entry. Every observation is a model value supplied by a
// future authenticated issuer, not proof that it came from a real provider.
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use std::collections::BTreeSet;
use crate::remote_store::direct_s3_pack_split::{ConditionalPutOutcome, VerifiedRangeWireReceipt};

const NS:&str=".cloudsync-direct/processor-v1";
const BODY1:&[u8]=b"cloudsync-processor-qualification-generation-one";
const BODY2:&[u8]=b"cloudsync-processor-qualification-generation-two-longer";
const RIVAL:&[u8]=b"cloudsync-processor-qualification-rival";
const OFFSET:usize=8;
const LEN:usize=20;
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn digest(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
fn seal<T:Serialize>(v:&T)->Result<String>{Ok(digest(&serde_json::to_vec(v)?))}
fn strong(s:&str)->bool{
    // Same strong shape required by the existing conditional wire adapter.
    s.len()>=3&&s.len()<=256&&s.starts_with('"')&&s.ends_with('"')
        &&s[1..s.len()-1].bytes().all(|b|(0x21..=0x7e).contains(&b)&&b!=b'"'&&b!=b','&&b!=b'*')
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize)]
struct Scope{
    // Real draft+local physical/lock witnesses must be supplied and kept
    // current by the future issuer, never reconstructed from a file's names.
    draft_scope_digest:String,root_identity_digest:String,state_identity_digest:String,
    held_lock_scope_digest:String,destination_digest:String,operator_session_digest:String,
    binding_digest:String,repo_id:String,operator_root:String,
    // Exact observed dedicated owner key/bytes/strong etag. The future issuer
    // must establish its own CAS authority; ordinary Direct owner is not it.
    owner_key:String,owner_record_digest:String,owner_etag:String,
}
impl Scope{
    fn prefix(&self)->String{format!("{NS}/qualification/{}/{}/",self.binding_digest,self.repo_id)}
    fn owner(&self)->String{format!("{}owner",self.prefix())}
    fn key(&self,nonce:&str)->String{format!("{}probe/{nonce}/object",self.prefix())}
    fn validate(&self)->Result<()>{
        ensure!([&self.draft_scope_digest,&self.root_identity_digest,&self.state_identity_digest,
            &self.held_lock_scope_digest,&self.destination_digest,&self.operator_session_digest,
            &self.binding_digest,&self.repo_id,&self.owner_record_digest].iter().all(|v|hex(v,64)),
            "qualification scope digest");
        let p=&self.operator_root;
        ensure!(p.len()>2&&p.len()<=4096&&p.starts_with('/')&&p.ends_with('/')
            &&!p.contains("//")&&!p.contains('\\')&&!p.chars().any(char::is_control)
            &&!p.split('/').any(|part|part=="."||part==".."),"dedicated non-root operator prefix");
        ensure!(self.owner_key==self.owner()&&strong(&self.owner_etag),"dedicated observed owner invalid");Ok(())
    }
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize)]
struct FreshCensus{
    scope_digest:String,listed_prefix:String,list_complete:bool,continuation:Option<String>,keys:Vec<String>,
    probe_key:String,probe_absent:bool,observation_receipt_digest:String,
}
#[derive(Debug,Eq,PartialEq,Serialize)]
struct ProbeIntent{scope:Scope,nonce:String,key:String,census_prefix:String,census_receipt:String}
impl ProbeIntent{
    fn plan(expected:&Scope,current:&Scope,nonce:&str,census:&FreshCensus)->Result<Self>{
        current.validate()?;
        ensure!(expected==current&&hex(nonce,32),"stale scope or nonce");
        let key=current.key(nonce);
        ensure!(census.scope_digest==seal(current)?&&hex(&census.observation_receipt_digest,64)
            &&census.listed_prefix==current.prefix()&&census.list_complete&&census.continuation.is_none()
            &&census.keys.len()==1&&census.keys[0]==current.owner()&&census.probe_key==key&&census.probe_absent,
            "fresh dedicated namespace census not exact");
        // Historical census is not a no-replace guarantee; actual request
        // must use If-None-Match:* and return an independently observed result.
        Ok(Self{scope:current.clone(),nonce:nonce.into(),key,census_prefix:census.listed_prefix.clone(),census_receipt:census.observation_receipt_digest.clone()})
    }
    fn digest(&self)->Result<String>{seal(self)}
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize)]
enum Condition{Absent,Match(String)}
#[derive(Clone,Debug,Eq,PartialEq,Serialize)]
enum RequestKind{
    Put{condition:Condition,bytes:u64,body_digest:String},
    Full{etag:String,bytes:u64,body_digest:String},
    Range{etag:String,range:String,content_range:String,bytes:u64,body_digest:String},
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize)]
struct Expectation{key:String,kind:RequestKind}
fn put(key:&str,condition:Condition,body:&[u8])->Expectation{
    Expectation{key:key.into(),kind:RequestKind::Put{condition,bytes:body.len() as u64,body_digest:digest(body)}}
}
fn full(key:&str,tag:&str,body:&[u8])->Expectation{
    Expectation{key:key.into(),kind:RequestKind::Full{etag:tag.into(),bytes:body.len() as u64,body_digest:digest(body)}}
}
fn range(key:&str,tag:&str)->Expectation{
    let end=OFFSET+LEN-1;
    Expectation{key:key.into(),kind:RequestKind::Range{etag:tag.into(),
        range:format!("bytes={OFFSET}-{end}"),content_range:format!("bytes {OFFSET}-{end}/{}",BODY2.len()),
        bytes:LEN as u64,body_digest:digest(&BODY2[OFFSET..OFFSET+LEN])}}
}
// Non-Clone and non-Deserialize one-shot ticket. Future actual issuer also
// must durably journal an armed request before dispatch and preserve unknown
// terminal outcomes. Reconstructing this model alone never permits replay.
struct Ticket{ordinal:u8,request:Expectation,attempt_id:String}
enum Wire{
    Put(ConditionalPutOutcome),
    Full(Vec<u8>),
    Range{receipt:VerifiedRangeWireReceipt,body:Vec<u8>},
    RangePrecondition412,
    Ambiguous,
}
#[derive(Clone,Debug,Eq,PartialEq,Serialize)]
enum Receipt{
    Put{status:u16,tag:Option<String>},Full{bytes:u64,digest:String},
    Range{receipt:VerifiedRangeWireReceipt},RangePrecondition412,
}
// In-memory model registry mirrors a future durable attempted-key ledger.
// Its lifetime is not crash persistence. The actual issuer must reconstruct
// sticky attempts from an independently qualified transaction before dispatch.
#[derive(Default)]
struct AttemptRegistry{used_keys:BTreeSet<String>}
struct Attempt{
    intent:ProbeIntent,attempt_id:String,next:u8,awaiting:bool,hold:bool,
    first:Option<String>,second:Option<String>,receipts:Vec<(Expectation,Receipt)>,
}
#[derive(Debug,Serialize)]
struct CompletedWireModel{
    intent_digest:String,chain_digest:String,scope_digest:String,
    observed_steps:u8,probe_retained:bool,provider_authority:bool,
}
impl Attempt{
    fn start(registry:&mut AttemptRegistry,intent:ProbeIntent,current:&Scope,reviewed_intent_digest:&str)->Result<Self>{
        current.validate()?;
        let id=intent.digest()?;
        // Matching a reviewed digest tests equality only. Future live caller
        // must independently prove a fresh durable pending/attempt CAS and
        // exact held owner/session before constructing this analogue.
        ensure!(intent.scope==*current&&id==reviewed_intent_digest,"qualification intent/current scope mismatch");
        ensure!(registry.used_keys.insert(intent.key.clone()),"qualification key already attempted; no replay");
        Ok(Self{intent,attempt_id:id,next:0,awaiting:false,hold:false,
            first:None,second:None,receipts:Vec::new()})
    }
    fn expected(&self)->Result<Expectation>{
        let key=&self.intent.key;
        let first=||self.first.as_deref().context("missing first etag");
        let second=||self.second.as_deref().context("missing second etag");
        Ok(match self.next{
            0=>put(key,Condition::Absent,BODY1),
            1=>put(key,Condition::Absent,RIVAL),
            2=>full(key,first()?,BODY1),
            3=>put(key,Condition::Match(first()?.into()),BODY2),
            4=>put(key,Condition::Match(first()?.into()),RIVAL),
            // Stronger than a partial range alone: verify all new bytes after
            // the stale put is refused, then demonstrate strict range/412.
            5=>full(key,second()?,BODY2),
            6=>range(key,second()?),
            7=>range(key,first()?),
            _=>anyhow::bail!("qualification already complete"),
        })
    }
    fn issue(&mut self,current:&Scope)->Result<Ticket>{
        let result=(||->Result<Ticket>{
            ensure!(!self.hold&&!self.awaiting&&self.next<8&&current==&self.intent.scope,
                "qualification held, repeated, complete or stale");
            let request=self.expected()?;
            Ok(Ticket{ordinal:self.next,request,attempt_id:self.attempt_id.clone()})
        })();
        if result.is_ok(){self.awaiting=true;}else{self.hold=true;}
        result
    }
    fn observe(&mut self,current:&Scope,ticket:Ticket,wire:Wire)->Result<()>{
        let result=(||->Result<Receipt>{
            ensure!(!self.hold&&self.awaiting&&current==&self.intent.scope
                &&ticket.ordinal==self.next&&ticket.attempt_id==self.attempt_id
                &&ticket.request==self.expected()?,"qualification observation scope/step mismatch");
            match(self.next,&ticket.request.kind,wire){
                (0|3,RequestKind::Put{..},Wire::Put(ConditionalPutOutcome::Committed{status,etag}))=>{
                    ensure!(matches!(status,200|201)&&strong(&etag),"conditional PUT response");
                    if self.next==0{self.first=Some(etag.clone());}
                    else{ensure!(self.first.as_ref()!=Some(&etag),"changed bytes reused etag");self.second=Some(etag.clone());}
                    Ok(Receipt::Put{status,tag:Some(etag)})
                }
                (1|4,RequestKind::Put{..},Wire::Put(ConditionalPutOutcome::PreconditionFailed{status:412}))=>
                    Ok(Receipt::Put{status:412,tag:None}),
                (2|5,RequestKind::Full{bytes,body_digest,..},Wire::Full(body))=>{
                    ensure!(body.len() as u64==*bytes&&digest(&body)==*body_digest,"conditional full read bytes differ");
                    Ok(Receipt::Full{bytes:*bytes,digest:body_digest.clone()})
                }
                (6,RequestKind::Range{etag,range,content_range,bytes,body_digest},Wire::Range{receipt,body})=>{
                    ensure!(receipt.http_status==206&&receipt.etag==*etag&&receipt.range_header==*range
                        &&receipt.content_range_header==*content_range&&receipt.bytes_len==*bytes
                        &&receipt.blake3_digest==*body_digest&&body.len() as u64==*bytes
                        &&digest(&body)==*body_digest,"strict conditional 206 evidence mismatch");
                    Ok(Receipt::Range{receipt})
                }
                (7,RequestKind::Range{..},Wire::RangePrecondition412)=>Ok(Receipt::RangePrecondition412),
                _=>anyhow::bail!("qualification ambiguous or unexpected wire outcome; no replay"),
            }
        })();
        match result{
            Ok(receipt)=>{self.receipts.push((ticket.request,receipt));self.next+=1;self.awaiting=false;Ok(())}
            Err(e)=>{self.hold=true;Err(e)}
        }
    }
    fn complete(self,current:&Scope)->Result<CompletedWireModel>{
        ensure!(!self.hold&&!self.awaiting&&self.next==8&&self.receipts.len()==8
            &&current==&self.intent.scope,"qualification incomplete/stale; retain probe and HOLD");
        Ok(CompletedWireModel{intent_digest:self.attempt_id,chain_digest:seal(&self.receipts)?,
            scope_digest:seal(current)?,observed_steps:8,probe_retained:true,provider_authority:false})
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    fn h(c:char)->String{c.to_string().repeat(64)}
    fn scope()->Scope{
        let mut s=Scope{draft_scope_digest:h('a'),root_identity_digest:h('b'),state_identity_digest:h('c'),
            held_lock_scope_digest:h('d'),destination_digest:h('e'),operator_session_digest:h('f'),
            binding_digest:h('1'),repo_id:h('2'),operator_root:"/fixture-only/".into(),
            owner_key:String::new(),owner_record_digest:h('3'),owner_etag:"\"owner\"".into()};
        s.owner_key=s.owner();s
    }
    fn census(s:&Scope,nonce:&str)->Result<FreshCensus>{
        Ok(FreshCensus{scope_digest:seal(s)?,listed_prefix:s.prefix(),list_complete:true,continuation:None,keys:vec![s.owner()],probe_key:s.key(nonce),probe_absent:true,observation_receipt_digest:h('4')})
    }
    fn attempt(s:&Scope)->Result<Attempt>{
        let nonce="5".repeat(32);let i=ProbeIntent::plan(s,s,&nonce,&census(s,&nonce)?)?;
        let d=i.digest()?;Attempt::start(&mut AttemptRegistry::default(),i,s,&d)
    }
    fn response(n:u8)->Wire{
        match n{
            0=>Wire::Put(ConditionalPutOutcome::Committed{status:200,etag:"\"one\"".into()}),
            1|4=>Wire::Put(ConditionalPutOutcome::PreconditionFailed{status:412}),
            2=>Wire::Full(BODY1.to_vec()),
            3=>Wire::Put(ConditionalPutOutcome::Committed{status:201,etag:"\"two\"".into()}),
            5=>Wire::Full(BODY2.to_vec()),
            6=>Wire::Range{receipt:VerifiedRangeWireReceipt{http_status:206,etag:"\"two\"".into(),
                range_header:format!("bytes={OFFSET}-{}",OFFSET+LEN-1),
                content_range_header:format!("bytes {OFFSET}-{}/{}",OFFSET+LEN-1,BODY2.len()),
                bytes_len:LEN as u64,blake3_digest:digest(&BODY2[OFFSET..OFFSET+LEN])},
                body:BODY2[OFFSET..OFFSET+LEN].to_vec()},
            7=>Wire::RangePrecondition412,_=>panic!("invalid fixture step"),
        }
    }
    #[test]
    fn direct_s3_qualification_exact_wire_model_chain_no_authority()->Result<()>{
        let s=scope();let mut a=attempt(&s)?;
        for n in 0..8{
            let t=a.issue(&s)?;assert_eq!(t.ordinal,n);assert_eq!(t.request,a.expected()?);
            assert_eq!(t.request.key,s.key(&"5".repeat(32)));
            a.observe(&s,t,response(n))?;
        }
        let done=a.complete(&s)?;
        assert_eq!(done.observed_steps,8);assert!(done.probe_retained&&!done.provider_authority);
        assert!(hex(&done.chain_digest,64)&&hex(&done.intent_digest,64)&&hex(&done.scope_digest,64));
        Ok(())
    }
    #[test]
    fn direct_s3_qualification_stale_ambiguous_repeated_or_bad_wire_hold()->Result<()>{
        let s=scope();let nonce="5".repeat(32);
        let mut c=census(&s,&nonce)?;c.keys.push(s.key(&nonce));
        assert!(ProbeIntent::plan(&s,&s,&nonce,&c).is_err());
        let mut c=census(&s,&nonce)?;c.listed_prefix.push_str("wrong/");
        assert!(ProbeIntent::plan(&s,&s,&nonce,&c).is_err());
        let mut c=census(&s,&nonce)?;c.list_complete=false;
        assert!(ProbeIntent::plan(&s,&s,&nonce,&c).is_err());
        let mut c=census(&s,&nonce)?;c.continuation=Some("opaque-next-page".into());
        assert!(ProbeIntent::plan(&s,&s,&nonce,&c).is_err());
        let mut c=census(&s,&nonce)?;c.probe_absent=false;
        assert!(ProbeIntent::plan(&s,&s,&nonce,&c).is_err());
        assert!(ProbeIntent::plan(&s,&s,"../escape",&c).is_err());
        let mut changed=s.clone();changed.operator_session_digest=h('9');
        let mut a=attempt(&s)?;assert!(a.issue(&changed).is_err());assert!(a.issue(&s).is_err());
        let mut a=attempt(&s)?;let _one=a.issue(&s)?;assert!(a.issue(&s).is_err());
        assert!(a.complete(&s).is_err());
        let mut registry=AttemptRegistry::default();
        let i=ProbeIntent::plan(&s,&s,&nonce,&census(&s,&nonce)?)?;let id=i.digest()?;
        let mut a=Attempt::start(&mut registry,i,&s,&id)?;
        let t=a.issue(&s)?;
        assert!(a.observe(&s,t,Wire::Ambiguous).is_err());assert!(a.issue(&s).is_err());
        // The same derived key is spent even with a reconstructed identical
        // intent while this registry is live. No claim across registry loss.
        let i=ProbeIntent::plan(&s,&s,&nonce,&census(&s,&nonce)?)?;let id=i.digest()?;
        assert!(Attempt::start(&mut registry,i,&s,&id).is_err());
        for tag in ["\"a,b\"","\"a*b\"","W/\"a\"","\"\""]{
            let mut a=attempt(&s)?;let t=a.issue(&s)?;
            assert!(a.observe(&s,t,Wire::Put(ConditionalPutOutcome::Committed{status:200,etag:tag.into()})).is_err());
            assert!(a.issue(&s).is_err());
        }
        let mut a=attempt(&s)?;let t=a.issue(&s)?;
        assert!(a.observe(&changed,t,response(0)).is_err());assert!(a.issue(&s).is_err());
        for bad_step in 0..8{
            let mut a=attempt(&s)?;
            for n in 0..bad_step{let t=a.issue(&s)?;a.observe(&s,t,response(n))?;}
            let t=a.issue(&s)?;
            let malformed=match bad_step{
                0=>Wire::Put(ConditionalPutOutcome::Committed{status:200,etag:"W/\"weak\"".into()}),
                1|4=>Wire::Put(ConditionalPutOutcome::Committed{status:200,etag:"\"unexpected\"".into()}),
                2|5=>Wire::Full(RIVAL.to_vec()),
                3=>Wire::Put(ConditionalPutOutcome::Committed{status:200,etag:"\"one\"".into()}),
                6=>match response(6){Wire::Range{mut receipt,body}=>{receipt.content_range_header="bytes 0-19/20".into();Wire::Range{receipt,body}},_=>unreachable!()},
                _=>Wire::Ambiguous,
            };
            assert!(a.observe(&s,t,malformed).is_err(),"bad wire step accepted: {bad_step}");
            assert!(a.issue(&s).is_err());assert!(a.complete(&s).is_err());
        }
        Ok(())
    }
}

#[cfg(all(test,windows))]
#[path="direct_s3_qualification_attempt_sqlite.rs"]
mod durable_attempt;
