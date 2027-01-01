//! Detached pure contract for an additive WPS new-folder observation route.
//! No network, credential, filesystem, or host authority is implemented here.
//! The caller must separately retain actual authenticated parent selection,
//! user consent, and a durable one-attempt disposition. No claimed server CAS.

use anyhow::{ensure,Context,Result};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug)]
pub(crate) struct NewFolderIntent {
    group:i64, parent:i64, name:String,
    // Opaque binding to independently qualified selected parent/owner consent.
    // Its syntax alone proves no authority; no token, user data or URL.
    scope_binding:String,
}
#[derive(Debug)]
pub(crate) struct PreparedFolderObservation {
    intent:NewFolderIntent, existing_ids:BTreeSet<i64>,
}
#[derive(Debug)]
pub(crate) struct SubmittedFolderObservation {
    intent:NewFolderIntent, existing_ids:BTreeSet<i64>, observed_id:i64,
}
#[derive(Debug,PartialEq,Eq)]
pub(crate) struct ObservedNewFolder {
    pub group:i64,pub parent:i64,pub id:i64,pub name:String,pub scope_binding:String,
}
fn decimal(value:&Value)->Option<i64>{
    if let Some(n)=value.as_i64(){return (n>=0).then_some(n)}
    let s=value.as_str()?;
    if s.is_empty()||s.len()>19||!s.bytes().all(|b|b.is_ascii_digit())||(s.len()>1&&s.starts_with('0')){return None}
    s.parse::<i64>().ok()
}
fn num(body:&Value,key:&str)->Result<i64>{
    body.get(key).and_then(decimal).with_context(||format!("invalid folder observation field {key}"))
}
fn actual_id(body:&Value)->Result<i64>{
    let id=body.get("id");let fileid=body.get("fileid");
    ensure!(id.is_none()||fileid.is_none(),"ambiguous WPS folder identity");
    let actual=id.or(fileid).and_then(decimal).context("WPS folder identity missing")?;
    ensure!(actual>0,"invalid WPS folder identity");
    Ok(actual)
}
fn actual_text<'a>(body:&'a Value,key:&str)->Result<&'a str>{
    body.get(key).and_then(Value::as_str).filter(|s|!s.is_empty()).with_context(||format!("invalid folder observation field {key}"))
}
fn success_envelope(value:&Value)->Result<()>{
    ensure!(value.is_object()&&value.get("result").and_then(Value::as_str)==Some("ok"),"unverified WPS folder result");
    Ok(())
}
fn actual_body(value:&Value)->Result<&Value>{
    success_envelope(value)?;
    // Only the documented direct result or the already supported exact
    // fileinfo wrapper. No data/result guessing or conflicting identities.
    ensure!(value.get("data").is_none(),"unexpected WPS folder result wrapper");
    if let Some(file)=value.get("fileinfo"){
        ensure!(file.is_object()&&["id","fileid","groupid","parentid","fname","ftype","deleted","fver"].iter().all(|k|value.get(*k).is_none()),
            "ambiguous WPS folder result wrapper");
        Ok(file)
    }else{Ok(value)}
}
fn live_folder(body:&Value,group:i64,id:i64)->Result<()>{
    ensure!(actual_id(body)?==id&&num(body,"groupid")?==group&&actual_text(body,"ftype")?=="folder"&&
       body.get("deleted").and_then(Value::as_bool)==Some(false),"WPS folder live identity not proved");
    Ok(())
}
fn terminal_entries<'a>(listing:&'a Value,group:i64,parent:i64)->Result<(&'a [Value],BTreeSet<i64>)>{
    success_envelope(listing)?;
    ensure!(listing.get("next_offset").and_then(Value::as_i64)==Some(-1),"WPS folder listing is not terminal");
    let entries=listing.get("files").and_then(Value::as_array).context("WPS folder listing missing entries")?;
    ensure!(entries.len()<=200,"WPS folder listing exceeds one-page qualification");
    let mut ids=BTreeSet::new();
    for item in entries{
        let id=actual_id(item)?;
        ensure!(num(item,"groupid")?==group&&num(item,"parentid")?==parent&&item.get("deleted").and_then(Value::as_bool)==Some(false)&&
            matches!(actual_text(item,"ftype")?,"folder"|"file")&&ids.insert(id),"WPS folder listing scope, kind or duplicate identity unverified");
        let _=actual_text(item,"fname")?;
    }
    Ok((entries,ids))
}
impl NewFolderIntent{
    // Host must pass an independently approved exact positive parent and
    // fresh synthetic ASCII name. This cannot authorize an actual request.
    pub(crate) fn proposed(group:i64,parent:i64,name:String,scope_binding:String)->Result<Self>{
        let nonce=name.strip_prefix("CloudSync-Test-").context("not a dedicated synthetic folder name")?;
        ensure!(group>0&&parent>0&&nonce.len()==32&&nonce.bytes().all(|b|b.is_ascii_hexdigit())&&
            scope_binding.len()==64&&scope_binding.bytes().all(|b|b.is_ascii_hexdigit()),"invalid synthetic folder intent");
        Ok(Self{group,parent,name,scope_binding})
    }
    pub(crate) fn verify_selected_parent(self,parent_metadata:&Value,parent_listing:&Value)->Result<PreparedFolderObservation>{
        live_folder(actual_body(parent_metadata)?,self.group,self.parent)?;
        let (entries,existing_ids)=terminal_entries(parent_listing,self.group,self.parent)?;
        ensure!(!entries.iter().any(|entry|entry.get("fname").and_then(Value::as_str).is_some_and(|name|name.eq_ignore_ascii_case(&self.name))),
            "same-named folder/object already observed; no new creation");
        Ok(PreparedFolderObservation{intent:self,existing_ids})
    }
}
impl PreparedFolderObservation{
    // This method accepts a response already received after the owner has
    // durably armed and issued ONE documented POST. It does not make a request.
    // Unknown response is terminal for this intent; never adopt by name.
    pub(crate) fn observe_single_response(self,response:&Value)->Result<SubmittedFolderObservation>{
        let body=actual_body(response)?;
        let id=actual_id(body)?;
        ensure!(id!=self.intent.parent&&!self.existing_ids.contains(&id),"WPS returned prior folder identity");
        for (key,expected) in [("groupid",self.intent.group),("parentid",self.intent.parent)]{
            if let Some(raw)=body.get(key){ensure!(decimal(raw)==Some(expected),"WPS folder result scope differs");}
        }
        if let Some(raw)=body.get("fname"){ensure!(raw.as_str()==Some(self.intent.name.as_str()),"WPS folder result name differs");}
        if let Some(raw)=body.get("ftype"){ensure!(raw.as_str()==Some("folder"),"WPS folder result kind differs");}
        if let Some(raw)=body.get("deleted"){ensure!(raw.as_bool()==Some(false),"WPS folder result not live");}
        Ok(SubmittedFolderObservation{intent:self.intent,existing_ids:self.existing_ids,observed_id:id})
    }
}
impl SubmittedFolderObservation{
    // Exact metadata + exact terminal parent listing + empty terminal child
    // listing. Receipt means observed identity, not original creation CAS,
    // exclusivity, ownership or permission to delete.
    pub(crate) fn verify_observed_identity(self,metadata:&Value,parent_listing:&Value,child_listing:&Value)->Result<ObservedNewFolder>{
        let body=actual_body(metadata)?;
        live_folder(body,self.intent.group,self.observed_id)?;
        ensure!(num(body,"parentid")?==self.intent.parent&&actual_text(body,"fname")?==self.intent.name,
            "WPS folder readback scope differs");
        let (entries,_)=terminal_entries(parent_listing,self.intent.group,self.intent.parent)?;
        let matches:Vec<_>=entries.iter().filter(|item|item.get("fname").and_then(Value::as_str).is_some_and(|n|n.eq_ignore_ascii_case(&self.intent.name))).collect();
        ensure!(matches.len()==1,"WPS folder readback name is ambiguous");
        let item=matches[0];
        live_folder(item,self.intent.group,self.observed_id)?;
        ensure!(actual_text(item,"fname")?==self.intent.name&&!self.existing_ids.contains(&self.observed_id),"WPS folder prior identity or name differs");
        let (children,_)=terminal_entries(child_listing,self.intent.group,self.observed_id)?;
        ensure!(children.is_empty(),"WPS folder is not empty");
        Ok(ObservedNewFolder{group:self.intent.group,parent:self.intent.parent,id:self.observed_id,name:self.intent.name,scope_binding:self.intent.scope_binding})
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::json;
    fn name()->String{format!("CloudSync-Test-{}","a".repeat(32))}
    fn intent()->NewFolderIntent{NewFolderIntent::proposed(7,11,name(),"b".repeat(64)).unwrap()}
    fn parent()->Value{json!({"result":"ok","id":11,"groupid":"7","ftype":"folder","deleted":false})}
    fn page(files:Vec<Value>)->Value{json!({"result":"ok","files":files,"next_offset":-1})}
    fn folder(id:i64,parent:i64,n:&str)->Value{json!({"id":id,"groupid":7,"parentid":parent,"fname":n,"ftype":"folder","deleted":false})}
    fn prepared()->PreparedFolderObservation{intent().verify_selected_parent(&parent(),&page(vec![folder(40,11,"other")])).unwrap()}
    fn submitted()->SubmittedFolderObservation{prepared().observe_single_response(&json!({"result":"ok","fileid":"51"})).unwrap()}
    #[test]
    fn exact_response_id_and_empty_observed_folder_are_not_creation_cas(){
        let mut metadata=folder(51,11,&name());metadata["result"]=json!("ok");
        let result=submitted().verify_observed_identity(&metadata,&page(vec![folder(51,11,&name())]),&page(vec![])).unwrap();
        assert_eq!((result.group,result.parent,result.id,result.name),(7,11,51,name()));
        assert_eq!(result.scope_binding,"b".repeat(64));
    }
    #[test]
    fn parent_and_response_ambiguity_do_not_authorize_replay_or_name_adoption(){
        assert!(intent().verify_selected_parent(&parent(),&page(vec![folder(41,11,&name().to_ascii_uppercase())])).is_err());
        assert!(intent().verify_selected_parent(&parent(),&json!({"result":"ok","files":[],"next_offset":200})).is_err());
        for raw in [
            json!({"result":"ok"}),json!({"result":"ok","id":40}),json!({"result":"ok","id":51,"fileid":"51"}),
            json!({"result":"ok","id":51,"fileinfo":{"id":51}}),json!({"result":"ok","id":51,"groupid":9}),
            json!({"result":"ok","fileid":"051"}),json!({"result":"ok","data":{"id":51}}),
            json!({"result":"ok","id":51,"ftype":"file"}),
        ]{assert!(prepared().observe_single_response(&raw).is_err());}
    }
    #[test]
    fn post_observation_requires_exact_id_scope_unique_name_and_empty_child(){
        let mut metadata=folder(51,11,&name());metadata["result"]=json!("ok");
        let same_name_wrong_id=page(vec![folder(52,11,&name())]);
        assert!(submitted().verify_observed_identity(&metadata,&same_name_wrong_id,&page(vec![])).is_err());
        assert!(submitted().verify_observed_identity(&metadata,&page(vec![folder(51,11,&name()),folder(52,11,&name())]),&page(vec![])).is_err());
        assert!(submitted().verify_observed_identity(&metadata,&page(vec![folder(51,11,&name())]),&page(vec![folder(61,51,"unexpected")])).is_err());
        metadata["parentid"]=json!(12);
        assert!(submitted().verify_observed_identity(&metadata,&page(vec![folder(51,11,&name())]),&page(vec![])).is_err());
    }
}
// Pure private host disposition contract. A real implementation must use
// an independently qualified, account-bound host DB and atomic durable CAS
// (including initial absent-key creation) with actual commit acknowledgement.
// This mock interface implements no DB, provider, request, or credential use.
mod one_attempt_disposition{
    use super::*;
    use serde::{Deserialize,Serialize};
    #[derive(Clone,Debug,PartialEq,Eq,PartialOrd,Ord,Serialize,Deserialize)]
    #[serde(deny_unknown_fields)]
    struct IntentKey{group:i64,parent:i64,folded_name:String}
    #[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
    #[serde(rename_all="snake_case",tag="phase",deny_unknown_fields)]
    enum Disposition{Prepared,ArmedUnknown,ResponseId{id:i64},Observed{id:i64}}
    #[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Record{
        schema:u32,key:IntentKey,exact_name:String,scope_binding:String,
        existing_ids:BTreeSet<i64>,generation:u64,disposition:Disposition,
    }
    impl Record{
        fn from_prepared(prepared:&PreparedFolderObservation)->Self{
            let i=&prepared.intent;
            Self{schema:1,key:IntentKey{group:i.group,parent:i.parent,folded_name:i.name.to_ascii_lowercase()},
                exact_name:i.name.clone(),scope_binding:i.scope_binding.clone(),existing_ids:prepared.existing_ids.clone(),
                generation:1,disposition:Disposition::Prepared}
        }
        fn valid(&self)->bool{
            let good_id=|id:i64|id>0&&id!=self.key.parent&&!self.existing_ids.contains(&id);
            self.schema==1&&self.key.folded_name==self.exact_name.to_ascii_lowercase()
                &&NewFolderIntent::proposed(self.key.group,self.key.parent,self.exact_name.clone(),self.scope_binding.clone()).is_ok()
                &&self.existing_ids.len()<=200&&self.existing_ids.iter().all(|&id|id>0)
                &&match self.disposition{
                    Disposition::Prepared=>self.generation==1,
                    Disposition::ArmedUnknown=>self.generation==2,
                    Disposition::ResponseId{id}=>self.generation==3&&good_id(id),
                    Disposition::Observed{id}=>self.generation==4&&good_id(id),
                }
        }
        fn next(&self,disposition:Disposition)->Result<Self>{
            ensure!(self.valid(),"unverified folder disposition record");
            let mut next=self.clone();
            next.generation=self.generation.checked_add(1).context("folder disposition generation overflow")?;
            next.disposition=disposition;
            ensure!(next.valid(),"invalid folder disposition transition");
            Ok(next)
        }
        fn prepared_observation(&self)->Result<PreparedFolderObservation>{
            ensure!(self.valid()&&self.disposition==Disposition::ArmedUnknown,"folder response not armed");
            Ok(PreparedFolderObservation{
                intent:NewFolderIntent::proposed(self.key.group,self.key.parent,self.exact_name.clone(),self.scope_binding.clone())?,
                existing_ids:self.existing_ids.clone(),
            })
        }
        fn submitted_observation(&self)->Result<SubmittedFolderObservation>{
            ensure!(self.valid(),"unverified folder recovery record");
            let Disposition::ResponseId{id}=self.disposition else{anyhow::bail!("no durable positive response ID; do not adopt by name")};
            Ok(SubmittedFolderObservation{
                intent:NewFolderIntent::proposed(self.key.group,self.key.parent,self.exact_name.clone(),self.scope_binding.clone())?,
                existing_ids:self.existing_ids.clone(),observed_id:id,
            })
        }
    }
    // Store instance must be bound to independently authenticated stable
    // account/owner namespace; key deliberately excludes consent generation,
    // so re-consent cannot create a second attempt for the same target name.
    // No TTL, replace, reset, delete, or reconciliation by name operation.
    trait DurableDispositionStore{
        fn load(&self,key:&IntentKey)->Result<Option<Record>>;
        // true ONLY after exact CAS committed durably; false or Err cannot
        // grant permission. Real adapter must not retry ambiguous CAS.
        fn compare_exchange(&mut self,key:&IntentKey,expected:Option<&Record>,replacement:&Record)->Result<bool>;
    }
    fn prepare(store:&mut impl DurableDispositionStore,prepared:PreparedFolderObservation)->Result<Record>{
        let record=Record::from_prepared(&prepared);
        ensure!(record.valid(),"invalid new folder intent");
        ensure!(store.compare_exchange(&record.key,None,&record)?,"folder intent already exists or commit not proved");
        Ok(record)
    }
    // Injected closure is ONLY synthetic in this detached model. A future
    // actual owner needs one-shot transport with no redirect/replay and fresh
    // authenticated selection/consent. CAS success is not remote CAS.
    fn simulate_single_request(store:&mut impl DurableDispositionStore,prepared:&Record,current_scope:&str,
        one_fake_response:impl FnOnce()->Result<Value>)->Result<Record>{
        ensure!(prepared.valid()&&prepared.scope_binding==current_scope&&prepared.disposition==Disposition::Prepared,
            "folder intent scope or preflight invalid");
        ensure!(store.load(&prepared.key)?.as_ref()==Some(prepared),"folder intent generation changed");
        let armed=prepared.next(Disposition::ArmedUnknown)?;
        ensure!(store.compare_exchange(&armed.key,Some(prepared),&armed)?,"folder attempt not durably armed");
        // Only one call, and only after a proven durable arm. A failure at
        // this or any later step leaves ArmedUnknown/ResponseId, never resets.
        let response=one_fake_response()?;
        let observed=armed.prepared_observation()?.observe_single_response(&response)?;
        let recorded=armed.next(Disposition::ResponseId{id:observed.observed_id})?;
        ensure!(store.compare_exchange(&armed.key,Some(&armed),&recorded)?,"folder positive response disposition unproved");
        Ok(recorded)
    }
    // Read-only exact metadata already collected by a future qualified
    // transport. No response-ID persistence means recovery remains HOLD.
    fn recover_observed(store:&mut impl DurableDispositionStore,record:&Record,current_scope:&str,
        metadata:&Value,parent_listing:&Value,child_listing:&Value)->Result<ObservedNewFolder>{
        ensure!(record.valid()&&record.scope_binding==current_scope&&store.load(&record.key)?.as_ref()==Some(record),
            "folder recovery scope or generation changed");
        let observed=record.submitted_observation()?.verify_observed_identity(metadata,parent_listing,child_listing)?;
        let completed=record.next(Disposition::Observed{id:observed.id})?;
        ensure!(store.compare_exchange(&record.key,Some(record),&completed)?,"folder observation disposition unproved");
        Ok(observed)
    }

    #[cfg(test)]mod tests{
        use super::*;
        use serde_json::json;
        use std::{cell::Cell,collections::BTreeMap};
        #[derive(Default)]
        struct FakeStore{rows:BTreeMap<IntentKey,Record>,unknown_generation:Option<u64>}
        impl DurableDispositionStore for FakeStore{
            fn load(&self,k:&IntentKey)->Result<Option<Record>>{Ok(self.rows.get(k).cloned())}
            fn compare_exchange(&mut self,k:&IntentKey,expected:Option<&Record>,next:&Record)->Result<bool>{
                if self.rows.get(k)!=expected{return Ok(false)}
                self.rows.insert(k.clone(),next.clone());
                if self.unknown_generation==Some(next.generation){anyhow::bail!("synthetic commit acknowledgement lost")}
                Ok(true)
            }
        }
        fn name()->String{format!("CloudSync-Test-{}","a".repeat(32))}
        fn scope()->String{"b".repeat(64)}
        fn parent()->Value{json!({"result":"ok","id":11,"groupid":7,"ftype":"folder","deleted":false})}
        fn page(entries:Vec<Value>)->Value{json!({"result":"ok","files":entries,"next_offset":-1})}
        fn row(id:i64,parent:i64,n:&str)->Value{json!({"id":id,"groupid":7,"parentid":parent,"fname":n,"ftype":"folder","deleted":false})}
        fn preflight(binding:&str)->PreparedFolderObservation{
            NewFolderIntent::proposed(7,11,name(),binding.into()).unwrap()
                .verify_selected_parent(&parent(),&page(vec![row(40,11,"other")])).unwrap()
        }
        #[test]
        fn only_durable_arm_can_issue_one_fake_response_even_after_lost_ack(){
            let mut store=FakeStore::default();
            let prepared=prepare(&mut store,preflight(&scope())).unwrap();
            store.unknown_generation=Some(2);
            let calls=Cell::new(0);
            let once=||{calls.set(calls.get()+1);Ok(json!({"result":"ok","id":51}))};
            assert!(simulate_single_request(&mut store,&prepared,&scope(),once).is_err());
            assert_eq!(calls.get(),0);
            assert_eq!(store.load(&prepared.key).unwrap().unwrap().disposition,Disposition::ArmedUnknown);
            store.unknown_generation=None;
            assert!(simulate_single_request(&mut store,&prepared,&scope(),once).is_err());
            assert!(prepare(&mut store,preflight(&"c".repeat(64))).is_err());
            assert_eq!(calls.get(),0);
        }
        #[test]
        fn unknown_response_or_lost_positive_ack_never_replays_or_adopts_same_name(){
            let mut store=FakeStore::default();
            let prepared=prepare(&mut store,preflight(&scope())).unwrap();
            let calls=Cell::new(0);
            let once=||{calls.set(calls.get()+1);Ok(json!({"result":"ok"}))};
            assert!(simulate_single_request(&mut store,&prepared,&scope(),once).is_err());
            assert!(simulate_single_request(&mut store,&prepared,&scope(),once).is_err());
            assert_eq!(calls.get(),1);
            let armed=store.load(&prepared.key).unwrap().unwrap();
            let mut metadata=row(51,11,&name());metadata["result"]=json!("ok");
            assert!(recover_observed(&mut store,&armed,&scope(),&metadata,&page(vec![row(51,11,&name())]),&page(vec![])).is_err());
            assert_eq!(store.load(&prepared.key).unwrap(),Some(armed));
            let mut other=FakeStore::default();other.unknown_generation=Some(3);
            let p=prepare(&mut other,preflight(&scope())).unwrap();
            assert!(simulate_single_request(&mut other,&p,&scope(),||Ok(json!({"result":"ok","id":51}))).is_err());
            assert_eq!(other.load(&p.key).unwrap().unwrap().disposition,Disposition::ResponseId{id:51});
            assert!(simulate_single_request(&mut other,&p,&scope(),||panic!("must not replay")).is_err());
        }
        // Test-only entry adapter: production has no documented fresh-only
        // capability. The positive enum is synthetic, never a provider claim.
        #[derive(Clone,Copy)]
        enum FakeCapability{CurrentUnsupported,SyntheticQualified}
        fn mock_product_entry(store:&mut FakeStore,capability:FakeCapability,confirmed:bool,listing:&Value,
            response:impl FnOnce()->Result<Value>)->Result<(Record,Record)>{
            ensure!(matches!(capability,FakeCapability::SyntheticQualified)&&confirmed,
                "fresh folder creation capability unavailable");
            let candidate=NewFolderIntent::proposed(7,11,name(),scope())?
                .verify_selected_parent(&parent(),listing)?;
            let prepared=prepare(store,candidate)?;
            let received=simulate_single_request(store,&prepared,&scope(),response)?;
            Ok((prepared,received))
        }
        #[test]
        fn mock_product_entry_never_adopts_legacy_name_and_binds_only_raw_empty_after_durable_response(){
            let calls=Cell::new(0);
            let fresh=page(vec![row(40,11,"other")]);
            let positive=||{calls.set(calls.get()+1);Ok(json!({"result":"ok","id":51}))};
            let mut unsupported=FakeStore::default();
            assert!(mock_product_entry(&mut unsupported,FakeCapability::CurrentUnsupported,true,&fresh,positive).is_err());
            assert!(unsupported.rows.is_empty());assert_eq!(calls.get(),0);
            assert!(mock_product_entry(&mut unsupported,FakeCapability::SyntheticQualified,false,&fresh,positive).is_err());
            assert!(unsupported.rows.is_empty());assert_eq!(calls.get(),0);
            let mut duplicate=FakeStore::default();
            assert!(mock_product_entry(&mut duplicate,FakeCapability::SyntheticQualified,true,
                &page(vec![row(40,11,&name())]),positive).is_err());
            assert!(duplicate.rows.is_empty());assert_eq!(calls.get(),0);
            let mut unknown=FakeStore::default();
            let missing=||{calls.set(calls.get()+1);Ok(json!({"result":"ok"}))};
            assert!(mock_product_entry(&mut unknown,FakeCapability::SyntheticQualified,true,&fresh,missing).is_err());
            assert_eq!(calls.get(),1);
            assert!(mock_product_entry(&mut unknown,FakeCapability::SyntheticQualified,true,&fresh,positive).is_err());
            assert_eq!(calls.get(),1);
            let record=unknown.rows.values().next().unwrap().clone();
            assert_eq!(record.disposition,Disposition::ArmedUnknown);
            let mut metadata=row(51,11,&name());metadata["result"]=json!("ok");
            let listed=page(vec![row(51,11,&name())]);
            assert!(recover_observed(&mut unknown,&record,&scope(),&metadata,&listed,&page(vec![])).is_err());
            assert_eq!(unknown.load(&record.key).unwrap(),Some(record));
            let mut eligible=FakeStore::default();
            let (_,response)=mock_product_entry(&mut eligible,FakeCapability::SyntheticQualified,true,&fresh,positive).unwrap();
            assert_eq!(calls.get(),2);
            // GUI folder-only tree would report no folders in this child, but
            // raw all-entries data contains an ordinary file: cannot bind.
            let mut file=row(61,51,"synthetic.bin");file["ftype"]=json!("file");
            assert!(recover_observed(&mut eligible,&response,&scope(),&metadata,&listed,&page(vec![file])).is_err());
            let nonterminal=json!({"result":"ok","files":[],"next_offset":200});
            assert!(recover_observed(&mut eligible,&response,&scope(),&metadata,&listed,&nonterminal).is_err());
            assert_eq!(eligible.load(&response.key).unwrap(),Some(response.clone()));
            let observed=recover_observed(&mut eligible,&response,&scope(),&metadata,&listed,&page(vec![])).unwrap();
            assert_eq!(observed.id,51);
            assert_eq!(eligible.load(&response.key).unwrap().unwrap().disposition,Disposition::Observed{id:51});
            assert_eq!(calls.get(),2);
        }
        // Actual transport only inside this owned mock integration test.
        // No SDK entry, live endpoint, user account or provider capability.
        #[cfg(feature="owned-wps-loopback-fixture")]
        #[test]
        fn owned_loopback_fresh_scope_qualification_is_one_attempt_and_not_creation_cas(){
            use crate::{Harness,Node,state_lock,GROUP_ID,ROOT_ID};
            use std::io::Read;
            use rusqlite::{Connection,OptionalExtension,TransactionBehavior};
            struct OwnStore{db:Connection}
            impl OwnStore{
                fn open(p:&std::path::Path)->Result<Self>{
                    let db=Connection::open(p)?;
                    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS intent(k TEXT PRIMARY KEY NOT NULL, body TEXT NOT NULL)")?;
                    let mode:String=db.query_row("PRAGMA journal_mode",[],|r|r.get(0))?;
                    let synchronous:i64=db.query_row("PRAGMA synchronous",[],|r|r.get(0))?;
                    ensure!(mode.eq_ignore_ascii_case("wal")&&synchronous==2,"fixture durable mode unavailable");
                    Ok(Self{db})
                }
            }
            impl DurableDispositionStore for OwnStore{
                fn load(&self,k:&IntentKey)->Result<Option<Record>>{
                    let raw:Option<String>=self.db.query_row("SELECT body FROM intent WHERE k=?1",[serde_json::to_string(k)?],|r|r.get(0)).optional()?;
                    raw.map(|v|serde_json::from_str(&v).map_err(Into::into)).transpose()
                }
                fn compare_exchange(&mut self,k:&IntentKey,expected:Option<&Record>,next:&Record)->Result<bool>{
                    ensure!(next.valid()&&next.key==*k,"invalid fixture intent");
                    let key=serde_json::to_string(k)?;
                    let value=serde_json::to_string(next)?;
                    let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let old:Option<String>=tx.query_row("SELECT body FROM intent WHERE k=?1",[&key],|r|r.get(0)).optional()?;
                    let expected=expected.map(serde_json::to_string).transpose()?;
                    if old!=expected{return Ok(false)}
                    let n=if let Some(prior)=old{tx.execute("UPDATE intent SET body=?1 WHERE k=?2 AND body=?3",rusqlite::params![value,key,prior])?}
                    else{tx.execute("INSERT INTO intent VALUES(?1,?2)",rusqlite::params![key,value])?};
                    ensure!(n==1,"fixture CAS changed");tx.commit()?;
                    Ok(self.load(k)?.as_ref()==Some(next))
                }
            }
            for scenario in ["pre-existing-name","prior-id","unknown","id-only","file-only-child","positive"]{
                let h=Harness::new();
                let mut nonce=[0u8;16];getrandom::fill(&mut nonce).unwrap();
                let n=format!("CloudSync-Test-{}",nonce.iter().map(|b|format!("{b:02x}")).collect::<String>());
                let binding=blake3::hash(b"owned synthetic account context").to_hex().to_string();
                {
                    let mut st=state_lock(&h.server.state);
                    st.current_kso=Some("fixture-fixed".into());
                    st.synthetic_fresh_scope_arm=Some(scenario);
                    if scenario=="pre-existing-name"{
                        let id=st.next_id;st.next_id+=1;
                        st.nodes.insert(id,Node{id,group_id:GROUP_ID,parent_id:ROOT_ID,name:n.clone(),
                            is_folder:true,content:vec![],fver:1,ctime:1,mtime:1});
                    }
                }
                let addr=h.server.fixture_listener.local_addr().unwrap();
                assert_eq!(addr.ip(),std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
                let origin=format!("http://{addr}");
                let client=reqwest::blocking::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
                    .retry(reqwest::retry::never()).connect_timeout(std::time::Duration::from_secs(2))
                    .timeout(std::time::Duration::from_secs(5)).build().unwrap();
                let request=|method:reqwest::Method,path:String,body:Option<&Value>|->Result<Value>{
                    let url=format!("{origin}{path}");
                    let parsed=reqwest::Url::parse(&url)?;
                    ensure!(parsed.host_str()==Some("127.0.0.1")&&parsed.port()==Some(addr.port())&&parsed.scheme()=="http","fixture origin changed");
                    let mut req=client.request(method,url).header("Cookie","wps_sid=test; kso_sid=fixture-fixed; exp=60; nexp=60");
                    if let Some(body)=body{req=req.json(body)}
                    let response=req.send()?;
                    ensure!(response.status()==reqwest::StatusCode::OK,"fixture response unverified");
                    let mut bytes=Vec::new();response.take(1024*1024+1).read_to_end(&mut bytes)?;
                    ensure!(bytes.len()<=1024*1024,"fixture response exceeds bound");
                    Ok(serde_json::from_slice(&bytes)?)
                };
                let meta=|id|request(reqwest::Method::GET,format!("/api/v5/files/{id}/metadata?include=group"),None);
                let listing=|parent|request(reqwest::Method::GET,format!("/api/v5/groups/{GROUP_ID}/files?parentid={parent}&offset=0&count=200"),None);
                let post=||->Result<Value>{
                    let value=request(reqwest::Method::POST,"/api/v5/files/folder".into(),Some(&json!({"groupid":GROUP_ID,"parentid":ROOT_ID,"name":n})))?;
                    // This bounded scope qualification requires complete, actual
                    // response identity, even if the older detached model would
                    // retain an ID-only response as a candidate for readback.
                    let body=actual_body(&value)?;
                    let id=actual_id(body)?;
                    live_folder(body,GROUP_ID,id)?;
                    ensure!(num(body,"parentid")?==ROOT_ID&&actual_text(body,"fname")?==n,
                        "fresh fixture returned identity incomplete or differs");
                    Ok(value)
                };
                let path=h.state.join("synthetic_fresh_intent.sqlite");
                assert!(!path.exists());let mut store=OwnStore::open(&path).unwrap();
                let root_meta=meta(ROOT_ID).unwrap();let before=listing(ROOT_ID).unwrap();
                let prep=NewFolderIntent::proposed(GROUP_ID,ROOT_ID,n.clone(),binding.clone()).unwrap().verify_selected_parent(&root_meta,&before);
                if scenario=="pre-existing-name"{
                    assert!(prep.is_err());assert!(state_lock(&h.server.state).folder_bodies.is_empty());
                    assert!(h.server.protocol_errors().is_empty());continue;
                }
                let prepared=prepare(&mut store,prep.unwrap()).unwrap();
                let received=simulate_single_request(&mut store,&prepared,&binding,post);
                drop(store);let mut store=OwnStore::open(&path).unwrap();
                // No repeated request even after reopen. Panic catches an attempted replay
                // without making a second call or changing the owned provider state.
                assert!(simulate_single_request(&mut store,&prepared,&binding,||panic!("must not replay")).is_err());
                let bodies=state_lock(&h.server.state).folder_bodies.clone();
                assert_eq!(bodies,vec![json!({"groupid":GROUP_ID,"parentid":ROOT_ID,"name":n})]);
                if matches!(scenario,"prior-id"|"unknown"|"id-only"){
                    assert!(received.is_err());
                    let stored=store.load(&prepared.key).unwrap().unwrap();
                    assert_eq!(stored.disposition,Disposition::ArmedUnknown);
                    assert!(recover_observed(&mut store,&stored,&binding,&meta(202).unwrap(),&listing(ROOT_ID).unwrap(),&page(vec![])).is_err());
                }else{
                    let received=received.unwrap();
                    let Disposition::ResponseId{id}=received.disposition else{panic!("positive response required")};
                    let after=meta(id).unwrap();let parent_after=listing(ROOT_ID).unwrap();let child=listing(id).unwrap();
                    let observed=recover_observed(&mut store,&received,&binding,&after,&parent_after,&child);
                    if scenario=="file-only-child"{assert!(observed.is_err());assert_eq!(store.load(&received.key).unwrap(),Some(received));}
                    else{assert_eq!(observed.unwrap().id,id);}
                }
                assert_eq!(state_lock(&h.server.state).folder_bodies.len(),1);
                assert!(h.server.protocol_errors().is_empty());
            }
        }
        #[cfg(feature="owned-wps-loopback-fixture")]
        #[test]
        fn normal_host_fresh_scope_entry_uses_sdk_one_attempt_and_never_real_provider(){
            use crate::{Harness,state_lock,GROUP_ID,ROOT_ID};
            use cloudsync::wps::fresh_scope_test_entry::{OwnedFreshScopeTestEntry,current_real_provider_capability,FreshScopeCapability};
            use rusqlite::{Connection,OptionalExtension,TransactionBehavior};
            struct OwnStore{db:Connection}
            impl OwnStore{
                fn open(p:&std::path::Path)->Result<Self>{
                    let db=Connection::open(p)?;
                    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS intent(k TEXT PRIMARY KEY NOT NULL, body TEXT NOT NULL)")?;
                    let mode:String=db.query_row("PRAGMA journal_mode",[],|r|r.get(0))?;
                    let synchronous:i64=db.query_row("PRAGMA synchronous",[],|r|r.get(0))?;
                    ensure!(mode.eq_ignore_ascii_case("wal")&&synchronous==2,"fixture durable mode unavailable");
                    Ok(Self{db})
                }
            }
            impl DurableDispositionStore for OwnStore{
                fn load(&self,k:&IntentKey)->Result<Option<Record>>{
                    let raw:Option<String>=self.db.query_row("SELECT body FROM intent WHERE k=?1",[serde_json::to_string(k)?],|r|r.get(0)).optional()?;
                    raw.map(|v|serde_json::from_str(&v).map_err(Into::into)).transpose()
                }
                fn compare_exchange(&mut self,k:&IntentKey,expected:Option<&Record>,next:&Record)->Result<bool>{
                    ensure!(next.valid()&&next.key==*k,"invalid fixture intent");
                    let key=serde_json::to_string(k)?;
                    let value=serde_json::to_string(next)?;
                    let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let old:Option<String>=tx.query_row("SELECT body FROM intent WHERE k=?1",[&key],|r|r.get(0)).optional()?;
                    let expected=expected.map(serde_json::to_string).transpose()?;
                    if old!=expected{return Ok(false)}
                    let n=if let Some(prior)=old{tx.execute("UPDATE intent SET body=?1 WHERE k=?2 AND body=?3",rusqlite::params![value,key,prior])?}
                    else{tx.execute("INSERT INTO intent VALUES(?1,?2)",rusqlite::params![key,value])?};
                    ensure!(n==1,"fixture CAS changed");tx.commit()?;
                    Ok(self.load(k)?.as_ref()==Some(next))
                }
            }
            assert_eq!(current_real_provider_capability(),FreshScopeCapability::UnsupportedRealProvider);
            for scenario in ["positive","unknown","id-only"]{
                let h=Harness::new();
                {let mut st=state_lock(&h.server.state);st.current_kso=Some("fixture-fixed".into());st.synthetic_fresh_scope_arm=Some(scenario);}
                let binding=blake3::hash(b"owned synthetic app scope entry").to_hex().to_string();
                let mut entry=OwnedFreshScopeTestEntry::from_owned_listener(&h.server.fixture_listener,GROUP_ID,ROOT_ID,binding.clone()).unwrap();
                let name=entry.name().to_owned();
                let pos=NewFolderIntent::proposed(GROUP_ID,ROOT_ID,name.clone(),entry.binding().to_owned()).unwrap()
                    .verify_selected_parent(&entry.parent_metadata().unwrap(),&entry.parent_listing().unwrap()).unwrap();
                let path=h.state.join("synthetic_app_entry_intent.sqlite");assert!(!path.exists());
                let mut store=OwnStore::open(&path).unwrap();let prepared=prepare(&mut store,pos).unwrap();
                let result=simulate_single_request(&mut store,&prepared,&binding,||{
                    let raw=entry.submit_once_after_durable_arm()?;
                    let body=actual_body(&raw)?;let id=actual_id(body)?;live_folder(body,GROUP_ID,id)?;
                    ensure!(num(body,"parentid")?==ROOT_ID&&actual_text(body,"fname")?==name,"fresh entry identity incomplete");
                    Ok(raw)
                });
                assert!(entry.submit_once_after_durable_arm().is_err());drop(store);
                let mut store=OwnStore::open(&path).unwrap();
                assert!(simulate_single_request(&mut store,&prepared,&binding,||panic!("durable entry must not replay")).is_err());
                assert_eq!(state_lock(&h.server.state).folder_bodies,vec![json!({"groupid":GROUP_ID,"parentid":ROOT_ID,"name":name})]);
                if scenario=="positive"{
                    let record=result.unwrap();let Disposition::ResponseId{id}=record.disposition else{panic!("positive ID required")};
                    let got=recover_observed(&mut store,&record,&binding,&entry.exact_metadata(id).unwrap(),&entry.parent_listing().unwrap(),&entry.exact_children(id).unwrap()).unwrap();
                    assert_eq!(got.id,id);
                }else{
                    assert!(result.is_err());assert_eq!(store.load(&prepared.key).unwrap().unwrap().disposition,Disposition::ArmedUnknown);
                }
                assert!(h.server.protocol_errors().is_empty());
            }
        }
        #[cfg(feature="owned-wps-loopback-fixture")]
        #[test]
        fn qualified_fresh_fixture_folder_runs_two_ordinary_syncs_exact_bytes_without_other_scope(){
            use crate::{Harness,state_lock,GROUP_ID,ROOT_ID,sha1_hex,baseline_rows};
            use cloudsync::wps::{WpsSync,fresh_scope_test_entry::OwnedFreshScopeTestEntry};
            use rusqlite::{Connection,OptionalExtension,TransactionBehavior};
            use std::fs;
            struct OwnStore{db:Connection}
            impl OwnStore{
                fn open(p:&std::path::Path)->Result<Self>{
                    let db=Connection::open(p)?;
                    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS intent(k TEXT PRIMARY KEY NOT NULL, body TEXT NOT NULL)")?;
                    let mode:String=db.query_row("PRAGMA journal_mode",[],|r|r.get(0))?;
                    let synchronous:i64=db.query_row("PRAGMA synchronous",[],|r|r.get(0))?;
                    ensure!(mode.eq_ignore_ascii_case("wal")&&synchronous==2,"fixture durable mode unavailable");
                    Ok(Self{db})
                }
            }
            impl DurableDispositionStore for OwnStore{
                fn load(&self,k:&IntentKey)->Result<Option<Record>>{
                    let raw:Option<String>=self.db.query_row("SELECT body FROM intent WHERE k=?1",[serde_json::to_string(k)?],|r|r.get(0)).optional()?;
                    raw.map(|v|serde_json::from_str(&v).map_err(Into::into)).transpose()
                }
                fn compare_exchange(&mut self,k:&IntentKey,expected:Option<&Record>,next:&Record)->Result<bool>{
                    ensure!(next.valid()&&next.key==*k,"invalid fixture intent");
                    let key=serde_json::to_string(k)?;
                    let value=serde_json::to_string(next)?;
                    let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let old:Option<String>=tx.query_row("SELECT body FROM intent WHERE k=?1",[&key],|r|r.get(0)).optional()?;
                    let expected=expected.map(serde_json::to_string).transpose()?;
                    if old!=expected{return Ok(false)}
                    let n=if let Some(prior)=old{tx.execute("UPDATE intent SET body=?1 WHERE k=?2 AND body=?3",rusqlite::params![value,key,prior])?}
                    else{tx.execute("INSERT INTO intent VALUES(?1,?2)",rusqlite::params![key,value])?};
                    ensure!(n==1,"fixture CAS changed");tx.commit()?;
                    Ok(self.load(k)?.as_ref()==Some(next))
                }
            }
            let h=Harness::new();
            {let mut st=state_lock(&h.server.state);st.current_kso=Some("fixture-fixed".into());st.synthetic_fresh_scope_arm=Some("positive");}
            let outside=h.server.node(211).expect("outside fixture");
            let binding=blake3::hash(b"owned fresh two-sync fixture").to_hex().to_string();
            let mut entry=OwnedFreshScopeTestEntry::from_owned_listener(&h.server.fixture_listener,GROUP_ID,ROOT_ID,binding.clone()).unwrap();
            let name=entry.name().to_owned();
            let prepared=NewFolderIntent::proposed(GROUP_ID,ROOT_ID,name.clone(),entry.binding().to_owned()).unwrap()
                .verify_selected_parent(&entry.parent_metadata().unwrap(),&entry.parent_listing().unwrap()).unwrap();
            let jp=h.state.join("synthetic_owned_roundtrip_intent.sqlite");let mut journal=OwnStore::open(&jp).unwrap();
            let armed=prepare(&mut journal,prepared).unwrap();
            let result=simulate_single_request(&mut journal,&armed,&binding,||{
                let raw=entry.submit_once_after_durable_arm()?;
                let body=actual_body(&raw)?;let id=actual_id(body)?;live_folder(body,GROUP_ID,id)?;
                ensure!(num(body,"parentid")?==ROOT_ID&&actual_text(body,"fname")?==name,"fresh entry identity incomplete");
                Ok(raw)
            }).unwrap();
            let Disposition::ResponseId{id}=result.disposition else{panic!("positive ID required")};
            let observed=recover_observed(&mut journal,&result,&binding,&entry.exact_metadata(id).unwrap(),&entry.parent_listing().unwrap(),&entry.exact_children(id).unwrap()).unwrap();
            assert_eq!(observed.id,id);drop(journal);
            let journal=OwnStore::open(&jp).unwrap();assert_eq!(journal.load(&armed.key).unwrap().unwrap().disposition,Disposition::Observed{id});
            let make=||{let t=tempfile::tempdir().unwrap();fs::create_dir(t.path().join("workspace")).unwrap();fs::create_dir(t.path().join("state")).unwrap();t};
            let upload=make();let download=make();
            let bytes:Vec<u8>=(0..65537).map(|x|((x*31+x/251)%256) as u8).collect();
            let before_commits=h.server.commit_bodies().len();
            {
                let mut sync=WpsSync::open_owned_fresh_scope_loopback_fixture(&upload,&cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&upload).unwrap(),&h.server.fixture_listener,id,&name).unwrap();
                sync.sync(false).unwrap();
                let p=upload.path().join("workspace").join(&name).join("owned-roundtrip.bin");
                assert!(p.parent().unwrap().is_dir()&&!p.exists());
                fs::write(&p,&bytes).unwrap();
                sync.sync(false).unwrap();
            }
            let remote=h.server.child(id,"owned-roundtrip.bin").expect("selected fixture uploaded");
            assert_eq!(remote.parent_id,id);assert_eq!(remote.content,bytes);assert!(remote.id>0&&remote.fver>0);
            let rows=baseline_rows(&upload.path().join("state"));let rel=format!("{name}/owned-roundtrip.bin");
            assert_eq!(rows[&rel]["remote_id"],remote.id);assert_eq!(rows[&rel]["fver"],remote.fver);
            assert_eq!(rows[&rel]["hash"],cloudsync::model::digest(&bytes));assert_eq!(rows[&rel]["fsha"],sha1_hex(&bytes));
            assert_eq!(h.server.commit_bodies().len(),before_commits+1);
            {
                let mut sync=WpsSync::open_owned_fresh_scope_loopback_fixture(&download,&cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&download).unwrap(),&h.server.fixture_listener,id,&name).unwrap();
                sync.sync(false).unwrap();
            }
            let p=download.path().join("workspace").join(&name).join("owned-roundtrip.bin");
            assert_eq!(fs::read(p).unwrap(),bytes);
            let rows=baseline_rows(&download.path().join("state"));
            assert_eq!(rows[&rel]["remote_id"],remote.id);assert_eq!(rows[&rel]["fver"],remote.fver);
            assert_eq!(rows[&rel]["hash"],cloudsync::model::digest(&bytes));assert_eq!(rows[&rel]["fsha"],sha1_hex(&bytes));assert_eq!(h.server.commit_bodies().len(),before_commits+1);
            assert_eq!(h.server.folder_requests(),vec![json!({"groupid":GROUP_ID,"parentid":ROOT_ID,"name":name})]);
            let now=h.server.node(211).unwrap();assert_eq!(now.id,outside.id);assert_eq!(now.fver,outside.fver);assert_eq!(now.content,outside.content);
            assert!(!upload.path().join("workspace").join("Other").exists()&&!download.path().join("workspace").join("Other").exists());
            assert!(h.server.protocol_errors().is_empty());
        }
        #[test]
        fn durable_positive_id_recovery_checks_exact_current_scope_and_empty_folder(){
            let mut store=FakeStore::default();
            let prepared=prepare(&mut store,preflight(&scope())).unwrap();
            let response=simulate_single_request(&mut store,&prepared,&scope(),||Ok(json!({"result":"ok","fileid":"51"}))).unwrap();
            let mut metadata=row(51,11,&name());metadata["result"]=json!("ok");
            let parent=page(vec![row(51,11,&name())]);
            let empty=page(vec![]);
            assert!(recover_observed(&mut store,&response,&"c".repeat(64),&metadata,&parent,&empty).is_err());
            assert!(recover_observed(&mut store,&response,&scope(),&metadata,&page(vec![row(52,11,&name())]),&empty).is_err());
            assert!(recover_observed(&mut store,&response,&scope(),&metadata,&parent,&page(vec![row(61,51,"other")])).is_err());
            assert_eq!(store.load(&prepared.key).unwrap(),Some(response.clone()));
            let receipt=recover_observed(&mut store,&response,&scope(),&metadata,&parent,&empty).unwrap();
            assert_eq!(receipt.id,51);
            assert_eq!(store.load(&prepared.key).unwrap().unwrap().disposition,Disposition::Observed{id:51});
            assert!(recover_observed(&mut store,&response,&scope(),&metadata,&parent,&empty).is_err());
        }
    }
}