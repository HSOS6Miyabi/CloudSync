//! Thin WPS host adapter for the common metadata-only transfer authority.
//! SDK ticket/part receipts remain in their native protocol component.
use super::*;
use cloudsync_workspace_state::transfer_intent::{
    TransferIntentJournal,TransportObservation,TransferIntent,TransferPhase,
};
use serde_json::{json,Value};

#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Source {
    // Scope is the actual bound workspace/account/root selection and the
    // logical source remains distinct from transformed wire digest.
    #[serde(default,skip_serializing_if="Option::is_none")]
    schema:Option<u8>,
    pub revision:UploadRevision,
    pub path:String,pub file_key:String,pub group_id:i64,pub parent_id:i64,
    pub remote_name:String,pub expected_id:i64,pub expected_ver:i64,
    // Precisely the old serialization shape is retained on read; no new
    // logical SHA1 is persisted or silently computed for these old sources.
    #[serde(default,rename="sha1",skip_serializing_if="Option::is_none")]
    legacy_sha1:Option<String>,
    pub metadata_only:bool,pub native_generation:Option<String>,pub generated_link:bool,pub local_modified:u64,pub prior_baseline_b3:Option<String>,
}
impl Source {
    pub fn new(revision:&UploadRevision,path:&str,file_key:&str,group_id:i64,parent_id:i64,
        remote_name:&str,expected_id:i64,expected_ver:i64,native_generation:Option<String>,generated_link:bool,local_modified:u64,prior_baseline_b3:Option<String>)->Result<Self>{
        let source=Self{schema:Some(2),revision:revision.clone(),path:path.into(),file_key:file_key.into(),group_id,parent_id,
            remote_name:remote_name.into(),expected_id,expected_ver,legacy_sha1:None,metadata_only:true,native_generation,generated_link,local_modified,prior_baseline_b3};
        source.validate_schema()?;Ok(source)
    }
    pub fn validate_schema(&self)->Result<()>{
        ensure!(self.metadata_only&&matches!((self.schema,self.legacy_sha1.is_some()),(None,true)|(Some(2),false))
            &&self.legacy_sha1.as_deref().is_none_or(|v|v.len()==40&&v.bytes().all(|b|b.is_ascii_hexdigit())),
            "unknown or mixed WPS transfer source schema; retained");
        ensure!(model::valid_path(&self.path)&&!self.file_key.is_empty()&&self.group_id>0&&self.parent_id>=0&&
            !self.remote_name.is_empty()&&self.remote_name.len()<=4096&&
            ((self.expected_id==0&&self.expected_ver==0)||(self.expected_id>0&&self.expected_ver>0))&&
            self.revision.id.len()==32&&self.revision.id.bytes().all(|v|v.is_ascii_digit()||matches!(v,b'a'..=b'f'))&&
            cloudsync_base::ordinary_file::valid_digest(&self.revision.hash)&&
            self.generated_link==self.native_generation.is_none()&&self.native_generation.as_ref().is_none_or(|h|cloudsync_base::ordinary_file::valid_digest(h))&&self.prior_baseline_b3.as_ref().is_none_or(|h|cloudsync_base::ordinary_file::valid_digest(h)),
            "unqualified WPS transfer source");
        Ok(())
    }
    pub fn legacy_sha1(&self)->Result<Option<&str>>{self.validate_schema()?;Ok(self.legacy_sha1.as_deref())}
    fn require_new(&self)->Result<()>{
        self.validate_schema()?;ensure!(self.schema==Some(2),"legacy transfer source is evidence only; no dispatch");Ok(())
    }
    pub fn verify_prior_baseline(&self,index:&Connection)->Result<()>{
        let found=exact_baseline_raw(index,&self.path)?.map(|raw|model::digest(raw.as_bytes()));
        ensure!(found==self.prior_baseline_b3,"WPS durable prior baseline changed");Ok(())
    }
    pub fn verify_generation(&self,actual:Option<&str>,generated_link:bool)->Result<()>{
        ensure!(self.generated_link==generated_link&&self.native_generation.as_deref()==actual,"WPS durable source generation changed");Ok(())
    }
    pub fn slot(&self)->Result<String>{slot(self.group_id,self.parent_id,&self.remote_name)}
    pub fn object(&self)->Result<Option<String>>{object(self.group_id,self.expected_id)}
}
pub(super) fn slot(group:i64,parent:i64,name:&str)->Result<String>{
    ensure!(group>0&&parent>=0&&!name.is_empty(),"invalid WPS target slot");
    Ok(model::digest(&serde_json::to_vec(&json!(["wps-slot-v1",group,parent,name.to_lowercase()]))?))
}
pub(super) fn object(group:i64,id:i64)->Result<Option<String>>{
    ensure!(group>0&&id>=0,"invalid WPS object alias");
    if id==0{return Ok(None)}
    Ok(Some(model::digest(&serde_json::to_vec(&json!(["wps-object-v1",group,id]))?)))
}
type Row=TransferIntent<Source,Value,Value>;
pub(super) struct Journal{inner:TransferIntentJournal}
impl Journal {
    pub fn open(w:&Workspace,index:&Connection,create:bool)->Result<Option<Self>>{
        w.require_exclusive_owner()?;
        let binding:String=index.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
        ensure!(cloudsync_base::ordinary_file::valid_digest(&binding)&&!w.root_identity().is_empty(),"WPS transfer authority missing owner binding");
        let scope=model::digest(&serde_json::to_vec(&json!(["wps-host-transfer-v1",binding,w.root_identity()]))?);
        let Some(conn)=cloudsync_engine::workspace_policy_state::open_owned_workspace_state(w,create)? else{return Ok(None)};
        // No implicit schema creation during a non-mutating caller.
        if !create{
            let schema:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module='transfer_intent'",[],|r|r.get(0)).optional()?;
            if schema.is_none(){
                ensure!(!cloudsync_workspace_state::transfer_intent::has_pending_evidence(&conn)?,"orphaned host transfer authority");return Ok(None)
            }
        }
        Ok(Some(Self{inner:TransferIntentJournal::open(conn,&scope)?}))
    }
    pub fn prepare(&mut self,s:&Source)->Result<()>{
        s.require_new()?;
        let object=s.object()?;
        self.inner.prepare(&s.revision.id,&s.path,&s.slot()?,object.as_deref(),s)
    }
    pub fn load(&self,id:&str)->Result<Row>{let row:Row=self.inner.load(id)?;row.source.validate_schema()?;Ok(row)}
    pub fn find(&self,id:&str)->Result<Option<Row>>{
        match self.load(id){
            Ok(row)=>Ok(Some(row)),
            Err(e) if e.is::<rusqlite::Error>()&&matches!(e.downcast_ref::<rusqlite::Error>(),Some(rusqlite::Error::QueryReturnedNoRows))=>Ok(None),
            Err(e)=>Err(e),
        }
    }
    pub fn arm(&mut self,s:&Source)->Result<()>{s.require_new()?;self.inner.arm(&s.revision.id,s)}
    pub fn active_operations(&self)->Result<Vec<String>>{self.inner.active_operations()}
    pub fn require_path_clear(&self,path:&str)->Result<()>{self.inner.require_clear(path,None,None)}
    pub fn require_clear(&self,path:&str,group:i64,parent:i64,name:&str,id:i64)->Result<()>{
        let slot=slot(group,parent,name)?;let object=object(group,id)?;
        self.inner.require_clear(path,Some(&slot),object.as_deref())
    }
    pub fn abandon_prepared(&mut self,s:&Source)->Result<()>{
        self.inner.abandon_prepared(&s.revision.id,s,&json!({"kind":"before-dispatch"}))
    }
    /// This is called in the transport worker before its result leaves the
    /// worker. Even a response with no valid identity cannot become a receipt.
    /// Never persist arbitrary error text, a signed URL or a credential.
    pub fn record_transport(&mut self,s:&Source,result:&Result<(wps365_sdk::ObservedUploadOutcome,&'static str)>)->Result<()>{
        s.require_new()?;
        match result{
            Err(e) if wps365_sdk::client::is_unpublished_upload_error(e)||e.is::<super::transfers::PreSendSourceUnavailable>()||wps365_sdk::client::is_pre_upload_ticket_fault(e)=>{
                self.inner.record_confirmed_unpublished(&s.revision.id,s,&json!({"kind":if e.is::<super::transfers::PreSendSourceUnavailable>(){"host-confirmed-before-send"}else if wps365_sdk::client::is_pre_upload_ticket_fault(e){"sdk-confirmed-direct-ticket-preput"}else{"sdk-confirmed-unpublished"}}))
            }
            Err(e)=>{
                // A final source fence may fail AFTER a positive response.
                // Preserve that actual hint (never generic error text), but
                // codec/settlement remains unknown until independently qualified.
                let actual=e.downcast_ref::<wps365_sdk::client::PostCommitSourceUncertain>().map(|v|&v.observed);
                let receipt=actual.map(|out|json!({
                    "stored_size":out.stored_size,"stored_sha1":out.stored_sha1,
                    "hint":out.commit_identity_hint.as_ref().map(|h|json!({"file_id":h.file_id,"version":h.version,
                        "group":h.group_id,"parent":h.parent_id,"name":h.name,"size":h.size,"sha1":h.sha1}))
                }));
                self.inner.record_outcome(&s.revision.id,s,&json!({"kind":"unknown-result","postcommit_actual":receipt}),TransportObservation::Unknown)
            },
            Ok((out,c))=>{
                let stored_sha1=out.stored_sha1.as_str();
                let hint=out.commit_identity_hint.as_ref().filter(|h|
                    super::validate_observed_commit_hint(h,s.group_id,s.parent_id,&s.remote_name,out.stored_size,stored_sha1).is_ok()&&
                    (s.expected_id==0||(h.file_id==s.expected_id&&h.version>s.expected_ver)));
                let value=match hint{
                    Some(h)=>json!({"kind":"positive-response","file_id":h.file_id,"version":h.version,
                        "group":h.group_id,"parent":h.parent_id,"name":h.name,"hint_size":h.size,"hint_sha1":h.sha1,
                        "size":out.stored_size,"stored_sha1":stored_sha1,"codec":c}),
                    None=>json!({"kind":"response-identity-unknown","size":out.stored_size,"stored_sha1":stored_sha1,"codec":c}),
                };
                self.inner.record_outcome(&s.revision.id,s,&value,if hint.is_some(){TransportObservation::Positive}else{TransportObservation::Unknown})
            }
        }
    }
    /// Existing WPS exact listing/digest/held source confirmation must already
    /// have succeeded. Verify must precede the derived baseline transaction.
    pub fn verified(&mut self,s:&Source,confirmation:&Value)->Result<()>{
        let row=self.load(&s.revision.id)?;
        ensure!(&row.source==s&&row.phase==TransferPhase::Positive,"WPS durable transfer source or phase changed");
        self.inner.verified(&s.revision.id,s,&row.outcome.context("actual transport outcome missing")?,confirmation)
    }
    /// Explicit user-triggered Verify/Restore after an ambiguous commit reply.
    /// Preserves the original transport outcome bytes while recording the
    /// independently read-back verification.
    pub fn verified_explicit(&mut self,s:&Source,confirmation:&Value)->Result<()>{
        let row=self.load(&s.revision.id)?;
        ensure!(&row.source==s&&matches!(row.phase,TransferPhase::Positive|TransferPhase::Unknown),"WPS durable transfer source or phase changed");
        self.inner.verified(&s.revision.id,s,&row.outcome.context("actual transport outcome missing")?,confirmation)
    }
    /// Clear an exact unconfirmed operation only after explicit user review
    /// digest + `--confirm-user-decision`.
    pub fn clear_user_confirmed(&mut self,op:&str)->Result<bool>{
        self.inner.clear_user_confirmed(op)
    }
    /// Projection is a derived SQLite row, not another durable authority.
    /// Read back exact committed raw bytes before releasing the active aliases.
    pub fn phase(&self,s:&Source)->Result<TransferPhase>{
        let row=self.load(&s.revision.id)?;
        ensure!(&row.source==s,"durable source differs from admitted worker");Ok(row.phase)
    }
    pub fn projected(&mut self,index:&Connection,s:&Source,confirmation:&Value,expected:&Baseline)->Result<()>{
        let raw:String=index.query_row("SELECT data FROM wps_base WHERE path=?1",[&s.path],|r|r.get(0))?;
        ensure!(serde_json::to_string(expected)?==raw,"derived WPS baseline readback differs");
        let row=self.load(&s.revision.id)?;
        ensure!(&row.source==s&&row.phase==TransferPhase::Verified&&row.verified.as_ref()==Some(confirmation),"WPS durable verification differs");
        self.inner.projected(&s.revision.id,confirmation,&model::digest(raw.as_bytes()))
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn wps_source_b3_schema_preserves_legacy_json_and_refuses_legacy_dispatch()->Result<()>{
        let r=UploadRevision{id:"a".repeat(32),hash:"b".repeat(64),size:12};
        let source=Source::new(&r,"Root/a","physical",7,8,"a",0,0,Some("c".repeat(64)),false,9,None)?;
        let value=serde_json::to_value(&source)?;
        assert_eq!(value["schema"],2);assert!(value.get("sha1").is_none());
        assert!(source.legacy_sha1()?.is_none());source.require_new()?;
        // Recreate the exact old field layout, then round-trip old source
        // bytes without imposing schema2, erasing a SHA1 or admitting replay.
        let mut legacy=source.clone();legacy.schema=None;legacy.legacy_sha1=Some("d".repeat(40));
        let raw=serde_json::to_string(&legacy)?;
        let loaded:Source=serde_json::from_str(&raw)?;
        assert_eq!(serde_json::to_string(&loaded)?,raw);
        assert_eq!(loaded.legacy_sha1()?,Some("dddddddddddddddddddddddddddddddddddddddd"));
        assert!(loaded.require_new().is_err());
        let mut mixed=loaded.clone();mixed.schema=Some(2);assert!(mixed.validate_schema().is_err());
        let mut missing=loaded;missing.legacy_sha1=None;assert!(missing.validate_schema().is_err());
        Ok(())
    }
    #[test]
    fn wps_slot_and_object_are_separate_stable_aliases()->Result<()>{
        assert_eq!(slot(7,9,"Foo")?,slot(7,9,"foo")?);
        assert_ne!(slot(7,9,"Foo")?,slot(7,10,"Foo")?);
        assert_ne!(slot(7,9,"Foo")?,object(7,9)?.unwrap());
        assert_eq!(object(7,0)?,None);
        assert_ne!(object(7,9)?,object(8,9)?);Ok(())
    }
}
