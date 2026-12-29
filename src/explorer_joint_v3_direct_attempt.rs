// Detached dedicated Direct projection attempt journal, not a runnable route.
// Future parent module must own the typed E callback, exact fresh V3 binding
// admission, guarded CREATE_NEW display bytes and strict native ACK.
// No old marker2/4 schema, public enum, or route is modified here.
use super::*;
const ATTEMPT_TABLE:&str="joint_v3_direct_projection_attempt_v1";
const ATTEMPT_DDL:&str="CREATE TABLE joint_v3_direct_projection_attempt_v1(path_key TEXT PRIMARY KEY,token TEXT NOT NULL UNIQUE,plan_raw BLOB NOT NULL,plan_digest TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('Armed','StickyUncertain','Complete')),item_fid TEXT,ack_digest TEXT)";
const MAX_DIRECT_ATTEMPTS:usize=128;

#[derive(Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectAttemptPlanV1{
    schema:u32,token:String,path_key:String,root_fid:String,registration:String,owner_epoch:String,
    binding_marker_fid:String,binding_marker_digest:String,provenance:DirectV2ProjectionProvenanceV1,
}
struct DirectArmedAttempt{plan:DirectAttemptPlanV1,raw:Vec<u8>,digest:String}

// These capabilities deliberately have no constructor/call path in this
// detached source. The concrete future wrapper mints Fresh only from its
// own guarded fresh register+CREATE_NEW marker, and Outer only *after*
// E's with_current_direct_v2_layout returns success after its final recheck;
// exact strictly observed native ACK/durable history must already exist.
// Merely having a serialized plan, marker, or successful status is not enough.
struct FreshDirectBindingAdmission{root_fid:String,registration:String,owner_epoch:String,marker_fid:String}
struct OuterDirectV2Rechecked{
    token:String,plan_digest:String,root_fid:String,registration:String,owner_epoch:String,
    item_fid:String,ack_digest:String,provenance_digest:String,
}
fn schema_full(owner:&JointV3RootOwner)->Result<()>{
    owner.verify_live_owner()?;
    ensure!(owner.db.query_row("PRAGMA synchronous",[],|r|r.get::<_,i64>(0))?==2,
        "direct projection durable journal requires FULL");
    ensure!(owner.db.is_autocommit(),"direct projection journal requires autocommit");
    Ok(())
}
fn schema_exact(owner:&JointV3RootOwner)->Result<()>{
    schema_full(owner)?;
    ensure!(owner.db.query_row(
        "SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name=?1 AND tbl_name=?1 AND typeof(sql)='text' AND sql=?2",
        params![ATTEMPT_TABLE,ATTEMPT_DDL],|r|r.get::<_,i64>(0))?==1,
        "direct attempt schema absent or changed; HOLD");
    ensure!(owner.db.query_row("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name=?1",
        [ATTEMPT_TABLE],|r|r.get::<_,i64>(0))?==3,
        "direct attempt unexpected trigger/index; HOLD");
    ensure!(owner.db.query_row("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name=?1 AND type='index' AND sql IS NULL
        AND name IN ('sqlite_autoindex_joint_v3_direct_projection_attempt_v1_1','sqlite_autoindex_joint_v3_direct_projection_attempt_v1_2')",
        [ATTEMPT_TABLE],|r|r.get::<_,i64>(0))?==2,"direct attempt automatic indexes changed");
    for (index,column,origin) in [("sqlite_autoindex_joint_v3_direct_projection_attempt_v1_1","path_key","pk"),
        ("sqlite_autoindex_joint_v3_direct_projection_attempt_v1_2","token","u")]{
        ensure!(owner.db.query_row("SELECT count(*) FROM pragma_index_list(?1,'main') WHERE name=?2 AND \"unique\"=1 AND origin=?3 AND partial=0",
            params![ATTEMPT_TABLE,index,origin],|r|r.get::<_,i64>(0))?==1,
            "direct attempt index authority changed");
        ensure!(owner.db.query_row("SELECT count(*) FROM pragma_index_info(?1,'main')",
            [index],|r|r.get::<_,i64>(0))?==1
            &&owner.db.query_row("SELECT count(*) FROM pragma_index_info(?1,'main') WHERE seqno=0 AND name=?2",
                params![index,column],|r|r.get::<_,i64>(0))?==1,"direct attempt indexed role changed");
    }
    Ok(())
}
fn initialize_fresh_attempt_schema(owner:&JointV3RootOwner,live:&CurrentDirectV2Layout<'_, '_>,
    marker:&mut HeldDirectV2BindingMarker,fresh:FreshDirectBindingAdmission,recheck:&dyn Fn()->Result<()>)->Result<()>{
    recheck()?;schema_full(owner)?;marker.verify(owner,live)?;
    ensure!(fresh.root_fid==owner.root_physical_id()&&fresh.registration==owner.registration_generation_hex()
        &&fresh.owner_epoch==owner.owner_epoch_hex()&&fresh.marker_fid==marker.id,
        "direct fresh schema admission owner mismatch");
    ensure!(fs::read_dir(owner.sync_root())?.next().is_none()
        &&projection_intent::check_idle(&owner.db,owner.state_dir())?==0
        &&owner.db.query_row("SELECT count(*) FROM main.joint_v3_item_publications",[],|r|r.get::<_,i64>(0))?==0,
        "direct dedicated root is not fresh; never adopt");
    // No IF NOT EXISTS. Any partial marker/schema sequence retains owned
    // evidence but cannot become a first admission through an ordinary open.
    owner.db.execute(ATTEMPT_DDL,[])?;
    schema_exact(owner)?;marker.verify(owner,live)?;recheck()
}
fn canonical_plan(plan:&DirectAttemptPlanV1)->Result<Vec<u8>>{
    let raw=serde_json::to_vec(plan)?;
    ensure!(!raw.is_empty()&&raw.len()<=64*1024,"direct attempt plan bounded");
    Ok(raw)
}
fn marker_digest(marker:&HeldDirectV2BindingMarker)->String{
    blake3::hash(&marker.raw).to_hex().to_string()
}
fn validate_complete_history(owner:&JointV3RootOwner,marker:&HeldDirectV2BindingMarker)->Result<usize>{
    schema_exact(owner)?;
    let expected:usize=owner.db.query_row("SELECT count(*) FROM main.joint_v3_direct_projection_attempt_v1",[],|r|r.get::<_,i64>(0))?.try_into()?;
    ensure!(expected<=MAX_DIRECT_ATTEMPTS,"direct history row count bound");
    // Bound SQL values before loading raw BLOBs/strings. An invalid row is
    // excluded from this query and must fail the exact count below.
    let mut q=owner.db.prepare("SELECT path_key,token,plan_raw,plan_digest,state,item_fid,ack_digest FROM main.joint_v3_direct_projection_attempt_v1
        WHERE typeof(path_key)='text' AND length(CAST(path_key AS BLOB)) BETWEEN 1 AND 2048
        AND typeof(token)='text' AND length(CAST(token AS BLOB))=32
        AND typeof(plan_raw)='blob' AND length(plan_raw) BETWEEN 1 AND 65536
        AND typeof(plan_digest)='text' AND length(CAST(plan_digest AS BLOB))=64
        AND typeof(state)='text' AND length(CAST(state AS BLOB))<=20
        AND (item_fid IS NULL OR (typeof(item_fid)='text' AND length(CAST(item_fid AS BLOB))=25))
        AND (ack_digest IS NULL OR (typeof(ack_digest)='text' AND length(CAST(ack_digest AS BLOB))=64))")?;
    let mut rows=q.query([])?;let mut count=0usize;let mut paths=BTreeSet::new();let mut item_ids=BTreeSet::new();
    while let Some(row)=rows.next()?{
        count+=1;ensure!(count<=MAX_DIRECT_ATTEMPTS,"direct history row bound");
        let(path,token,raw,digest,state,item,ack):(String,String,Vec<u8>,String,String,Option<String>,Option<String>)=
            (row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?);
        ensure!(state=="Complete","direct projection pending or uncertain; sticky HOLD");
        ensure!(raw.len()<=64*1024&&valid_digest_hex(&digest)&&blake3::hash(&raw).to_hex().as_str()==digest,
            "direct history plan digest/extent invalid");
        let plan:DirectAttemptPlanV1=serde_json::from_slice(&raw)?;
        ensure!(canonical_plan(&plan)?==raw&&plan.schema==1&&plan.token==token&&plan.path_key==path
            &&path==plan.provenance.relative_path.to_lowercase()&&paths.insert(path)
            &&plan.root_fid==owner.root_physical_id()&&plan.registration==owner.registration_generation_hex()
            &&plan.owner_epoch==owner.owner_epoch_hex()&&plan.binding_marker_fid==marker.id
            &&plan.binding_marker_digest==marker_digest(marker),"direct history owner/plan drift");
        let item=item.context("direct completed history item missing")?;
        let ack=ack.context("direct completed history ACK missing")?;
        ensure!(item_ids.insert(item.clone())&&valid_digest_hex(&ack),"direct complete history alias/ACK");
        parse_physical_id(&item)?;
        let old=owner.read_stored_item(&item)?.context("direct native history row vanished")?;
        let p=&plan.provenance;
        ensure!(old.state=="Acknowledged"&&old.relative_path==p.relative_path&&old.layout_tag==p.layout.tag()
            &&old.catalog_generation==p.operation_generation&&old.source_digest==p.source_digest
            &&old.manifest_digest==p.layout.seal()&&old.catalog_digest==p.operation_catalog_digest
            &&old.baseline_digest==p.canonical_digest()?&&old.vector==p.layout.semantic_resources()
            &&old.ack_digest.as_deref()==Some(ack.as_str()),"direct native history row mismatch");
    }
    ensure!(count==expected,"direct history row extent/type invalid");
    // Dedicated root cannot mix legacy/policy rows or use native rows as
    // implicit migration authority.
    ensure!(owner.db.query_row("SELECT count(*) FROM main.joint_v3_item_publications",[],|r|r.get::<_,i64>(0))?
        ==i64::try_from(count)?,"direct attempt/native complete census diverged");
    Ok(count)
}
impl DirectArmedAttempt{
    // Called while original typed E callback is live, before any display
    // creation/data write/SetAsync. Existing same-generation idempotence is
    // a different read-only branch, never arms or overwrites a target.
    fn arm_fresh(owner:&JointV3RootOwner,live:&CurrentDirectV2Layout<'_, '_>,
        marker:&mut HeldDirectV2BindingMarker,recheck:&dyn Fn()->Result<()>)->Result<Self>{
        recheck()?;marker.verify(owner,live)?;
        ensure!(validate_complete_history(owner,marker)?<MAX_DIRECT_ATTEMPTS,"direct attempt bound");
        projection_intent::check_idle(&owner.db,owner.state_dir())?;
        let provenance=DirectV2ProjectionProvenanceV1::inspect(live)?;
        let path_key=provenance.relative_path.to_lowercase();
        let target=owner.sync_root().join(provenance.relative_path.replace('/',"\\"));
        ensure!(fs::symlink_metadata(&target).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
            "direct fresh target occupied or unknown");
        ensure!(owner.db.query_row("SELECT count(*) FROM main.joint_v3_direct_projection_attempt_v1 WHERE path_key=?1",
            [&path_key],|r|r.get::<_,i64>(0))?==0,"direct path already has durable history; no replay");
        let plan=DirectAttemptPlanV1{schema:1,token:hex_bytes(&fresh_token_16()?),path_key,
            root_fid:owner.root_physical_id().to_owned(),registration:owner.registration_generation_hex(),
            owner_epoch:owner.owner_epoch_hex(),binding_marker_fid:marker.id.clone(),binding_marker_digest:marker_digest(marker),
            provenance};
        let raw=canonical_plan(&plan)?;let digest=blake3::hash(&raw).to_hex().to_string();
        marker.verify(owner,live)?;recheck()?;schema_exact(owner)?;
        let n=owner.db.execute("INSERT INTO main.joint_v3_direct_projection_attempt_v1(path_key,token,plan_raw,plan_digest,state,item_fid,ack_digest)
            SELECT ?1,?2,?3,?4,'Armed',NULL,NULL WHERE NOT EXISTS(SELECT 1 FROM main.joint_v3_direct_projection_attempt_v1 WHERE state!='Complete')",
            params![&plan.path_key,&plan.token,&raw,&digest])?;
        ensure!(n==1,"direct durable arm CAS refused");
        let armed=Self{plan,raw,digest};armed.verify_armed(owner,marker)?;marker.verify(owner,live)?;recheck()?;Ok(armed)
    }
    fn verify_armed(&self,owner:&JointV3RootOwner,marker:&HeldDirectV2BindingMarker)->Result<()>{
        schema_exact(owner)?;
        ensure!(self.plan.root_fid==owner.root_physical_id()&&self.plan.registration==owner.registration_generation_hex()
            &&self.plan.owner_epoch==owner.owner_epoch_hex()&&self.plan.binding_marker_fid==marker.id
            &&self.plan.binding_marker_digest==marker_digest(marker),"direct armed owner changed");
        ensure!(owner.db.query_row(
            "SELECT count(*) FROM main.joint_v3_direct_projection_attempt_v1 WHERE path_key=?1 AND token=?2
            AND typeof(plan_raw)='blob' AND plan_raw=?3 AND typeof(plan_digest)='text' AND plan_digest=?4
            AND state='Armed' AND item_fid IS NULL AND ack_digest IS NULL",
            params![&self.plan.path_key,&self.plan.token,&self.raw,&self.digest],|r|r.get::<_,i64>(0))?==1,
            "direct armed durable plan changed");
        Ok(())
    }
    // If this itself fails, Armed is still a blocking pending state. Neither
    // Armed nor StickyUncertain may be auto-replayed/cleared by the route.
    fn mark_uncertain(&self,owner:&JointV3RootOwner,marker:&HeldDirectV2BindingMarker)->Result<()>{
        self.verify_armed(owner,marker)?;
        ensure!(owner.db.execute("UPDATE main.joint_v3_direct_projection_attempt_v1 SET state='StickyUncertain'
            WHERE path_key=?1 AND token=?2 AND plan_digest=?3 AND plan_raw=?4 AND state='Armed'",
            params![&self.plan.path_key,&self.plan.token,&self.digest,&self.raw])?==1,"direct sticky CAS refused");
        Ok(())
    }
    // Must only receive the private post-outer-recheck capability. Local
    // durable/native ACK equality is independently re-observed again here;
    // this is not a new remote snapshot or authority to change the display.
    fn complete_after_outer(self,owner:&JointV3RootOwner,marker:&mut HeldDirectV2BindingMarker,
        outer:OuterDirectV2Rechecked)->Result<()>{
        self.verify_armed(owner,marker)?;
        ensure!(outer.token==self.plan.token&&outer.plan_digest==self.digest&&outer.root_fid==self.plan.root_fid
            &&outer.registration==self.plan.registration&&outer.owner_epoch==self.plan.owner_epoch
            &&outer.provenance_digest==self.plan.provenance.canonical_digest()?&&valid_digest_hex(&outer.ack_digest),
            "direct final outer recheck token/provenance mismatch");
        HeldDirectV2BindingMarker::verify_resident_named(&marker.file,&marker.path,&marker.id,marker.raw.len() as u64)?;
        marker.file.seek(SeekFrom::Start(0))?;let mut raw=Vec::new();(&mut marker.file).take(16*1024+1).read_to_end(&mut raw)?;
        ensure!(raw==marker.raw&&marker_digest(marker)==self.plan.binding_marker_digest,"direct final marker changed");
        let p=&self.plan.provenance;
        let target=owner.sync_root().join(p.relative_path.replace('/',"\\"));
        let(canonical,relative,item,volume,file)=owner.resolve_same_root_file(&target)?;
        ensure!(relative==p.relative_path&&item==outer.item_fid&&item!=p.source_fid,"direct final item identity drifted");
        let mut held=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00200000|0x00100000).open(&canonical)?;
        JointV3RootOwner::verify_held_sync_root_file(owner.sync_root(),&held,&canonical,&item)?;
        held.seek(SeekFrom::Start(0))?;verify_guarded_projection_bytes(&mut held,&item,p.source_bytes,&p.source_digest,&p.source_digest)?;
        let old=owner.read_stored_item(&item)?.context("direct final ACK missing")?;
        let projected=project_v3_display_vector(&p.layout.semantic_resources())?;
        ensure!(old.layout_tag==p.layout.tag()&&old.catalog_generation==p.operation_generation&&old.source_digest==p.source_digest
            &&old.manifest_digest==p.layout.seal()&&old.catalog_digest==p.operation_catalog_digest&&old.baseline_digest==p.canonical_digest()?
            &&old.vector==projected&&old.ack_digest.as_deref()==Some(outer.ack_digest.as_str()),
            "direct final durable native ACK provenance changed");
        let(_,ack)=owner.read_acknowledged_item(&canonical,&relative,volume,file,&old)?;
        ensure!(ack==outer.ack_digest,"direct final strict native ACK changed");
        JointV3RootOwner::verify_held_sync_root_file(owner.sync_root(),&held,&canonical,&item)?;
        held.seek(SeekFrom::Start(0))?;verify_guarded_projection_bytes(&mut held,&item,p.source_bytes,&p.source_digest,&p.source_digest)?;
        projection_intent::check_idle(&owner.db,owner.state_dir())?;
        self.verify_armed(owner,marker)?;
        HeldDirectV2BindingMarker::verify_resident_named(&marker.file,&marker.path,&marker.id,marker.raw.len() as u64)?;
        let count=owner.db.query_row("SELECT count(*) FROM main.joint_v3_direct_projection_attempt_v1",[],|r|r.get::<_,i64>(0))?;
        ensure!(count>0&&count<=MAX_DIRECT_ATTEMPTS as i64
            &&owner.db.query_row("SELECT count(*) FROM main.joint_v3_direct_projection_attempt_v1 WHERE state='Complete'",[],|r|r.get::<_,i64>(0))?==count-1
            &&owner.db.query_row("SELECT count(*) FROM main.joint_v3_item_publications",[],|r|r.get::<_,i64>(0))?==count,
            "direct final complete native/outer census changed");
        ensure!(owner.db.execute("UPDATE main.joint_v3_direct_projection_attempt_v1 SET state='Complete',item_fid=?1,ack_digest=?2
            WHERE path_key=?3 AND token=?4 AND plan_digest=?5 AND plan_raw=?6 AND state='Armed' AND item_fid IS NULL AND ack_digest IS NULL",
            params![&item,&ack,&self.plan.path_key,&self.plan.token,&self.digest,&self.raw])?==1,
            "direct final durable completion CAS refused");
        Ok(())
    }
}
// Concrete fresh native publication. Only a typed E callback plus owned
// binding and durable root-level attempt enters this path. It never accepts
// caller-provided vectors or a prior native row. The old publisher APIs
// remain unchanged; this narrow native attempt uses the same actual FFI,
// strict readback and exact semantic/presentation vector functions.
struct DirectNativeAckData{item_fid:String,ack_digest:String}
fn publish_fresh_native(owner:&JointV3RootOwner,armed:&DirectArmedAttempt,
    prepared:&mut PreparedProjection,fence:&dyn Fn()->Result<()>)->Result<DirectNativeAckData>{
    fence()?;
    let p=&armed.plan.provenance;
    let target=owner.sync_root().join(p.relative_path.replace('/',"\\"));
    let(canonical,relative,item,volume,file)=owner.resolve_same_root_file(&target)?;
    ensure!(relative==p.relative_path&&item!=p.source_fid&&prepared.pending.is_some()
        &&owner.read_stored_item(&item)?.is_none(),"direct native target is not fresh guarded projection");
    let semantic=p.layout.semantic_resources();
    let projected=project_v3_display_vector(&semantic)?;
    let properties:Vec<u8>=semantic.iter().map(|(id,_)|*id).collect();
    let icons:Vec<u16>=semantic.iter().map(|(_,id)|*id).collect();
    let generation=owner.registration_generation_hex();
    let native_attempt=hex_bytes(&fresh_token_16()?);
    let provenance_digest=p.canonical_digest()?;
    let native_verify=|prepared:&mut PreparedProjection|->Result<()>{
        fence()?;prepared.parent.verify()?;
        JointV3RootOwner::verify_held_sync_root_file(owner.sync_root(),&prepared.held,&canonical,&item)?;
        prepared.held.seek(SeekFrom::Start(0))?;
        verify_guarded_projection_bytes(&mut prepared.held,&item,p.source_bytes,&p.source_digest,&p.source_digest)?;
        fence()
    };
    native_verify(prepared)?;
    ensure!(owner.db.execute("INSERT INTO joint_v3_item_publications
        (root_physical_id,registration_generation,item_physical_id,relative_path,layout_tag,catalog_generation,
        source_digest,manifest_digest,catalog_digest,baseline_digest,vector_json,state,attempt_token,ack_digest,updated_ms)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,'ArmedAttempt',?12,NULL,?13)",
        params![owner.root_physical_id(),&generation,&item,&relative,p.layout.tag(),i64::try_from(p.operation_generation)?,
            &p.source_digest,p.layout.seal(),&p.operation_catalog_digest,&provenance_digest,
            serde_json::to_string(&projected)?,&native_attempt,now_unix_ms()])?==1,"direct native durable arm refused");
    let mark_native_uncertain=||{
        let _=owner.db.execute("UPDATE joint_v3_item_publications SET state='StickyUncertain',updated_ms=?1
            WHERE root_physical_id=?2 AND registration_generation=?3 AND item_physical_id=?4 AND attempt_token=?5 AND state='ArmedAttempt'",
            params![now_unix_ms(),owner.root_physical_id(),&generation,&item,&native_attempt]);
    };
    extern "C" fn trampoline(ctx:*mut c_void)->i32{
        if ctx.is_null(){return 0}
        let cb=unsafe{&mut *(ctx as *mut &mut dyn FnMut()->bool)};
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(||cb())){Ok(true)=>1,_=>0}
    }
    let attempt=(||->Result<String>{
        native_verify(prepared)?;
        let raw={
            let mut call=||->bool{native_verify(prepared).is_ok()};
            let mut dyn_call:&mut dyn FnMut()->bool=&mut call;
            unsafe{cs_shell_publish_joint_v3_vector(
                wide(owner.sync_root()).as_ptr(),wide(&canonical).as_ptr(),
                owner.registration_generation.as_ptr(),owner.root_volume,owner.root_file,volume,file,0,
                properties.as_ptr(),icons.as_ptr(),semantic.len() as u32,Some(trampoline),
                (&mut dyn_call as *mut &mut dyn FnMut()->bool).cast())}
        };
        ensure!(raw==0,"direct native SetAsync refused or uncertain");
        let mut observed=None;
        for n in 0..25{
            native_verify(prepared)?;
            match raw_read_joint_v3_custom_states(owner.sync_root(),&canonical,&owner.registration_generation,
                owner.root_volume,owner.root_file,volume,file,false)?{
                obs@(JointV3ReadbackObservation::ConfirmedNonEmpty(_)|JointV3ReadbackObservation::ConfirmedEmpty)=>{observed=Some(obs);break},
                JointV3ReadbackObservation::UnreadableOrUnknown if n+1<25=>std::thread::sleep(Duration::from_millis(40)),
                _=>bail!("direct native strict readback unavailable or malformed"),
            }
        }
        let(_,ack)=verify_readback_matches_vector(
            &observed.context("direct strict native ACK missing")?,
            &projected,
            owner.root_physical_id(),
            &generation,
            &item,
        )?;
        native_verify(prepared)?;
        ensure!(owner.db.execute("UPDATE joint_v3_item_publications SET state='Acknowledged',ack_digest=?1,updated_ms=?2
            WHERE root_physical_id=?3 AND registration_generation=?4 AND item_physical_id=?5 AND state='ArmedAttempt' AND attempt_token=?6",
            params![&ack,now_unix_ms(),owner.root_physical_id(),&generation,&item,&native_attempt])?==1,
            "direct native ACK durable CAS refused");
        Ok(ack)
    })();
    let ack=match attempt{Ok(value)=>value,Err(e)=>{mark_native_uncertain();return Err(e)}};
    // Root-level armed attempt remains pending even when the native row has
    // reached Acknowledged. Exact projection payload history completes only
    // under the same actual native/current typed fence.
    let pending=prepared.pending.take().context("direct fresh payload pending disappeared")?;
    let fields=projection_intent::ProjectionAckFields{root_physical_id:owner.root_physical_id(),
        registration_generation_hex:&generation,item_physical_id:&item,source_physical_id:&p.source_fid,
        relative_path:&relative,catalog_generation:p.operation_generation,layout_tag:p.layout.tag(),ack_digest:&ack};
    let stored=owner.read_stored_item(&item)?.context("direct native ACK row missing after commit")?;
    pending.require_ack_fields(&stored,&fields)?;
    let parent=&prepared.parent;
    pending.finish_fields(&owner.db,&mut prepared.held,&fields,&||{
        owner.verify_live_owner()?;parent.verify()?;fence()
    })?;
    native_verify(prepared)?;
    Ok(DirectNativeAckData{item_fid:item,ack_digest:ack})
}

const ADMISSION_PENDING:&str="joint-v3-direct-v2-registration.pending";
const ADMISSION_COMPLETE:&str="joint-v3-direct-v2-registration.complete";
struct HeldAdmissionFile{path:PathBuf,file:File,id:String,raw:Vec<u8>}
impl HeldAdmissionFile{
    fn create_new(path:PathBuf,raw:Vec<u8>)->Result<Self>{
        use std::io::Write;
        ensure!(!raw.is_empty()&&raw.len()<=16*1024,"direct registration marker extent");
        let mut writer=security::open_move_locked(&path,true)?;
        let id=security::locked_id(&writer)?;
        security::private_file_locked(&writer)?;security::locked_path_matches(&writer,&path)?;
        writer.write_all(&raw)?;writer.sync_all()?;
        ensure!(writer.metadata()?.len()==raw.len() as u64,"direct registration marker extent changed");
        drop(writer);
        let file=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00200000|0x00100000).open(&path)?;
        let mut out=Self{path,file,id,raw};out.verify()?;Ok(out)
    }
    fn verify(&mut self)->Result<()>{
        HeldDirectV2BindingMarker::verify_resident_named(&self.file,&self.path,&self.id,self.raw.len() as u64)?;
        self.file.seek(SeekFrom::Start(0))?;let mut raw=Vec::new();(&mut self.file).take(16*1024+1).read_to_end(&mut raw)?;
        ensure!(raw==self.raw,"direct registration marker bytes drifted");
        HeldDirectV2BindingMarker::verify_resident_named(&self.file,&self.path,&self.id,self.raw.len() as u64)
    }
    fn digest(&self)->String{blake3::hash(&self.raw).to_hex().to_string()}
}

// This owner is only obtainable from the concrete new-root admission below.
// No existing registration or raw binding bytes grant this type.
pub(in crate::explorer_joint_v3_publisher) struct BoundDirectProjectionOwner{
    owner:JointV3RootOwner,marker:HeldDirectV2BindingMarker,
    admission:HeldAdmissionFile,complete:HeldAdmissionFile,
}
#[derive(Serialize)]
pub(in crate::explorer_joint_v3_publisher) struct DirectProjectionObservedReceipt{
    item_fid:String,source_fid:String,relative:String,layout:String,ack_digest:String,provenance_digest:String,
    native_write:bool,cross_object_atomic_snapshot:bool,
}
fn complete_registration_bytes(owner:&JointV3RootOwner,marker:&HeldDirectV2BindingMarker,admission:&HeldAdmissionFile)->Result<Vec<u8>>{
    Ok(serde_json::to_vec(&serde_json::json!({"schema":1,"kind":"direct_v2_dedicated_registration_complete",
        "root_fid":owner.root_physical_id(),"registration":owner.registration_generation_hex(),"owner_epoch":owner.owner_epoch_hex(),
        "admission_fid":admission.id,"admission_digest":admission.digest(),"binding_fid":marker.id,"binding_digest":marker_digest(marker)}))?)
}
impl BoundDirectProjectionOwner{
    pub(in crate::explorer_joint_v3_publisher) fn register_fresh(grant:&ReadonlyS3ProcessorGrant,
        held:&crate::direct::direct_processor_dispatch::ColdV2HeldSelection<'_>,selected:&str,master:&str,
        root:&Path,state:&Path)->Result<Self>{
        let(owner,marker,mut admission)=grant.with_current_direct_v2_layout(held,selected,master,|live,recheck|{
            recheck()?;
            ensure!(root.is_absolute()&&state.is_absolute()&&root.canonicalize()?==root&&state.canonicalize()?==state
                &&disjoint_windows_components(root,state)?,"direct dedicated fresh root/state path invalid");
            security::private_dir(root)?;security::private_dir(state)?;
            ensure!(fs::read_dir(root)?.next().is_none()&&fs::read_dir(state)?.next().is_none(),
                "direct dedicated root/state must both be empty; no adoption");
            let anchor=grant.projection_anchor()?;
            for role in anchor.roles(){ensure!(disjoint_windows_components(role.path(),root)?
                &&disjoint_windows_components(role.path(),state)?,"direct dedicated scope overlaps source state");}
            let root_id=security::identity(root,true)?;let state_id=security::identity(state,true)?;
            ensure!(root_id!=state_id&&!anchor.roles().iter().any(|role|role.fid()==root_id||role.fid()==state_id),
                "direct dedicated root/state aliases source roles");
            let p=DirectV2ProjectionProvenanceV1::inspect(live)?;
            let roles:std::collections::BTreeMap<_,_>=anchor.roles().iter().map(|role|(role.name(),role.fid())).collect();
            let admission_raw=serde_json::to_vec(&serde_json::json!({"schema":1,"kind":"direct_v2_dedicated_registration_pending",
                "root_fid":root_id,"state_fid":state_id,"direct_roles":roles,"binding":p.binding_digest,
                "direct_owner":p.owner_incarnation,"direct_epoch":p.remote_epoch,"source_provenance_digest":p.canonical_digest()?}))?;
            let mut admission=HeldAdmissionFile::create_new(state.join(ADMISSION_PENDING),admission_raw)?;
            admission.verify()?;recheck()?;
            let mut owner=JointV3RootOwner::register_fresh_root_inner(state,root)?;
            ensure!(owner.root_physical_id()==root_id&&security::identity(state,true)?==state_id,
                "direct dedicated registration changed physical scope; retain pending");
            admission.verify()?;recheck()?;owner.connect_cf()?;
            admission.verify()?;recheck()?;
            let binding=DirectV2ProjectionBindingV1::inspect(&owner,grant)?;
            let bound=HeldAdmissionFile::create_new(state.join(DIRECT_BINDING_MARKER),binding.canonical_bytes()?)?;
            let binding_fid=bound.id.clone();drop(bound);
            let mut marker=HeldDirectV2BindingMarker::open(&owner,live)?;
            ensure!(marker.id==binding_fid&&marker.id!=admission.id,"direct binding CREATE_NEW identity changed");
            let fresh=FreshDirectBindingAdmission{root_fid:owner.root_physical_id().to_owned(),
                registration:owner.registration_generation_hex(),owner_epoch:owner.owner_epoch_hex(),marker_fid:marker.id.clone()};
            initialize_fresh_attempt_schema(&owner,live,&mut marker,fresh,recheck)?;
            admission.verify()?;marker.verify(&owner,live)?;recheck()?;
            Ok((owner,marker,admission))
        })?;
        // E has now performed the outer same-current-head/owner/source
        // recheck. Failed registration after native effect leaves pending;
        // no completion marker is minted and no automatic reopen exists.
        owner.verify_live_owner()?;admission.verify()?;
        let complete_raw=complete_registration_bytes(&owner,&marker,&admission)?;
        let complete=HeldAdmissionFile::create_new(state.join(ADMISSION_COMPLETE),complete_raw)?;
        ensure!(complete.id!=admission.id&&complete.id!=marker.id,"direct registration marker alias");
        Ok(Self{owner,marker,admission,complete})
    }
    fn verify_admission(&mut self,live:&CurrentDirectV2Layout<'_, '_>)->Result<()>{
        self.admission.verify()?;self.complete.verify()?;self.marker.verify(&self.owner,live)?;
        ensure!(self.admission.path==self.owner.state_dir().join(ADMISSION_PENDING)
            &&self.complete.path==self.owner.state_dir().join(ADMISSION_COMPLETE)
            &&self.complete.raw==complete_registration_bytes(&self.owner,&self.marker,&self.admission)?,
            "direct registration completion marker drift");
        Ok(())
    }
    pub(in crate::explorer_joint_v3_publisher) fn publish_selected(&mut self,grant:&ReadonlyS3ProcessorGrant,
        held:&crate::direct::direct_processor_dispatch::ColdV2HeldSelection<'_>,selected:&str,master:&str)->Result<DirectProjectionObservedReceipt>{
        // The current narrow route never overwrites or updates old bytes.
        // Existing exact same-generation Direct ACK remains a separate read
        // only branch, with a complete journal and strict actual readback.
        enum ResultKind{Existing(DirectProjectionObservedReceipt),Fresh(DirectArmedAttempt,DirectNativeAckData)}
        let result=grant.with_current_direct_v2_layout(held,selected,master,|live,recheck|{
            self.verify_admission(live)?;recheck()?;
            validate_complete_history(&self.owner,&self.marker)?;
            let p=DirectV2ProjectionProvenanceV1::inspect(live)?;
            let prior:Option<(String,String)>=self.owner.db.query_row(
                "SELECT item_fid,ack_digest FROM main.joint_v3_direct_projection_attempt_v1
                 WHERE path_key=?1 AND state='Complete' AND typeof(item_fid)='text' AND length(item_fid)=25
                 AND typeof(ack_digest)='text' AND length(ack_digest)=64",
                [p.relative_path.to_lowercase()],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
            if let Some((item,ack))=prior{
                verify_existing_direct_native_ack(&self.owner,live,&mut self.marker,recheck,&item,&ack)?;
                self.verify_admission(live)?;
                return Ok(ResultKind::Existing(DirectProjectionObservedReceipt{item_fid:item,source_fid:p.source_fid.clone(),
                    relative:p.relative_path.clone(),layout:p.layout.tag().into(),ack_digest:ack,provenance_digest:p.canonical_digest()?,
                    native_write:false,cross_object_atomic_snapshot:false}));
            }
            let armed=DirectArmedAttempt::arm_fresh(&self.owner,live,&mut self.marker,recheck)?;
            let attempt=(||->Result<DirectNativeAckData>{
                let marker=std::cell::RefCell::new(&mut self.marker);
                let admission=std::cell::RefCell::new(&mut self.admission);
                let complete=std::cell::RefCell::new(&mut self.complete);
                let fence=||->Result<()>{
                    self.owner.verify_live_owner()?;
                    let mut m=marker.borrow_mut();m.verify(&self.owner,live)?;
                    armed.verify_armed(&self.owner,&m)?;
                    let mut a=admission.borrow_mut();a.verify()?;
                    let mut c=complete.borrow_mut();c.verify()?;
                    ensure!(c.raw==complete_registration_bytes(&self.owner,&m,&a)?,"direct outer admission changed");
                    recheck()
                };
                let p=&armed.plan.provenance;
                let digest=p.canonical_digest()?;
                let mut prepared=self.owner.prepare_display_file_guarded(grant.root_path(),&p.relative_path,&p.source_fid,
                    p.source_bytes,&p.source_digest,ProjectionNext{generation:p.operation_generation,catalog:&p.operation_catalog_digest,
                        baseline:&digest,predecessor_catalog:None,predecessor_baseline:None,packed:false},&fence)?;
                publish_fresh_native(&self.owner,&armed,&mut prepared,&fence)
            })();
            match attempt{
                Ok(ack)=>Ok(ResultKind::Fresh(armed,ack)),
                Err(e)=>{let _=armed.mark_uncertain(&self.owner,&self.marker);Err(e)}
            }
        })?;
        // An outer recheck error above leaves Armed/Sticky durable; no
        // Complete capability exists and no later same-gen retry is allowed.
        match result{
            ResultKind::Existing(receipt)=>Ok(receipt),
            ResultKind::Fresh(armed,ack)=>{
                let p=&armed.plan.provenance;
                let provenance_digest=p.canonical_digest()?;
                let receipt=DirectProjectionObservedReceipt{item_fid:ack.item_fid.clone(),source_fid:p.source_fid.clone(),
                    relative:p.relative_path.clone(),layout:p.layout.tag().into(),ack_digest:ack.ack_digest.clone(),
                    provenance_digest:provenance_digest.clone(),native_write:true,cross_object_atomic_snapshot:false};
                let outer=OuterDirectV2Rechecked{token:armed.plan.token.clone(),plan_digest:armed.digest.clone(),
                    root_fid:armed.plan.root_fid.clone(),registration:armed.plan.registration.clone(),owner_epoch:armed.plan.owner_epoch.clone(),
                    item_fid:ack.item_fid,ack_digest:ack.ack_digest,provenance_digest};
                armed.complete_after_outer(&self.owner,&mut self.marker,outer)?;
                Ok(receipt)
            }
        }
    }
    pub(in crate::explorer_joint_v3_publisher) fn retire(mut self)->Result<JointV3RetirementReceipt>{
        // Normal successful scoped retirement only; pending attempts keep
        // the root available for separate owner-reviewed recovery.
        self.admission.verify()?;self.complete.verify()?;
        HeldDirectV2BindingMarker::verify_resident_named(&self.marker.file,&self.marker.path,&self.marker.id,self.marker.raw.len() as u64)?;
        self.marker.file.seek(SeekFrom::Start(0))?;let mut observed=Vec::new();(&mut self.marker.file).take(16*1024+1).read_to_end(&mut observed)?;
        ensure!(observed==self.marker.raw,"direct retirement held binding changed");
        ensure!(self.complete.raw==complete_registration_bytes(&self.owner,&self.marker,&self.admission)?,
            "direct retirement binding completion changed");
        let count=validate_complete_history(&self.owner,&self.marker)?;
        projection_intent::check_idle(&self.owner.db,self.owner.state_dir())?;
        let mut tree=DirectRetirementTree::open(&self.owner,count)?;
        tree.verify()?;
        let Self{owner,marker,admission,complete}=self;
        // Keep admission evidence and all exact held display/parent leases
        // through the actual retirement; no recursive revert is invoked.
        let result=owner.retire_and_unregister_inner(Some(&mut ||tree.verify()));
        drop(marker);drop(admission);drop(complete);
        result
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn direct_projection_scope_windows_component_fence()->Result<()>{
        assert!(!disjoint_windows_components(Path::new(r"D:\Fixture\Owned"),Path::new(r"d:\fixture\owned\child"))?);
        assert!(disjoint_windows_components(Path::new(r"D:\Fixture\Owned"),Path::new(r"D:\Fixture\OwnedOther"))?);
        Ok(())
    }
    // One actual newly seeded private raw V2 Moto history is supplied by the
    // independent controller while its server is live. No V1/old history,
    // provider account, general GUI or user sync root may be used.
    #[test]
    #[ignore]
    fn direct_v2_current_raw_pack_split_to_owned_v3_actual()->Result<()>{
        let var=|name:&str|std::env::var(name).with_context(||format!("missing explicit fixture {name}"));
        let path=|name:&str|->Result<PathBuf>{let p=PathBuf::from(var(name)?);ensure!(p.is_absolute()&&p.canonicalize()?==p,"fixture path not canonical");Ok(p)};
        ensure!(var("CLOUDSYNC_CFAPI_TEST")?=="1"&&var("CLOUDSYNC_EXPLORER_TEST")?=="1"
            &&var("CLOUDSYNC_DIRECT_V2_EXPLORER_GO")?=="OWNED_RAW_DIRECT_V2_TO_FRESH_V3_ONLY",
            "explicit actual dedicated Direct projection fixture required");
        let exe=path("CLOUDSYNC_DESKTOP_ICON_EXE")?;ensure!(exe.is_file(),"exact resource executable missing");
        let parent=path("CLOUDSYNC_DIRECT_V2_EXPLORER_PARENT")?;
        security::private_dir(&parent)?;ensure!(fs::read_dir(&parent)?.next().is_none(),"projection parent occupied");
        let grant=ReadonlyS3ProcessorGrant::open(&path("CLOUDSYNC_DIRECT_V2_SOURCE")?,&path("CLOUDSYNC_DIRECT_V2_DRAFT")?,
            &path("CLOUDSYNC_DIRECT_V2_STORAGE")?,&path("CLOUDSYNC_DIRECT_V2_JOURNAL")?,&path("CLOUDSYNC_DIRECT_V2_CATALOG")?,
            &path("CLOUDSYNC_DIRECT_V2_PHYSICAL")?,&var("CLOUDSYNC_DIRECT_V2_REVIEWED_SCOPE")?,true)?;
        ensure!(grant.local_chain().generation()==2&&grant.local_chain().groups().len()==2,
            "exact newly seeded raw Pack and Split scope required");
        for role in grant.projection_anchor()?.roles(){ensure!(disjoint_windows_components(role.path(),&parent)?,
            "fixture projection parent overlaps source roles");}
        let held=crate::direct::direct_processor_dispatch::ColdV2HeldSelection::open(&grant)?;
        let master=zeroize::Zeroizing::new(var("CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER")?);
        let root=parent.join("display");let state=parent.join("owner");
        create_private_dir(&root)?;create_private_dir(&state)?;
        let root=root.canonicalize()?;let state=state.canonicalize()?;
        let pack="Docs/Small/a.txt";let split="Docs/Large.bin";
        let mut owner=BoundDirectProjectionOwner::register_fresh(&grant,&held,pack,&master,&root,&state)?;
        let a=owner.publish_selected(&grant,&held,pack,&master)?;
        let b=owner.publish_selected(&grant,&held,split,&master)?;
        ensure!(a.native_write&&b.native_write&&a.layout=="direct_s3_v2_raw_pack_v1"&&b.layout=="direct_s3_v2_raw_primary_split_v1"
            &&a.item_fid!=b.item_fid&&a.item_fid!=a.source_fid&&b.item_fid!=b.source_fid,
            "actual dedicated Direct native publication roles");
        let pack_entries=read_joint_v3_custom_states_strict(&root,&root.join(pack))?;
        let split_entries=read_joint_v3_custom_states_strict(&root,&root.join(split))?;
        ensure!(verify_entries_match_vector(&pack_entries,&[ID5_PACK_RESOURCE])?==a.ack_digest
            &&verify_entries_match_vector(&split_entries,&[ID7_SPLIT_RESOURCE])?==b.ack_digest,
            "actual Direct ID5/ID7 projected strict native ACK (no plus) mismatch");
        let again=owner.publish_selected(&grant,&held,pack,&master)?;
        ensure!(!again.native_write&&again.item_fid==a.item_fid&&again.ack_digest==a.ack_digest
            &&again.provenance_digest==a.provenance_digest,"same-gen Direct idempotence changed");
        if std::env::var("CLOUDSYNC_DIRECT_V2_VISUAL_HOLD").as_deref()==Ok("1"){
            use std::io::{BufRead,Write};
            println!("DIRECT_V2_VISUAL_JSON:{}",serde_json::json!({
                "stage":"ready",
                "sync_root":root,
                "generation":owner.owner.registration_generation_hex(),
                "pack_file":root.join(pack.replace('/',"\\")),
                "split_file":root.join(split.replace('/',"\\")),
                "pack_fid":a.item_fid,
                "split_fid":b.item_fid,
                "pack_entries":pack_entries,
                "split_entries":split_entries
            }));
            std::io::stdout().flush()?;
            let mut line=String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            ensure!(line.trim_start_matches('\u{feff}').trim()=="capture-complete",
                "unexpected direct v2 visual controller signal: {line:?}");
        }
        held.verify()?;grant.verify_local()?;
        let retired=owner.retire()?;
        ensure!(retired.registry_absent&&retired.winrt_by_id_absent&&retired.winrt_by_folder_absent
            &&retired.cf_definitely_absent&&retired.plain_tree_verified,"direct dedicated normal retirement incomplete");
        held.verify()?;grant.verify_local()?;
        println!("DIRECT_V2_EXPLORER_ACTUAL {}",serde_json::to_string(&serde_json::json!({
            "scope":"owned_raw_current_direct_v2_dedicated_v3","pack":a,"split":b,"idempotence":again,
            "retirement":retired,"cross_object_atomic_snapshot":false
        }))?);
        Ok(())
    }
}

// Exact completed history names, held display identities/bytes, and only
// expected ancestor directories. No unrelated file/directory or reparse
// is accepted. The actual dedicated root is plain; no recursive revert.
struct DirectRetiredLeaf{path:PathBuf,file:File,fid:String,bytes:u64,digest:String,parent:projection_parent::ParentFence}
struct DirectRetirementTree{root:PathBuf,parents:BTreeSet<PathBuf>,leaves:Vec<DirectRetiredLeaf>}
fn exact_plain_tree_names(root:&Path,parents:&BTreeSet<PathBuf>,files:&BTreeSet<PathBuf>)->Result<()>{
    let mut stack=vec![root.to_owned()];let mut seen_dirs=BTreeSet::new();let mut seen_files=BTreeSet::new();
    let mut total=0usize;
    while let Some(dir)=stack.pop(){
        for entry in fs::read_dir(&dir)?{
            let p=entry?.path();let m=fs::symlink_metadata(&p)?;
            total+=1;ensure!(total<=MAX_DIRECT_ATTEMPTS*65,"direct retire display census bound");
            ensure!(m.file_attributes()&RESIDENT_FORBIDDEN_ATTRS==0,"direct retire display tree not plain resident");
            if m.is_dir(){
                ensure!(parents.contains(&p)&&seen_dirs.insert(p.clone()),"direct retire unexpected parent");
                stack.push(p);
            }else{
                ensure!(m.is_file()&&files.contains(&p)&&seen_files.insert(p),"direct retire unexpected item");
            }
        }
    }
    ensure!(&seen_dirs==parents&&&seen_files==files,"direct retire display census incomplete");
    Ok(())
}
impl DirectRetirementTree{
    fn open(owner:&JointV3RootOwner,count:usize)->Result<Self>{
        owner.verify_live_owner()?;
        let root=owner.sync_root().to_owned();
        let mut q=owner.db.prepare("SELECT plan_raw,item_fid FROM main.joint_v3_direct_projection_attempt_v1 WHERE state='Complete'
            AND typeof(plan_raw)='blob' AND length(plan_raw) BETWEEN 1 AND 65536 AND typeof(item_fid)='text' AND length(item_fid)=25")?;
        let mut rows=q.query([])?;let mut leaves=Vec::new();let mut parents=BTreeSet::new();let mut paths=BTreeSet::new();
        let mut ids=BTreeSet::new();
        while let Some(row)=rows.next()?{
            ensure!(leaves.len()<MAX_DIRECT_ATTEMPTS,"direct retire row bound");
            let raw:Vec<u8>=row.get(0)?;let fid:String=row.get(1)?;
            let plan:DirectAttemptPlanV1=serde_json::from_slice(&raw)?;
            ensure!(canonical_plan(&plan)?==raw&&ids.insert(fid.clone())&&crate::model::valid_path(&plan.provenance.relative_path),
                "direct retire complete plan/identity invalid");
            let path=root.join(plan.provenance.relative_path.replace('/',"\\"));
            ensure!(paths.insert(path.clone()),"direct retire duplicate path");
            let parent_path=path.parent().context("direct retire item parent")?;
            for ancestor in parent_path.ancestors().take_while(|p|*p!=root.as_path()){
                ensure!(ancestor.starts_with(&root),"direct retire parent escapes root");parents.insert(ancestor.to_owned());
            }
            let parent=projection_parent::ParentFence::existing(owner,parent_path)?;
            let file=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00200000|0x00100000).open(&path)?;
            parent.verify_item_handle(&path,&file,&fid)?;
            leaves.push(DirectRetiredLeaf{path,file,fid,bytes:plan.provenance.source_bytes,digest:plan.provenance.source_digest,parent});
        }
        ensure!(leaves.len()==count,"direct retire complete row count changed");
        let mut out=Self{root,parents,leaves};out.verify()?;Ok(out)
    }
    fn verify(&mut self)->Result<()>{
        let files=self.leaves.iter().map(|x|x.path.clone()).collect();
        exact_plain_tree_names(&self.root,&self.parents,&files)?;
        for leaf in &mut self.leaves{
            leaf.parent.verify_item_handle(&leaf.path,&leaf.file,&leaf.fid)?;
            leaf.file.seek(SeekFrom::Start(0))?;
            verify_guarded_projection_bytes(&mut leaf.file,&leaf.fid,leaf.bytes,&leaf.digest,&leaf.digest)?;
            leaf.parent.verify_item_handle(&leaf.path,&leaf.file,&leaf.fid)?;
        }
        exact_plain_tree_names(&self.root,&self.parents,&files)
    }
}
#[cfg(test)]
#[test]
fn direct_retirement_plain_tree_refuses_unrelated_entries()->Result<()>{
    let t=tempfile::tempdir()?;let root=t.path();
    let dir=root.join("owned");fs::create_dir(&dir)?;
    let file=dir.join("accepted.bin");fs::write(&file,b"accepted")?;
    let parents=BTreeSet::from([dir]);let files=BTreeSet::from([file]);
    exact_plain_tree_names(root,&parents,&files)?;
    fs::write(root.join("independent.txt"),b"do not touch")?;
    assert!(exact_plain_tree_names(root,&parents,&files).is_err());
    assert_eq!(fs::read(root.join("independent.txt"))?,b"do not touch");
    Ok(())
}
