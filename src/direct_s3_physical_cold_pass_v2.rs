// Staged concrete all-group read-only V2 caller. Register only together with
// the actual F2 held source module and CF P6 current verifier; neither a raw
// Store callback nor a caller-supplied remote proof is accepted.
use super::*;
use crate::direct::direct_processor_dispatch::ColdV2HeldSelection;
use crate::direct::direct_processor_catalog::catalog_v2::cold::LocalV2ReceiptView;
use crate::remote_store::direct_s3_pack_split::{verify_v2_current_group_on_store,recheck_v2_current_group_on_store};

#[derive(Serialize)]
pub(crate) struct ReadonlyV2SourceRow{
    pub layout:String,pub relative_path:String,pub logical_id:String,pub source_fid:String,pub bytes:u64,
    pub blake3:String,pub sha256:String,pub md5:String,pub sha1:String,pub operation:String,pub repository_id:String,
    pub head_etag:String,pub receipt_digest:String,
}

#[derive(Serialize)]
pub(crate) struct ReadonlyV2PassReceipt{
    pub scope:&'static str,pub host_generation:u64,pub ack_rows:usize,pub packed_files:usize,pub split_files:usize,
    pub verified_groups:usize,pub verified_sources:usize,pub remote_objects:usize,pub catalog_digest:String,
    pub read_only:bool,pub no_replay:bool,pub data_bearing_current_verified:bool,
    pub final_head_rechecks:usize,pub current_observation_scope:&'static str,pub cross_object_atomic_snapshot:bool,
    pub rows:Vec<ReadonlyV2SourceRow>,
}
impl ReadonlyS3ProcessorGrant{
    pub(crate) fn verify_current_pass(&self,held:&ColdV2HeldSelection<'_>,master:&str)->Result<ReadonlyV2PassReceipt>{
        ensure!(std::ptr::eq(self,held.grant()),"v2 cold held source owner mismatch");
        // All current source FIDs and full bytes must be held before even
        // constructing a Store or making the first conditional owner GET.
        self.verify_local()?;held.verify()?;
        let chain=self.local_chain();let generation=chain.generation();
        ensure!(generation>0&&generation<=16&&chain.groups().len()==generation as usize&&held.groups().len()==generation as usize,
            "v2 cold requires complete data-bearing local groups");
        let(mut packed_files,mut split_files,mut verified_groups,mut verified_sources)=(0usize,0usize,0usize,0usize);
        let mut remote_keys=std::collections::BTreeSet::new();let mut proofs=Vec::new();
        for(group,held_group)in chain.groups().iter().zip(held.groups()){
            ensure!(held_group.operation()==group.operation()&&held_group.plan_digest()==group.plan_digest()
                &&held_group.sources().len()==group.sources().len(),"v2 cold exact held group mismatch");
            let session=self.existing_session(group.layout_kind(),group.logical_scope(),group.repository_id())?;
            ensure!(session.operation()==group.operation()&&session.plan_digest()==group.plan_digest()
                &&session.session_fid()==group.session_fid(),"v2 cold exact remote session mismatch");
            held.verify()?;session.verify()?;
            let store=self.anchor.verify_current_anchor()?;
            // This is the sole concrete transport call, reviewed read-only in
            // CF's P6 module. It cannot return an active grant or generic Store.
            let proof=verify_v2_current_group_on_store(&store,&session,group,chain,held_group.sources(),master)?;
            ensure!(proof.operation()==group.operation()&&proof.repository_id()==group.repository_id()
                &&proof.verified_sources()==group.sources().len()&&proof.receipt_digest()==digest(group.receipt_raw())
                &&!proof.expected_remote_keys().is_empty(),"v2 cold current group proof scope mismatch");
            for key in proof.expected_remote_keys(){
                ensure!(remote_keys.len()<8192&&remote_keys.insert(key.clone()),"v2 cold duplicate/excess remote key");
            }
            self.anchor.verify_current_anchor()?;session.verify()?;held.verify()?;
            verified_groups+=1;verified_sources=verified_sources.checked_add(proof.verified_sources()).context("v2 cold source count")?;
            match group.layout_kind(){
                "pack"=>packed_files=packed_files.checked_add(proof.verified_sources()).context("v2 cold Pack count")?,
                "split"=>split_files=split_files.checked_add(proof.verified_sources()).context("v2 cold Split count")?,
                _=>anyhow::bail!("v2 cold unexpected layout"),
            }
            proofs.push(proof);
        }
        ensure!(verified_groups==generation as usize&&verified_sources==packed_files+split_files
            &&verified_sources>0&&verified_sources<=128,"v2 cold complete source count mismatch");
        let keys:Vec<String>=remote_keys.into_iter().collect();
        self.verify_current_census(&keys)?;
        // The full listing cannot establish that an earlier group head stayed
        // current while later groups were read. Re-observe every exact head
        // under its recorded validator after the complete census, with the
        // same held sources and original typed group proof.
        let mut final_head_rechecks=0usize;
        for((group,held_group),proof)in chain.groups().iter().zip(held.groups()).zip(&proofs){
            held.verify()?;
            let session=self.existing_session(group.layout_kind(),group.logical_scope(),group.repository_id())?;
            ensure!(session.operation()==group.operation()&&session.plan_digest()==group.plan_digest()&&session.session_fid()==group.session_fid(),
                "v2 cold final head session scope changed");
            let store=self.anchor.verify_current_anchor()?;
            recheck_v2_current_group_on_store(&store,&session,group,proof,held_group.sources())?;
            self.anchor.verify_current_anchor()?;session.verify()?;held.verify()?;
            final_head_rechecks+=1;
        }
        ensure!(final_head_rechecks==verified_groups,"v2 cold exact final head recheck count");
        // Only now materialize digest-only rows from the actual typed remote
        // proofs. No file bytes, absolute paths or credentials are returned.
        let mut rows=Vec::new();
        for((group,held_group),proof)in chain.groups().iter().zip(held.groups()).zip(&proofs){
            let head_etag=match group.typed_receipt()?{LocalV2ReceiptView::Pack(r)=>r.head.etag,LocalV2ReceiptView::Split(r)=>r.head_etag};
            ensure!(proof.sources().len()==held_group.sources().len(),"v2 cold verified digest row census");
            for(row,source)in proof.sources().iter().zip(held_group.sources()){
                let local=source.digests()?;
                ensure!(row.logical_id==source.logical_id()&&row.bytes==local.bytes&&row.blake3==local.blake3
                    &&row.sha256==local.sha256&&row.md5==local.md5&&row.sha1==local.sha1,
                    "v2 cold verified digest row/source changed");
                rows.push(ReadonlyV2SourceRow{layout:group.layout_kind().to_owned(),relative_path:source.relative().to_owned(),
                    logical_id:row.logical_id.clone(),source_fid:source.physical_id().to_owned(),bytes:row.bytes,
                    blake3:row.blake3.clone(),sha256:row.sha256.clone(),md5:row.md5.clone(),sha1:row.sha1.clone(),
                    operation:proof.operation().to_owned(),repository_id:proof.repository_id().to_owned(),head_etag:head_etag.clone(),
                    receipt_digest:proof.receipt_digest().to_owned()});
            }
        }
        ensure!(rows.len()==verified_sources,"v2 cold exact final digest row count");
        held.verify()?;self.verify_local()?;
        // Sequential conditional observations, not a multi-object atomic
        // provider snapshot. No remote or local mutation is performed here.
        Ok(ReadonlyV2PassReceipt{scope:"owned_loopback_s3_existing_physical_v2_readonly",
            host_generation:generation,ack_rows:verified_sources,packed_files,split_files,verified_groups,verified_sources,
            remote_objects:keys.len().checked_add(2).context("v2 cold remote object count")?,catalog_digest:chain.catalog_digest().to_owned(),
            read_only:true,no_replay:true,data_bearing_current_verified:true,final_head_rechecks,
            current_observation_scope:"bounded_sequential_conditional_observations",cross_object_atomic_snapshot:false,rows})
    }
}
