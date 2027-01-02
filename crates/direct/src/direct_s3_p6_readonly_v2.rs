//! Detached raw-only v2 cold transport proof. No local writes or remote mutation.
use super::*;
use crate::direct::direct_processor_catalog::catalog_v2::cold::{
    LocalV2ColdChain, LocalV2ColdGroup, LocalV2ReceiptView,
};
use crate::direct::direct_processor_dispatch::ColdV2HeldSource;
use crate::direct_s3_catalog_enrollment::ReadonlySessionWitness;
use cloudsync_formats::repository_key_codec::DataPackKeySuite;
use super::split_readonly_digest_v2::{verify_raw_split_readonly_digest,verify_crypt_split_readonly_digest,verify_zstd_split_readonly_digest};

enum ObservedHead {
    Pack(Head, RemoteDataPackHeadWire),
    Split(String, RemoteSplitHeadWire),
}
#[derive(Clone,Debug,Serialize)]
#[doc(hidden)] pub struct CurrentV2ReadOnlySourceProof {
    #[doc(hidden)] pub logical_id:String,
    #[doc(hidden)] pub bytes:u64,
    #[doc(hidden)] pub blake3:String,
}
impl CurrentV2ReadOnlySourceProof {
    fn from_digests(logical_id:&str,d:crate::direct::direct_processor_dispatch::ColdV2SourceDigests)->Self{
        Self{logical_id:logical_id.to_owned(),bytes:d.bytes,blake3:d.blake3}
    }
}
/// Actual authenticated layout shape, not independently usable publication
/// authority. Constructors/fields remain private to the verified P6 reader.
/// The grant must retain its physical witnesses and recheck the same current
/// head before any downstream use. This type is deliberately not Clone/Serialize.
#[doc(hidden)] pub enum CurrentV2ReadOnlyLayoutFact {
    Pack(CurrentV2PackLayoutFact),
    Split(CurrentV2SplitLayoutFact),
}
#[doc(hidden)] pub struct CurrentV2PackLayoutFact {
    member_count:usize,
    pack_id:String,
    manifest_digest:String,
}
impl CurrentV2PackLayoutFact {
    #[doc(hidden)] pub fn member_count(&self)->usize { self.member_count }
    #[doc(hidden)] pub fn pack_id(&self)->&str { &self.pack_id }
    #[doc(hidden)] pub fn manifest_digest(&self)->&str { &self.manifest_digest }
}
#[doc(hidden)] pub struct CurrentV2SplitLayoutFact {
    primary_parts:usize,
    wire_bytes:u64,
    envelope_digest:String,
    sidecar_present:bool,
}
impl CurrentV2SplitLayoutFact {
    #[doc(hidden)] pub fn primary_parts(&self)->usize { self.primary_parts }
    #[doc(hidden)] pub fn wire_bytes(&self)->u64 { self.wire_bytes }
    #[doc(hidden)] pub fn envelope_digest(&self)->&str { &self.envelope_digest }
    #[doc(hidden)] pub fn sidecar_present(&self)->bool { self.sidecar_present }
}

#[doc(hidden)] pub struct CurrentV2ReadOnlyGroupProof {
    operation: String,
    repository_id: String,
    receipt_digest: String,
    expected_remote_keys: Vec<String>,
    rows:Vec<CurrentV2ReadOnlySourceProof>,
    observed: ObservedHead,
    layout: CurrentV2ReadOnlyLayoutFact,
}
impl CurrentV2ReadOnlyGroupProof {
    #[doc(hidden)] pub fn operation(&self)->&str { &self.operation }
    #[doc(hidden)] pub fn repository_id(&self)->&str { &self.repository_id }
    #[doc(hidden)] pub fn receipt_digest(&self)->&str { &self.receipt_digest }
    pub(crate) fn expected_remote_keys(&self)->&[String] { &self.expected_remote_keys }
    pub(crate) fn verified_sources(&self)->usize { self.rows.len() }
    #[doc(hidden)] pub fn sources(&self)->&[CurrentV2ReadOnlySourceProof] { &self.rows }
    #[doc(hidden)] pub fn layout(&self)->&CurrentV2ReadOnlyLayoutFact { &self.layout }
    #[doc(hidden)] pub fn head_etag(&self)->&str {
        match &self.observed {
            ObservedHead::Pack(head,_)=>&head.etag,
            ObservedHead::Split(etag,_)=>etag,
        }
    }
}

fn verify_binding(session:&ReadonlySessionWitness<'_>,group:&LocalV2ColdGroup,
                  held:&[ColdV2HeldSource])->Result<()> {
    session.verify()?;
    ensure!(session.kind()==group.layout_kind() && session.logical()==group.logical_scope()
        && session.repository_id()==group.repository_id() && session.operation()==group.operation()
        && session.plan_digest()==group.plan_digest() && session.session_fid()==group.session_fid()
        && held.len()==group.sources().len() && !held.is_empty(),
        "v2 cold session and local source group mismatch");
    for (source, expected) in held.iter().zip(group.sources()) {
        ensure!(source.relative()==expected.relative() && source.logical_id()==expected.logical_id()
            && source.physical_id()==expected.physical_id() && source.size()==expected.size()
            && source.hash()==expected.hash(),"v2 cold source binding mismatch");
        source.verify()?;
    }
    Ok(())
}

// These private values are constructed without calling any open/create/session
// mutation method. They are never returned or exposed outside this module.
fn pack_session(store:&Store,w:&ReadonlySessionWitness<'_>)->Result<DirectS3DataPackSession>{
    let binding=w.binding().clone();
    Ok(DirectS3DataPackSession{store:store.clone(),binding_id:pack_binding(&binding)?,
        binding,repo_id:w.repository_id().to_owned(),owner_incarnation:w.owner_incarnation().to_owned(),
        remote_epoch:w.remote_epoch().to_owned(),state_dir:w.session_path().to_owned(),
        head_race_barrier:None,active:None,v2_only:true})
}
fn split_session(store:&Store,w:&ReadonlySessionWitness<'_>)->Result<DirectS3SplitV4Session>{
    let binding=w.binding().clone();
    Ok(DirectS3SplitV4Session{store:store.clone(),binding_id:pack_binding(&binding)?,
        binding,repo_id:w.repository_id().to_owned(),state_dir:w.session_path().to_owned(),
        active:None,v2_only:true})
}

#[doc(hidden)] pub fn verify_v2_current_group_on_store(
    store:&Store, session:&ReadonlySessionWitness<'_>,group:&LocalV2ColdGroup,
    chain:&LocalV2ColdChain,held:&[ColdV2HeldSource],master:&str,
)->Result<CurrentV2ReadOnlyGroupProof>{
    verify_binding(session,group,held)?;
    ensure!(session.binding()==chain.binding() && session.owner_incarnation()==chain.owner_incarnation()
        && session.remote_epoch()==chain.remote_epoch(),"v2 cold owner mismatch");
    let mut keys=Vec::new();
    let mut rows=Vec::new();
    let (observed,layout)=match group.typed_receipt()? {
        LocalV2ReceiptView::Pack(receipt)=>{
            ensure!(group.layout_kind()=="pack" && (2..=8).contains(&held.len())
                && receipt.generation==1 && receipt.entry_count==held.len() && receipt.pack_count==1
                && receipt.pack_etags.len()==1 && receipt.held_singleton_paths.is_empty(),"v2 cold Pack receipt");
            let p=pack_session(store,session)?;
            let (head,wire)=p.observe_remote_head_readonly()?.context("v2 cold Pack head absent")?;
            ensure!(head==receipt.head && wire.reference_schema==receipt.reference_schema && wire.generation==1 && wire.pack_etags==receipt.pack_etags
                && wire.predecessor_head_etag.is_none() && wire.predecessor_manifest_digest.is_none(),
                "v2 cold Pack current head drift");
            let scope=p.build_scope(Some(head.clone()))?;
            let (op,rt)=p.s3_parts()?;
            let manifest_key=scope.historical_key(&head.manifest)?;
            let raw=s3_conditional_get_full_once(op,store.remote_http_security().context("S3 connection policy unavailable")?,rt,&manifest_key,&head.manifest.etag,
                S3_PREVIEW_MANIFEST_MAX,Some(head.manifest.bytes),Some(&head.manifest.digest))
                .map_err(|e|anyhow::anyhow!("v2 cold Pack manifest conditional read: {e}"))?;
            let codec=DataPackKeySuite::new(master,chain.key_parameters(),chain.binding(),false)?;
            let combined=match receipt.reference_schema{
                None=>None,
                Some(2)=>Some(s3_data_pack_scope::verify_reference_manifest(&scope,&head.manifest,&raw,&codec)?),
                _=>bail!("unknown v2 cold Pack reference schema"),
            };
            let legacy=if combined.is_none(){Some(s3_data_pack_scope::verify_manifest(&scope,&head.manifest,&raw,&codec)?)}else{None};
            let manifest=combined.as_ref().map(|m|m.manifest()).or(legacy.as_ref()).context("verified Pack manifest absent")?;
            wire.require_manifest_pack_closure(manifest)?;
            if let Some(m)=&combined{
                ensure!(m.catalog().references().len()==held.len()&&m.catalog().claimed_logical_ids().len()==held.len(),"initial cold reference inventory differs");
                for source in held{
                    let(r,_)=m.catalog().select(source.logical_id(),1,&manifest.packs)?;
                    ensure!(r.class==immutable_pack::reference_lifecycle::ReferenceClass::Live&&r.relative==source.relative(),"initial cold reference path differs");
                }
            }
            ensure!(manifest.generation==1 && manifest.entries.len()==held.len()
                && manifest.packs.len()==1 && manifest.tombstones.is_empty(),
                "v2 cold Pack manifest membership drift");
            let directory=group.directory_id().context("v2 cold Pack directory absent")?;
            let parent=group.parent_id().context("v2 cold Pack parent absent")?;
            keys.push(scope.head_key()?);
            keys.push(manifest_key);
            for (id,pack) in &manifest.packs {
                ensure!(id==&pack.id && pack.domain==Domain::Data && pack.class.domain==Domain::Data
                    && pack.class.binding_id==p.binding_id && pack.class.parent_id==parent
                    && pack.class.directory_id.as_deref()==Some(directory)
                    && pack.class.policy_revision==group.policy_revision()
                    && pack.class.key_version.is_none() && !pack.class.encrypted && pack.class.temperature==1,
                    "v2 cold Pack descriptor mismatch");
                let etag=receipt.pack_etags.get(id).context("v2 cold Pack ETag absent")?;
                let key=scope.pack_key(id)?;
                // Verify the complete immutable Pack, including bytes not covered by record ranges.
                let _=s3_conditional_get_full_once(op,store.remote_http_security().context("S3 connection policy unavailable")?,rt,&key,etag,S3_PREVIEW_PACK_MAX,
                    Some(pack.len),Some(id)).map_err(|e|anyhow::anyhow!("v2 cold Pack whole object read: {e}"))?;
                keys.push(key);
            }
            for source in held {
                let entry=manifest.entries.get(&format!("data:{}",source.logical_id()))
                    .context("v2 cold Pack source entry absent")?;
                let i=&entry.identity;
                ensure!(i.logical_id==source.logical_id() && i.source_version==source.hash()
                    && i.logical_revision==1 && i.binding_id==p.binding_id && i.directory_id==directory
                    && i.policy_revision==group.policy_revision() && i.domain==Domain::Data
                    && i.format==Format::Raw && !i.encrypted && i.key_version.is_none()
                    && i.plain_len==source.size() && i.plain_digest==source.hash()
                    && entry.placement.parent_id==parent && entry.placement.temperature==1,
                    "v2 cold Pack entry identity mismatch");
                let cold=p.cold_read_with_verified_manifest_kind(&scope,&head,&head.manifest,&raw,manifest,&receipt.pack_etags,source.logical_id(),&codec,combined.is_some())?;
                ensure!(cold.generation==1 && cold.format==Format::Raw && !cold.encrypted
                    && cold.logical_id==source.logical_id() && cold.pack_id==entry.pack_id
                    && cold.plaintext==source.pack_plaintext()?,
                    "v2 cold Pack full logical content mismatch");
                rows.push(CurrentV2ReadOnlySourceProof::from_digests(source.logical_id(),source.digests()?));
            }
            let layout=CurrentV2ReadOnlyLayoutFact::Pack(CurrentV2PackLayoutFact{
                member_count:manifest.entries.len(),
                pack_id:manifest.packs.keys().next().context("v2 cold verified Pack absent")?.clone(),
                manifest_digest:head.manifest.digest.clone(),
            });
            (ObservedHead::Pack(head,wire),layout)
        },
        LocalV2ReceiptView::Split(receipt)=>{
            ensure!(group.layout_kind()=="split" && held.len()==1 && receipt.generation==1
                && group.logical_scope()==held[0].relative()
                && group.logical_scope().rsplit('/').next()==Some(receipt.logical_name.as_str()) && receipt.logical_bytes==held[0].size()
                && receipt.logical_blake3==held[0].hash() && receipt.wire_bytes==group.crypt_split_recipe().map(|r|r.wire_bytes()).or_else(||group.zstd_split_recipe().map(|r|r.wire_bytes())).unwrap_or(receipt.logical_bytes)
                && receipt.data_parts_count>=2 && receipt.sidecar_present==group.zstd_split_recipe().is_some(),
                "v2 cold raw Split receipt shape");
            let p=split_session(store,session)?;
            let (etag,wire)=p.observe_remote_split_head_readonly()?.context("v2 cold Split head absent")?;
            ensure!(etag==receipt.head_etag && wire.generation==1 && wire.envelope_seal==receipt.envelope_seal
                && wire.predecessor_head_etag.is_none(),"v2 cold Split current head drift");
            let (op,rt)=p.s3_parts()?;
            let seal=&wire.envelope_seal;
            let env_key=p.envelope_key(seal.generation,&seal.digest);
            let raw=s3_conditional_get_full_once(op,store.remote_http_security().context("S3 connection policy unavailable")?,rt,&env_key,&seal.etag,SPLIT_ENVELOPE_MAX_BYTES,
                Some(seal.bytes),Some(&seal.digest))
                .map_err(|e|anyhow::anyhow!("v2 cold Split envelope conditional read: {e}"))?;
            let env:RemoteSplitGenerationEnvelope=serde_json::from_slice(&raw)?;
            ensure!(serde_json::to_vec(&env)?==raw && env.schema==1 && env.domain=="data-split-v4"
                && env.repo_id==p.repo_id && env.binding_id==p.binding_id && env.generation==1
                && env.proposal_id==receipt.proposal_id && env.logical_name==receipt.logical_name
                && env.logical_bytes==receipt.logical_bytes && env.logical_blake3==receipt.logical_blake3
                && env.wire_bytes==receipt.wire_bytes && env.outcome==receipt.outcome,
                "v2 cold Split envelope binding mismatch");
            let codec=LargeChunkManifestCodecV4::new(master,chain.key_parameters(),chain.binding(),session.repository_id())?;
            let limits=LargeScaleLimits::standard_large();
            let manifest=codec.open(&env.sealed_manifest_v4,limits)?;
            ensure!(manifest.proposal_id==env.proposal_id && manifest.logical_name==env.logical_name
                && manifest.logical_bytes==env.logical_bytes && manifest.logical_blake3==env.logical_blake3,
                "v2 cold Split authenticated manifest binding mismatch");
            keys.push(p.head_key());
            keys.push(env_key);
            let readback=if group.crypt_split_recipe().is_some(){
                verify_crypt_split_readonly_digest(op,store.remote_http_security().context("S3 connection policy unavailable")?,rt,chain.binding(),&env,group,&held[0],&codec,&receipt,master,chain.key_parameters())?
            }else if group.zstd_split_recipe().is_some(){verify_zstd_split_readonly_digest(op,store.remote_http_security().context("S3 connection policy unavailable")?,rt,chain.binding(),&env,group,&held[0],&codec,&receipt)?}
            else{verify_raw_split_readonly_digest(op,store.remote_http_security().context("S3 connection policy unavailable")?,rt,chain.binding(),&env,group,&held[0],&codec,&receipt)?};
            ensure!(readback.data_parts==receipt.data_parts_count && readback.range_receipts>=readback.data_parts,
                "v2 cold Split complete range proof mismatch");
            keys.extend(readback.member_keys);
            rows.push(CurrentV2ReadOnlySourceProof::from_digests(held[0].logical_id(),readback.digests));
            let layout=CurrentV2ReadOnlyLayoutFact::Split(CurrentV2SplitLayoutFact{
                primary_parts:readback.data_parts,
                wire_bytes:env.wire_bytes,
                envelope_digest:wire.envelope_seal.digest.clone(),
                sidecar_present:receipt.sidecar_present,
            });
            (ObservedHead::Split(etag,wire),layout)
        },
    };
    ensure!(!keys.is_empty() && keys.iter().collect::<BTreeSet<_>>().len()==keys.len(),
        "v2 cold duplicate remote key");
    let proof=CurrentV2ReadOnlyGroupProof{operation:group.operation().to_owned(),
        repository_id:group.repository_id().to_owned(),receipt_digest:hash_bytes(group.receipt_raw()),
        expected_remote_keys:keys,rows,observed,layout};
    recheck_v2_current_group_on_store(store,session,group,&proof,held)?;
    Ok(proof)
}

// Concrete final group recheck after complete root census. This proves an
// observed interval, not an atomic cross-object snapshot or future authority.
#[doc(hidden)] pub fn recheck_v2_current_group_on_store(store:&Store,session:&ReadonlySessionWitness<'_>,
    group:&LocalV2ColdGroup,proof:&CurrentV2ReadOnlyGroupProof,held:&[ColdV2HeldSource])->Result<()>{
    verify_binding(session,group,held)?;
    ensure!(proof.operation()==group.operation() && proof.repository_id()==group.repository_id()
        && proof.receipt_digest()==hash_bytes(group.receipt_raw()) && proof.verified_sources()==held.len(),
        "v2 cold final proof binding changed");
    match &proof.observed {
        ObservedHead::Pack(head,wire)=>{
            let p=pack_session(store,session)?;
            ensure!(p.observe_remote_head_readonly()?.as_ref()==Some(&(head.clone(),wire.clone())),
                "v2 cold Pack final current head drift");
        },
        ObservedHead::Split(etag,wire)=>{
            let p=split_session(store,session)?;
            ensure!(p.observe_remote_split_head_readonly()?.as_ref()==Some(&(etag.clone(),wire.clone())),
                "v2 cold Split final current head drift");
        },
    }
    verify_binding(session,group,held)?;
    Ok(())
}
