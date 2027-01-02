//! Future bounded immutable marker4 generation chain metadata, generation>=3.
//! V4 generation1 and generation2 on-disk domains are unchanged; their actual
//! authenticated retained anchors must be supplied by a separate owning
//! history reader. No active watcher, writer, CF, ID7, prune or replay caller.
//! Metadata validation does not prove actual current P5 content; actual
//! held source/member proof and owner lock are separately mandatory.
use super::*;
use std::collections::BTreeSet;
#[path="managed_streaming_catalog_v4_chain_admission.rs"] pub(crate) mod admission;
const CHAIN_CATALOG:&str="catalog-v4-streaming-chain-v1";
const CHAIN_PENDING:&str="catalog-v4-chain-pending-v1";
const CHAIN_INTENT:&str="catalog-v4-chain-intent-v1";
const CHAIN_ATTEMPT:&str="catalog-v4-chain-attempt-v1";
const CHAIN_BASELINE:&str="catalog-v4-chain-baseline-v1";
// Explicit private chain budget (not public P5/Catalog or ordinary limits).
// No deletion to make room. A later owner reports history-budget HOLD.
const MAX_GENERATIONS:u64=8;
const MAX_HELD_HISTORY_MEMBERS:usize=512;
const MAX_GROUP_MEMBERS:usize=128;
pub(in super::super) const MAX_CHAIN_GENERATIONS:u64=MAX_GENERATIONS;
pub(in super::super) const MAX_CHAIN_HISTORY_MEMBERS:usize=MAX_HELD_HISTORY_MEMBERS;
fn physical_id(s:&str)->bool{
    s.split_once(':').is_some_and(|(v,f)|v.len()==8&&f.len()==16&&
        v.bytes().chain(f.bytes()).all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&f.bytes().any(|b|b!=b'0'))
}
fn hash_shape(s:&str)->bool{opaque(s)&&s.bytes().any(|b|b!=b'0')}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct FileSeal{file_id:String,digest:String,bytes:u64}
impl FileSeal{
    fn of(blob:&Blob)->Self{Self{file_id:blob.id.clone(),digest:blob.digest.clone(),bytes:blob.bytes}}
    fn verify_shape(&self)->Result<()>{
        ensure!(physical_id(&self.file_id)&&hash_shape(&self.digest)&&(1..=META_CAP as u64).contains(&self.bytes),
            "V4 chain held metadata shape");Ok(())
    }
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ChainScope{
    binding:Binding,repo_id:String,selection_revision:u64,logical_id:String,logical_path:String,source_file_id:String,
    workspace_id:String,repository_id:String,marker_id:String,writer_id:String,logical_dir_id:String,catalog_dir_id:String,
    proposal_dir_id:String,journal_root_id:String,profile_digest:String,route:StreamingRouteV4,transform:CombinedTransformSpec,
    content_key_tag:Option<String>,
}
impl ChainScope{
    fn check(&self)->Result<()>{
        ensure!(hash_shape(&self.repo_id)&&hash_shape(&self.logical_id)&&hash_shape(&self.profile_digest)&&self.selection_revision>0&&
            valid_path(&self.logical_path)&&self.logical_path.is_ascii()&&!self.logical_path.contains('/')&&self.logical_path.len()<=64&&
            !cloudsync_base::local_apply_contract::reserved(&self.logical_path)&&!self.logical_path.to_ascii_lowercase().starts_with(".cloudsync")&&
            physical_id(&self.source_file_id),"V4 chain selected scope");
        let mut ids=BTreeSet::new();
        for id in [&self.source_file_id,&self.workspace_id,&self.repository_id,&self.marker_id,&self.writer_id,&self.logical_dir_id,
            &self.catalog_dir_id,&self.proposal_dir_id,&self.journal_root_id]{
            ensure!(physical_id(id)&&ids.insert(id),"V4 chain owner/physical alias");
        }
        let split=self.route.explicit()?;
        ensure!(split.format==ExternalChunkFormat::rclone_default(None)&&matches!(split.part_bytes,4194304|8388608)&&
            split.threshold_bytes==split.part_bytes,"V4 chain fixed portable route");
        self.transform.clone().validate()?;
        ensure!(self.transform.compression_level==6&&self.transform.key_version==self.transform.encrypt.then_some(1)&&
            self.transform.encrypt==self.content_key_tag.as_deref().is_some_and(ContentKeyMaterial::is_stored_tag)&&
            (self.transform.encrypt||self.content_key_tag.is_none()),"V4 chain key tag association");
        Ok(())
    }
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct AnchorCore{
    generation:u64,scope:ChainScope,row:FirstRowV4,group_id:String,generation_journal_id:String,member_count:usize,
    catalog:FileSeal,pending:FileSeal,manifest:FileSeal,intent:FileSeal,attempt:FileSeal,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ChainAnchor{core:AnchorCore,baseline:FileSeal}
impl ChainAnchor{
    fn check(&self)->Result<()>{
        let c=&self.core;let s=&c.scope;s.check()?;
        ensure!((1..=MAX_GENERATIONS).contains(&c.generation)&&c.row.selection_revision==s.selection_revision&&
            c.row.logical_id==s.logical_id&&c.row.path==s.logical_path&&hash_shape(&c.row.proposal_id)&&
            c.row.storage_id==storage_id(&s.logical_id,&c.row.proposal_id)&&hash_shape(&c.row.logical_digest)&&
            hash_shape(&c.row.sealed_manifest_digest)&&hash_shape(&c.row.physical_census_digest)&&hash_shape(&c.row.terminal_receipt_digest)&&
            c.row.logical_bytes<=LargeScaleLimits::standard_large().max_logical_bytes&&physical_id(&c.generation_journal_id)&&
            (1..=MAX_GROUP_MEMBERS).contains(&c.member_count)&&physical_id(&c.group_id)&&c.manifest.digest==c.row.sealed_manifest_digest,
            "V4 chain anchor association");
        let mut ids=BTreeSet::new();
        for id in [&s.source_file_id,&s.workspace_id,&s.repository_id,&s.marker_id,&s.writer_id,&s.logical_dir_id,
            &s.catalog_dir_id,&s.proposal_dir_id,&s.journal_root_id,&c.group_id]{ensure!(ids.insert(id),"V4 chain anchor aliases owner/group");}
        if c.generation==1{ensure!(c.generation_journal_id==s.journal_root_id,"V4 generation1 journal identity");}
        else{ensure!(ids.insert(&c.generation_journal_id),"V4 generation journal aliases owner/group");}
        for f in [&c.catalog,&c.pending,&c.manifest,&c.intent,&c.attempt,&self.baseline]{
            f.verify_shape()?;ensure!(ids.insert(&f.file_id),"V4 chain aliased metadata witness");
        }Ok(())
    }
    fn following(&self,previous:&Self)->Result<()>{
        previous.check()?;self.check()?;
        let c=&self.core;let p=&previous.core;
        ensure!(p.generation.checked_add(1)==Some(c.generation)&&c.scope==p.scope&&
            c.row.logical_digest!=p.row.logical_digest&&c.row.proposal_id!=p.row.proposal_id&&
            c.row.storage_id!=p.row.storage_id&&c.group_id!=p.group_id&&c.generation_journal_id!=p.generation_journal_id&&
            c.row.sealed_manifest_digest!=p.row.sealed_manifest_digest&&c.row.physical_census_digest!=p.row.physical_census_digest&&
            c.row.terminal_receipt_digest!=p.row.terminal_receipt_digest&&c.catalog.digest!=p.catalog.digest&&
            self.baseline.digest!=previous.baseline.digest,"V4 chain not a fresh exact successor");Ok(())
    }
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ChainPending{
    schema:u32,expected:u64,generation:u64,previous:ChainAnchor,proposal_id:String,storage_id:String,
    source_bytes:u64,source_digest:String,next_journal_id:String,
}
impl ChainPending{
    fn check(&self,previous:&ChainAnchor)->Result<()>{
        previous.check()?;
        ensure!(self.schema==4&&self.expected==previous.core.generation&&self.expected>=2&&
            self.expected.checked_add(1)==Some(self.generation)&&self.generation<=MAX_GENERATIONS&&self.previous==*previous&&
            hash_shape(&self.proposal_id)&&self.storage_id==storage_id(&previous.core.scope.logical_id,&self.proposal_id)&&
            self.proposal_id!=previous.core.row.proposal_id&&self.storage_id!=previous.core.row.storage_id&&
            hash_shape(&self.source_digest)&&self.source_digest!=previous.core.row.logical_digest&&
            self.source_bytes<=LargeScaleLimits::standard_large().max_logical_bytes&&physical_id(&self.next_journal_id)&&
            self.next_journal_id!=previous.core.generation_journal_id,"V4 chain pending scope");
        Ok(())
    }
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ChainCatalog{
    schema:u32,expected:u64,generation:u64,previous:ChainAnchor,pending:FileSeal,
    // Actual fresh observed layout shape (embedded generation1 shape is not
    // a new genesis or catalog authority).
    observed:StreamingCatalogWireV4,
}
impl ChainCatalog{
    fn check(&self,previous:&ChainAnchor,pending:&ChainPending,pending_seal:&FileSeal)->Result<FirstRowV4>{
        pending.check(previous)?;pending_seal.verify_shape()?;
        ensure!(self.schema==4&&self.expected==pending.expected&&self.generation==pending.generation&&
            self.previous==*previous&&self.pending==*pending_seal,"V4 chain catalog predecessor/pending association");
        let scope=&previous.core.scope;
        let candidate=StreamingCatalogWireV4::parse_wire_shape(&self.observed.canonical_wire()?,scope.route.clone(),
            &scope.binding,&scope.repo_id,scope.selection_revision,1)?;
        let row=candidate.first_row_scope()?;
        ensure!(row.logical_id==scope.logical_id&&row.path==scope.logical_path&&row.proposal_id==pending.proposal_id&&
            row.storage_id==pending.storage_id&&row.logical_bytes==pending.source_bytes&&row.logical_digest==pending.source_digest,
            "V4 chain observed row does not match selected pending");Ok(row)
    }
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ChainIntent{
    schema:u32,expected:u64,generation:u64,previous:ChainAnchor,row:FirstRowV4,group_id:String,generation_journal_id:String,member_count:usize,
    pending:FileSeal,manifest:FileSeal,catalog_stage:FileSeal,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ChainAttempt{schema:u32,expected:u64,generation:u64,proposal_id:String,previous_catalog:FileSeal,intent:FileSeal}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ChainBaseline{
    schema:u32,previous_catalog:FileSeal,previous_baseline:FileSeal,current:AnchorCore,requires_current_requalification:bool,
}
// A verified metadata link is deliberately not a live source/member proof.
// Only holding actual sealed metadata of this link can create it here.
struct VerifiedMetadataLink{current:ChainAnchor,previous:ChainAnchor}
fn verify_metadata_link(key:&CatalogKey,previous:&ChainAnchor,generation:u64,held:&[(&Blob,&RootLease,&[u8]);6],group:&Path,group_lease:&RootLease,
    member_count:usize)->Result<VerifiedMetadataLink>{
    let scope=&previous.core.scope;previous.check()?;
    ensure!(key.binding==scope.binding&&key.repo_id==scope.repo_id&&generation>=3&&
        previous.core.generation.checked_add(1)==Some(generation)&&generation<=MAX_GENERATIONS,"V4 chain auth context");
    // Exact order pending, sealed P5 manifest, previous-attempt intent,
    // attempt, committed catalog, committed baseline. Manifest bytes are
    // associated here, authenticated by actual P5 codec/held content later.
    let[p,m,i,a,c,b]=held;
    for (blob,lease,wire) in held{blob.check(lease)?;ensure!(blob.bytes==wire.len() as u64&&blob.digest==hash(wire),"V4 chain held wire mismatch");}
    let g=generation.to_string();
    let pending:ChainPending=key.open(CHAIN_PENDING,&g,p.2)?;
    let catalog:ChainCatalog=key.open(CHAIN_CATALOG,&g,c.2)?;
    let pending_seal=FileSeal::of(p.0);let manifest_seal=FileSeal::of(m.0);let intent_seal=FileSeal::of(i.0);
    let attempt_seal=FileSeal::of(a.0);let catalog_seal=FileSeal::of(c.0);let baseline_seal=FileSeal::of(b.0);
    let row=catalog.check(previous,&pending,&pending_seal)?;
    group_lease.verify()?;let group_id=security::identity(group,true)?;
    ensure!(group.canonicalize()?==group&&group.file_name().and_then(|n|n.to_str())==Some(row.storage_id.as_str())&&
        security::identity(group.parent().context("V4 chain group parent")?,true)?==scope.logical_dir_id&&
        manifest_seal.digest==row.sealed_manifest_digest&&(1..=MAX_GROUP_MEMBERS).contains(&member_count)&&physical_id(&group_id),
        "V4 chain manifest/group witness differs");
    let journal=p.0.path.parent().context("V4 chain pending parent")?;
    let chain=journal.parent().context("V4 chain history parent")?;let root=chain.parent().context("V4 chain first journal root")?;
    let journal_name=format!("generation-{generation:020}");
    ensure!(journal.file_name().and_then(|n|n.to_str())==Some(journal_name.as_str())&&
        chain.file_name().and_then(|n|n.to_str())==Some("chain")&&security::identity(root,true)?==scope.journal_root_id&&
        security::identity(journal,true)?==pending.next_journal_id&&p.0.path==journal.join("selected.pending")&&
        m.0.path==journal.join("manifest.v4")&&b.0.path==journal.join("baseline.v4"),"V4 chain journal path/identity differs");
    let proposals=i.0.path.parent().context("V4 chain intent parent")?;
    let catalog_dir=c.0.path.parent().context("V4 chain catalog parent")?;
    ensure!(security::identity(proposals,true)?==scope.proposal_dir_id&&security::identity(catalog_dir,true)?==scope.catalog_dir_id&&
        i.0.path==proposals.join(format!("chain-{generation:020}.intent"))&&a.0.path==proposals.join(format!("chain-{generation:020}.attempt"))&&
        c.0.path==gen(catalog_dir,generation),"V4 chain catalog/attempt named identity differs");
    let intent:ChainIntent=key.open(CHAIN_INTENT,&g,i.2)?;
    let expected_intent=ChainIntent{schema:4,expected:previous.core.generation,generation,previous:previous.clone(),row:row.clone(),
        group_id:group_id.clone(),generation_journal_id:pending.next_journal_id.clone(),member_count,pending:pending_seal.clone(),manifest:manifest_seal.clone(),catalog_stage:catalog_seal.clone()};
    ensure!(intent==expected_intent,"V4 chain durable intent association");
    let attempt:ChainAttempt=key.open(CHAIN_ATTEMPT,&g,a.2)?;
    ensure!(attempt==(ChainAttempt{schema:4,expected:previous.core.generation,generation,proposal_id:row.proposal_id.clone(),
        previous_catalog:previous.core.catalog.clone(),intent:intent_seal.clone()}),"V4 chain durable attempt association");
    let core=AnchorCore{generation,scope:scope.clone(),row,group_id,generation_journal_id:pending.next_journal_id.clone(),member_count,catalog:catalog_seal,
        pending:pending_seal,manifest:manifest_seal,intent:intent_seal,attempt:attempt_seal};
    let baseline:ChainBaseline=key.open(CHAIN_BASELINE,&g,b.2)?;
    ensure!(baseline==(ChainBaseline{schema:4,previous_catalog:previous.core.catalog.clone(),previous_baseline:previous.baseline.clone(),
        current:core.clone(),requires_current_requalification:true}),"V4 chain exact committed baseline");
    let current=ChainAnchor{core,baseline:baseline_seal};current.following(previous)?;
    for (blob,lease,_) in held{blob.check(lease)?;}group_lease.verify()?;
    Ok(VerifiedMetadataLink{current,previous:previous.clone()})
}
pub(in super::super) struct BoundedHistory{
    anchors:Vec<ChainAnchor>,proposals:BTreeSet<String>,storages:BTreeSet<String>,physical_ids:BTreeSet<String>,
    manifest_digests:BTreeSet<String>,census_digests:BTreeSet<String>,receipt_digests:BTreeSet<String>,member_count:usize,
}
impl BoundedHistory{
    // Production caller must derive real gen1 and gen2 anchors from their
    // authenticated held context, not parse arbitrary serialized anchor data.
    // This private model does not expose a live issuance API.
    fn seed(first:ChainAnchor,second:ChainAnchor)->Result<Self>{
        ensure!(first.core.generation==1&&second.core.generation==2,"V4 chain seed only exact first/second");
        second.following(&first)?;
        let mut result=Self{anchors:Vec::new(),proposals:BTreeSet::new(),storages:BTreeSet::new(),physical_ids:BTreeSet::new(),manifest_digests:BTreeSet::new(),census_digests:BTreeSet::new(),receipt_digests:BTreeSet::new(),member_count:0};
        result.record(first)?;result.record(second)?;Ok(result)
    }
    fn record(&mut self,anchor:ChainAnchor)->Result<()>{
        anchor.check()?;let c=&anchor.core;
        if let Some(previous)=self.anchors.last(){anchor.following(previous)?;}else{ensure!(c.generation==1,"V4 chain missing genesis");}
        ensure!(self.anchors.len()<MAX_GENERATIONS as usize&&
            self.anchors.last().is_none_or(|p|p.core.generation.checked_add(1)==Some(c.generation)),
            "V4 chain retained generation limit or gap");
        let count=self.member_count.checked_add(c.member_count).context("V4 chain held history member count")?;
        ensure!(count<=MAX_HELD_HISTORY_MEMBERS,"V4 chain aggregate held member budget");
        let mut ids=vec![&c.group_id,&c.catalog.file_id,&c.pending.file_id,&c.manifest.file_id,&c.intent.file_id,&c.attempt.file_id,&anchor.baseline.file_id];
        if c.generation>1{ids.push(&c.generation_journal_id);}
        ensure!(!self.proposals.contains(&c.row.proposal_id)&&!self.storages.contains(&c.row.storage_id)&&
            !self.manifest_digests.contains(&c.row.sealed_manifest_digest)&&!self.census_digests.contains(&c.row.physical_census_digest)&&
            !self.receipt_digests.contains(&c.row.terminal_receipt_digest)&&ids.iter().all(|id|!self.physical_ids.contains(*id)),
            "V4 chain historical proposal/storage/content witness/physical alias");
        self.proposals.insert(c.row.proposal_id.clone());self.storages.insert(c.row.storage_id.clone());
        self.manifest_digests.insert(c.row.sealed_manifest_digest.clone());self.census_digests.insert(c.row.physical_census_digest.clone());
        self.receipt_digests.insert(c.row.terminal_receipt_digest.clone());
        for id in ids{self.physical_ids.insert(id.clone());}
        self.member_count=count;self.anchors.push(anchor);Ok(())
    }
    fn current(&self)->Result<&ChainAnchor>{self.anchors.last().context("V4 chain empty")}
    pub(in super::super) fn generation(&self)->Result<u64>{Ok(self.current()?.core.generation)}
    pub(in super::super) fn retained_generations(&self)->usize{self.anchors.len()}
    pub(in super::super) fn retained_members(&self)->usize{self.member_count}
    fn append(&mut self,link:VerifiedMetadataLink)->Result<()>{
        let previous=self.current()?;ensure!(&link.previous==previous,"V4 chain stale predecessor; no fallback");
        link.current.following(previous)?;self.record(link.current)
    }
}

// Actual retained gen1/2 metadata + physical predecessor anchor issuance.
// This is history qualification, not authority to publish or a current
// source digest by itself; callback cannot mutate the exact census.
fn actual_anchor(scope:&ChainScope,generation:u64,row:&FirstRowV4,selected:&SelectedPendingV4,
    group:&Path,manifest:&LargeChunkManifestV4,metadata:&[&Blob;6])->Result<ChainAnchor>{
    ensure!(manifest.binding==scope.binding&&manifest.repo_id==scope.repo_id&&manifest.proposal_id==row.proposal_id&&
        manifest.logical_name==row.path&&manifest.logical_bytes==row.logical_bytes&&manifest.logical_blake3==row.logical_digest&&
        selected.source_id==scope.source_file_id&&selected.workspace_id==scope.workspace_id&&
        selected.repository_id==scope.repository_id&&selected.writer_id==scope.writer_id&&selected.route==scope.route&&
        selected.transform==scope.transform&&selected.content_key_tag==scope.content_key_tag,
        "V4 chain seed actual member/selected association");
    let members=manifest.data_group.members.len().checked_add(manifest.sidecar_group.as_ref().map_or(0,|g|g.members.len()))
        .context("V4 chain seed actual member count")?;
    let[p,m,i,a,c,b]=metadata;
    let core=AnchorCore{generation,scope:scope.clone(),row:row.clone(),group_id:security::identity(group,true)?,
        generation_journal_id:selected.journal_id.clone(),member_count:members,catalog:FileSeal::of(c),pending:FileSeal::of(p),
        manifest:FileSeal::of(m),intent:FileSeal::of(i),attempt:FileSeal::of(a)};
    let anchor=ChainAnchor{core,baseline:FileSeal::of(b)};anchor.check()?;Ok(anchor)
}
// A prepared proposal is not a durable pending (next journal's physical ID
// does not exist yet). No serialization, move-out constructor, or permission
// to create a new group. The full actual writer must requalify on later use.
#[derive(Debug,PartialEq,Eq)]
pub(in super::super) enum ThirdOutcome{NoChange,CommittedGeneration3,UncertainAfterAttempt}
pub(in super::super) struct PreparedThirdSelection<'a>{
    previous:&'a ChainAnchor,history:&'a BoundedHistory,proposal:PreparedStreamingProposal,storage_id:String,source_bytes:u64,source_digest:String,
}
impl PreparedThirdSelection<'_>{
    pub(in super::super) fn expected_generation(&self)->u64{self.previous.core.generation}
    pub(in super::super) fn next_generation(&self)->u64{self.previous.core.generation+1}
    pub(in super::super) fn prior_catalog_digest(&self)->&str{&self.previous.core.catalog.digest}
    pub(in super::super) fn prior_baseline_digest(&self)->&str{&self.previous.baseline.digest}
    pub(in super::super) fn proposal_id(&self)->&str{self.proposal.id()}
    pub(in super::super) fn storage_id(&self)->&str{&self.storage_id}
    pub(in super::super) fn source_file_id(&self)->&str{&self.previous.core.scope.source_file_id}
    pub(in super::super) fn source_bytes(&self)->u64{self.source_bytes}
    pub(in super::super) fn source_digest(&self)->&str{&self.source_digest}
}
pub(in super::super) enum PreparedThirdOutcome<T>{NoChange,Prepared(T)}
// Callback-scoped projection of an actual authenticated latest generation.
// No constructor/caller from untrusted catalog shape. Only the owning held
// history below supplies it; the rearm caller separately holds source bytes.
pub(in super::super) struct RearmDataWitness{
    pub(in super::super) generation:u64,pub(in super::super) catalog_id:String,pub(in super::super) catalog_digest:String,
    pub(in super::super) baseline_digest:String,pub(in super::super) logical_id:String,pub(in super::super) source_id:String,
    pub(in super::super) logical_bytes:u64,pub(in super::super) logical_digest:String,
}
impl RearmDataWitness{
    fn of(anchor:&ChainAnchor)->Self{Self{generation:anchor.core.generation,catalog_id:anchor.core.catalog.file_id.clone(),
        catalog_digest:anchor.core.catalog.digest.clone(),baseline_digest:anchor.baseline.digest.clone(),
        logical_id:anchor.core.scope.logical_id.clone(),source_id:anchor.core.scope.source_file_id.clone(),
        logical_bytes:anchor.core.row.logical_bytes,logical_digest:anchor.core.row.logical_digest.clone()}}
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(in super::super) enum ChainSyncOutcome{
    NoChange{generation:u64},
    Committed{generation:u64},
    GenerationLimitHold{generation:u64},
    MemberLimitHold{generation:u64,retained_members:usize},
    UncertainAfterAttempt,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(in super::super) struct CommittedHeadInspection{
    pub(in super::super) generation:u64,
    pub(in super::super) retained_members:usize,
    pub(in super::super) source_id:Option<String>,
    pub(in super::super) logical_bytes:u64,
    pub(in super::super) logical_digest:Option<String>,
    pub(in super::super) catalog_digest:Option<String>,
    pub(in super::super) baseline_digest:Option<String>,
    pub(in super::super) actual_split:bool,
    pub(in super::super) data_parts:u32,
}
struct LoadedChainLink{
    generation:u64,
    journal_path:PathBuf,
    jlease:RootLease,
    group:PathBuf,
    group_lease:RootLease,
    row:FirstRowV4,
    p:Blob,pw:Vec<u8>,
    m:Blob,mw:Vec<u8>,
    b:Blob,bw:Vec<u8>,
    i:Blob,iw:Vec<u8>,
    a:Blob,aw:Vec<u8>,
    c:Blob,cw:Vec<u8>,
    members:usize,
}
impl<A:Authority> FirstStore<'_,A>{
    pub(in super::super) fn with_actual_chain_seed<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        workspace_id:&str,journal_root:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,
        codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>,
        use_history:impl FnOnce(&BoundedHistory,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        self.with_actual_chain_seed_extended(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,
            content_key,codec,current,&std::cell::RefCell::new(ChainCensus::default()),use_history)
    }
    fn with_actual_chain_seed_extended<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        workspace_id:&str,journal_root:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,
        codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>,extra:&std::cell::RefCell<ChainCensus>,
        use_history:impl FnOnce(&BoundedHistory,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        self.with_second_history_context(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,
            current,extra,|ctx,verify|{
                let scope=ChainScope{binding:self.binding.clone(),repo_id:self.repo_id.clone(),selection_revision:revision,
                    logical_id:logical_id.to_owned(),logical_path:logical_path.to_owned(),source_file_id:ctx.selected.source_id.clone(),
                    workspace_id:workspace_id.to_owned(),repository_id:self.root_id.clone(),marker_id:self.marker.id.clone(),
                    writer_id:self.lock_id.clone(),logical_dir_id:self.dirs[0].clone(),catalog_dir_id:self.dirs[1].clone(),
                    proposal_dir_id:self.dirs[2].clone(),journal_root_id:ctx.prior.journal_id.clone(),profile_digest:profile_digest.to_owned(),
                    route:(*route).clone(),transform:ctx.selected.transform.clone(),content_key_tag:ctx.selected.content_key_tag.clone()};
                verify()?;scope.check()?;
                with_current_manifest_proof(ctx.old_group,route,&self.binding,&self.repo_id,ctx.old,&ctx.prior.transform,ctx.old_manifest,codec,
                    |old_manifest,old_held|{
                        verify()?;old_held()?;
                        let first=actual_anchor(&scope,1,ctx.old,ctx.prior,ctx.old_group,old_manifest,&ctx.first_metadata)?;
                        with_current_manifest_proof(ctx.group,route,&self.binding,&self.repo_id,ctx.row,&ctx.selected.transform,ctx.manifest,codec,
                            |new_manifest,new_held|{
                                let second=actual_anchor(&scope,2,ctx.row,ctx.selected,ctx.group,new_manifest,&ctx.second_metadata)?;
                                let history=BoundedHistory::seed(first,second)?;
                                let qualify=||->Result<()>{verify()?;old_held()?;new_held()};
                                qualify()?;let value=use_history(&history,&qualify)?;qualify()?;Ok(value)
                            })
                    })
            })
    }
    pub(in super::super) fn with_prepared_third_selection<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,
        logical_path:&str,logical_id:&str,workspace:&Path,workspace_id:&str,journal_root:&Path,scratch_root:&Path,profile_digest:&str,
        content_key:Option<&ContentKeyMaterial<'_>>,codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>,
        use_selection:impl FnOnce(&PreparedThirdSelection<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<PreparedThirdOutcome<T>>{
        self.with_prepared_third_selection_extended(key,route,revision,logical_path,logical_id,workspace,workspace_id,journal_root,
            scratch_root,profile_digest,content_key,codec,current,&std::cell::RefCell::new(ChainCensus::default()),|selection,verify|use_selection(&selection,verify))
    }
    fn with_prepared_third_selection_extended<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,
        logical_path:&str,logical_id:&str,workspace:&Path,workspace_id:&str,journal_root:&Path,scratch_root:&Path,profile_digest:&str,
        content_key:Option<&ContentKeyMaterial<'_>>,codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>,extra:&std::cell::RefCell<ChainCensus>,
        use_selection:impl FnOnce(PreparedThirdSelection<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<PreparedThirdOutcome<T>>{
        ensure!(workspace.canonicalize()?==workspace&&security::identity(workspace,true)?==workspace_id&&
            scratch_root.canonicalize()?==scratch_root&&!workspace.starts_with(&self.path)&&!self.path.starts_with(workspace)&&
            !workspace.starts_with(journal_root)&&!journal_root.starts_with(workspace)&&
            !scratch_root.starts_with(&self.path)&&!self.path.starts_with(scratch_root)&&
            !scratch_root.starts_with(workspace)&&!workspace.starts_with(scratch_root)&&
            !scratch_root.starts_with(journal_root)&&!journal_root.starts_with(scratch_root),"V4 chain third owner root overlap");
        let ws=RootLease::open(workspace)?;let scratch=RootLease::open(scratch_root)?;
        let chain=journal_root.join("chain");absent(&chain)?;
        let projected_journal=chain.join("generation-00000000000000000003");
        v4_first_path_budget(workspace,&self.path,&projected_journal,scratch_root,logical_path)?;
        v4_cold_output_budget(&scratch_root.join("chain-readback-00000000000000000003.bin"))?;
        self.with_actual_chain_seed_extended(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,codec,current,extra,
            |history,verify|{
                let old=history.current()?;ensure!(old.core.generation==2&&history.member_count.checked_add(MAX_GROUP_MEMBERS).is_some_and(|n|n<=MAX_HELD_HISTORY_MEMBERS),"V4 chain third history budget");
                let source=workspace.join(logical_path);v4_resident_metadata(&security::ordinary(&source,false)?)?;
                ensure!(source.canonicalize()?==source,"V4 chain third selected source canonical");
                let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
                let mut source_file=source_guard.open_reader()?;
                let bytes=source_file.metadata()?.len();ensure!(bytes<=LargeScaleLimits::standard_large().max_logical_bytes,"V4 chain third source bound");
                let check=|file:&File|->Result<()>{source_guard.verify_unchanged()?;
                    ws.verify()?;scratch.verify()?;verify()?;
                    security::private_file_locked(file)?;security::locked_path_matches(file,&source)?;
                    v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=file.metadata()?;v4_resident_metadata(&meta)?;
                    ensure!(security::locked_id(file)?==old.core.scope.source_file_id&&meta.len()==bytes&&
                        security::identity(workspace,true)?==workspace_id,"V4 chain third same original selected source required");Ok(())
                };
                check(&source_file)?;
                let mut h=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut remaining=bytes;
                while remaining>0{let n=remaining.min(buf.len() as u64) as usize;source_file.read_exact(&mut buf[..n])?;h.update(&buf[..n]);remaining-=n as u64;}
                ensure!(source_file.read(&mut [0])?==0,"V4 chain third source EOF");let digest=h.finalize().to_hex().to_string();
                check(&source_file)?;
                if bytes==old.core.row.logical_bytes&&digest==old.core.row.logical_digest{return Ok(PreparedThirdOutcome::NoChange)}
                ensure!(digest!=old.core.row.logical_digest,"V4 chain third contradictory logical identity");
                let proposal=PreparedStreamingProposal::reserve()?;let storage_id=storage_id(logical_id,proposal.id());
                ensure!(!history.proposals.contains(proposal.id())&&!history.storages.contains(&storage_id),"V4 chain third historical proposal collision");
                absent(&self.path.join(DIRS[0]).join(&storage_id))?;
                let prepared=PreparedThirdSelection{previous:old,history,proposal,storage_id,source_bytes:bytes,source_digest:digest};
                let qualify=||check(&source_file);qualify()?;let result=use_selection(prepared,&qualify)?;qualify()?;
                Ok(PreparedThirdOutcome::Prepared(result))
            })
    }
    // Explicit third generation transaction; old generation1/2 records and
    // held members never move or disappear. No retry/cleanup after any create.
    pub(in super::super) fn sync_third_selected(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,
        logical_path:&str,logical_id:&str,workspace:&Path,workspace_id:&str,journal_root:&Path,scratch_root:&Path,profile_digest:&str,
        content_key:Option<&ContentKeyMaterial<'_>>,codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>,fault:u8)->Result<ThirdOutcome>{
        ensure!(fault<=2&&(fault==0||cfg!(test)),"V4 third explicit fault scope");
        let extra=std::cell::RefCell::new(ChainCensus::default());
        let attempted=std::cell::Cell::new(false);
        let output=scratch_root.join("chain-readback-00000000000000000003.bin");absent(&output)?;
        let result=self.with_prepared_third_selection_extended(key,route,revision,logical_path,logical_id,workspace,workspace_id,
            journal_root,scratch_root,profile_digest,content_key,codec,current,&extra,|prepared,verify|{
                let PreparedThirdSelection{previous,history,proposal,storage_id,source_bytes,source_digest}=prepared;
                let scope=&previous.core.scope;let chain=journal_root.join("chain");let journal=gen(&chain,3);
                let group=self.path.join(DIRS[0]).join(&storage_id);
                let catdir=self.path.join(DIRS[1]);let propdir=self.path.join(DIRS[2]);
                let stage_name=".staging-chain-00000000000000000003";let intent_name="chain-00000000000000000003.intent";
                let attempt_name="chain-00000000000000000003.attempt";let gen_name="generation-00000000000000000003";
                for p in [&chain,&group,&catdir.join(stage_name),&catdir.join(gen_name),&propdir.join(intent_name),&propdir.join(attempt_name)]{absent(p)?;}
                verify()?;attempted.set(true);
                security::create_private(&chain)?;extra.borrow_mut().journal.push("chain".into());
                let chain_lease=RootLease::open(&chain)?;exact_names(&chain,&[])?;verify()?;
                security::create_private(&journal)?;let jlease=RootLease::open(&journal)?;exact_names(&chain,&[gen_name])?;
                let pending=ChainPending{schema:4,expected:2,generation:3,previous:previous.clone(),proposal_id:proposal.id().to_owned(),
                    storage_id:storage_id.clone(),source_bytes,source_digest:source_digest.clone(),next_journal_id:security::identity(&journal,true)?};
                pending.check(previous)?;
                let pw=key.seal(CHAIN_PENDING,"3",&pending)?;ensure!(pw.len()<=META_CAP,"V4 third pending bound");
                let mut p=Blob::create(journal.join("selected.pending"),&jlease,&pw)?;
                ensure!(p.read(&jlease)?==pw&&key.open::<ChainPending>(CHAIN_PENDING,"3",&pw)?==pending,"V4 third pending readback");
                verify()?;exact_names(&journal,&["selected.pending"])?;
                security::create_private(&group)?;extra.borrow_mut().logical.push(storage_id.clone());
                let group_lease=RootLease::open(&group)?;let p5=journal.join("p5");security::create_private(&p5)?;
                let p5lease=RootLease::open(&p5)?;exact_names(&group,&[])?;exact_names(&p5,&[])?;
                exact_names(&journal,&["selected.pending","p5"])?;verify()?;
                let mut limits=LargeScaleLimits::standard_large();limits.max_data_parts=60;
                let split=LargeSplitMode::Explicit(route.explicit()?.clone());
                let outcome=export_large_streaming_prepared(&workspace.join(logical_path),logical_path,&group,&p5,scope.transform.clone(),
                    content_key,&split,limits,Some((&self.binding,&self.repo_id,codec)),FaultInjection::None,proposal)?;
                let ExportOutcome::Committed(receipt)=&outcome else{anyhow::bail!("V4 third streaming outcome uncertain");};
                ensure!(receipt.proposal_id==pending.proposal_id&&receipt.logical_bytes==source_bytes&&receipt.logical_blake3==source_digest,
                    "V4 third streaming result differs from exact selected pending");
                let sealed=receipt.sealed_manifest_v4.as_deref().context("V4 third sealed manifest absent")?;
                let manifest=codec.open(sealed,limits)?;
                let member_count=manifest.data_group.members.len().checked_add(manifest.sidecar_group.as_ref().map_or(0,|g|g.members.len()))
                    .context("V4 third member count overflow")?;
                ensure!((1..=MAX_GROUP_MEMBERS).contains(&member_count),"V4 third member limit");
                let m=Blob::create(journal.join("manifest.v4"),&jlease,sealed)?;
                with_observed_first_candidate(&group,route,&self.binding,&self.repo_id,logical_path,logical_id,revision,source_bytes,&source_digest,
                    &scope.transform,&outcome,codec,&output,content_key,|candidate,held|{
                        let catalog=ChainCatalog{schema:4,expected:2,generation:3,previous:previous.clone(),pending:FileSeal::of(&p),observed:candidate.clone()};
                        let row=catalog.check(previous,&pending,&FileSeal::of(&p))?;
                        ensure!(row.sealed_manifest_digest==m.digest&&row.storage_id==storage_id&&
                            !history.manifest_digests.contains(&row.sealed_manifest_digest)&&!history.census_digests.contains(&row.physical_census_digest)&&
                            !history.receipt_digests.contains(&row.terminal_receipt_digest)&&
                            !history.physical_ids.contains(&security::identity(&group,true)?)&&!history.physical_ids.contains(&pending.next_journal_id)&&
                            !history.physical_ids.contains(&p.id)&&!history.physical_ids.contains(&m.id),"V4 third exact new candidate/history");

                        let cw=key.seal(CHAIN_CATALOG,"3",&catalog)?;ensure!(cw.len()<=META_CAP,"V4 third catalog bound");
                        let fence=||->Result<()>{verify()?;held()?;chain_lease.verify()?;jlease.verify()?;group_lease.verify()?;p5lease.verify()?;
                            p.check(&jlease)?;m.check(&jlease)?;exact_names(&chain,&[gen_name])};
                        fence()?;exact_names(&journal,&["selected.pending","p5","manifest.v4"])?;
                        let mut c=Blob::create(catdir.join(stage_name),&self.catalog,&cw)?;extra.borrow_mut().catalog.push(stage_name.into());
                        let intent=ChainIntent{schema:4,expected:2,generation:3,previous:previous.clone(),row:row.clone(),
                            group_id:security::identity(&group,true)?,generation_journal_id:pending.next_journal_id.clone(),member_count,
                            pending:FileSeal::of(&p),manifest:FileSeal::of(&m),catalog_stage:FileSeal::of(&c)};
                        let iw=key.seal(CHAIN_INTENT,"3",&intent)?;ensure!(iw.len()<=META_CAP,"V4 third intent bound");
                        let mut i=Blob::create(propdir.join(intent_name),&self.journal,&iw)?;extra.borrow_mut().proposal.push(intent_name.into());
                        ensure!(i.read(&self.journal)?==iw&&key.open::<ChainIntent>(CHAIN_INTENT,"3",&iw)?==intent,"V4 third intent readback");
                        fence()?;c.check(&self.catalog)?;i.check(&self.journal)?;
                        let attempt=ChainAttempt{schema:4,expected:2,generation:3,proposal_id:pending.proposal_id.clone(),
                            previous_catalog:previous.core.catalog.clone(),intent:FileSeal::of(&i)};
                        let aw=key.seal(CHAIN_ATTEMPT,"3",&attempt)?;ensure!(aw.len()<=META_CAP,"V4 third attempt bound");
                        let mut a=Blob::create(propdir.join(attempt_name),&self.journal,&aw)?;extra.borrow_mut().proposal.push(attempt_name.into());
                        ensure!(a.read(&self.journal)?==aw&&key.open::<ChainAttempt>(CHAIN_ATTEMPT,"3",&aw)?==attempt,"V4 third attempt readback");
                        fence()?;c.check(&self.catalog)?;i.check(&self.journal)?;a.check(&self.journal)?;
                        ensure!(fault!=1,"V4 third fixture interrupted before catalog publication");
                        let dest=catdir.join(gen_name);absent(&dest)?;security::rename_locked(&c.file,&dest)?;c.path=dest;
                        extra.borrow_mut().catalog=vec![gen_name.into()];
                        ensure!(fault!=2,"V4 third fixture lost result after generation publication");
                        fence()?;ensure!(c.read(&self.catalog)?==cw&&key.open::<ChainCatalog>(CHAIN_CATALOG,"3",&cw)?==catalog,"V4 third exact catalog readback");
                        let core=AnchorCore{generation:3,scope:scope.clone(),row,group_id:intent.group_id.clone(),
                            generation_journal_id:pending.next_journal_id.clone(),member_count,catalog:FileSeal::of(&c),
                            pending:FileSeal::of(&p),manifest:FileSeal::of(&m),intent:FileSeal::of(&i),attempt:FileSeal::of(&a)};
                        let baseline=ChainBaseline{schema:4,previous_catalog:previous.core.catalog.clone(),previous_baseline:previous.baseline.clone(),
                            current:core,requires_current_requalification:true};
                        let bw=key.seal(CHAIN_BASELINE,"3",&baseline)?;ensure!(bw.len()<=META_CAP,"V4 third baseline bound");
                        let mut b=Blob::create(journal.join("baseline.v4"),&jlease,&bw)?;
                        ensure!(b.read(&jlease)?==bw,"V4 third baseline readback");
                        let held_meta=[(&p,&jlease,pw.as_slice()),(&m,&jlease,sealed),(&i,&self.journal,iw.as_slice()),
                            (&a,&self.journal,aw.as_slice()),(&c,&self.catalog,cw.as_slice()),(&b,&jlease,bw.as_slice())];
                        let link=verify_metadata_link(key,previous,3,&held_meta,&group,&group_lease,member_count)?;
                        let mut checked=BoundedHistory::seed(history.anchors[0].clone(),history.anchors[1].clone())?;
                        checked.append(link)?;ensure!(checked.generation()?==3,"V4 third exact committed history");
                        fence()?;exact_names(&journal,&["selected.pending","p5","manifest.v4","baseline.v4"])?;
                        Ok(())
                    })
            });
        match result{
            Ok(PreparedThirdOutcome::NoChange)=>Ok(ThirdOutcome::NoChange),
            Ok(PreparedThirdOutcome::Prepared(()))=>Ok(ThirdOutcome::CommittedGeneration3),
            Err(_) if attempted.get()=>Ok(ThirdOutcome::UncertainAfterAttempt),
            Err(e)=>Err(e),
        }
    }

    // Independent exact third cold read. No repair, resume, rollback, previous
    // generation fallback, or creation if any retained record is incomplete.
    pub(in super::super) fn read_third_selected(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        workspace:&Path,workspace_id:&str,state:&Path,journal_root:&Path,output:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,
        codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>)->Result<()>{
        self.guard()?;current()?;v4_cold_output_budget(output)?;absent(output)?;
        let parent=output.parent().context("V4 third output parent")?;
        ensure!(parent.canonicalize()?==parent&&workspace.canonicalize()?==workspace&&state.canonicalize()?==state&&
            security::identity(workspace,true)?==workspace_id&&journal_root.parent()==Some(state)&&
            !parent.starts_with(&self.path)&&!self.path.starts_with(parent)&&!parent.starts_with(workspace)&&!workspace.starts_with(parent)&&
            !parent.starts_with(state)&&!state.starts_with(parent),"V4 third cold output scope");
        let ws=RootLease::open(workspace)?;let state_lease=RootLease::open(state)?;
        let out=RootLease::open(parent)?;
        self.with_third_committed_history(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,
            codec,||{current()?;ws.verify()?;state_lease.verify()?;out.verify()},|anchor,group,manifest,recheck|{
                with_cold_verified_read(group,route,&self.binding,&self.repo_id,&anchor.core.row,&anchor.core.scope.transform,manifest,codec,output,
                    content_key,|_,members_held|{recheck()?;members_held()?;Ok(())})
            })
    }
    // No output/write; used by the bounded watcher to independently qualify
    // the actual retained third head and all three immutable member groups.
    pub(in super::super) fn inspect_third_watch_head(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        workspace_id:&str,journal_root:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,
        codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>)->Result<WatchHead>{
        self.with_third_committed_history(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,
            codec,current,|anchor,group,manifest,recheck|{
                with_current_manifest_proof(group,route,&self.binding,&self.repo_id,&anchor.core.row,&anchor.core.scope.transform,manifest,codec,
                    |_,members_held|{recheck()?;members_held()?;Ok(WatchHead{generation:3,source_id:Some(anchor.core.scope.source_file_id.clone()),
                        logical_bytes:anchor.core.row.logical_bytes,logical_digest:Some(anchor.core.row.logical_digest.clone())})})
            })
    }
    fn with_third_committed_history<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        workspace_id:&str,journal_root:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,codec:&LargeChunkManifestCodecV4,
        current:impl Fn()->Result<()>,use_history:impl FnOnce(&ChainAnchor,&Path,&[u8],&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        self.guard()?;current()?;
        let chain=journal_root.join("chain");let chain_lease=RootLease::open(&chain)?;
        let journal=gen(&chain,3);let jlease=RootLease::open(&journal)?;
        exact_names(&chain,&["generation-00000000000000000003"])?;
        exact_names(&journal,&["selected.pending","p5","manifest.v4","baseline.v4"])?;
        let catdir=self.path.join(DIRS[1]);let propdir=self.path.join(DIRS[2]);
        let(c,cw)=Blob::open(gen(&catdir,3),&self.catalog,META_CAP)?;
        // The sealed catalog is only a bounded name hint until the actual
        // retained gen1/2 anchor and all third metadata are jointly qualified.
        let catalog:ChainCatalog=key.open(CHAIN_CATALOG,"3",&cw)?;
        ensure!(catalog.schema==4&&catalog.expected==2&&catalog.generation==3,"V4 third catalog shape");
        let row=catalog.observed.first_row_scope()?;ensure!(hash_shape(&row.storage_id),"V4 third group name");
        let group=self.path.join(DIRS[0]).join(&row.storage_id);let group_lease=RootLease::open(&group)?;
        let(p,pw)=Blob::open(journal.join("selected.pending"),&jlease,META_CAP)?;
        let(m,mw)=Blob::open(journal.join("manifest.v4"),&jlease,META_CAP)?;
        let(b,bw)=Blob::open(journal.join("baseline.v4"),&jlease,META_CAP)?;
        let(i,iw)=Blob::open(propdir.join("chain-00000000000000000003.intent"),&self.journal,META_CAP)?;
        let(a,aw)=Blob::open(propdir.join("chain-00000000000000000003.attempt"),&self.journal,META_CAP)?;
        let manifest=codec.open(&mw,LargeScaleLimits::standard_large())?;
        let members=manifest.data_group.members.len().checked_add(manifest.sidecar_group.as_ref().map_or(0,|g|g.members.len()))
            .context("V4 third actual member count")?;
        let extra=std::cell::RefCell::new(ChainCensus{journal:vec!["chain".into()],logical:vec![row.storage_id.clone()],
            catalog:vec!["generation-00000000000000000003".into()],proposal:vec!["chain-00000000000000000003.intent".into(),"chain-00000000000000000003.attempt".into()]});
        self.with_actual_chain_seed_extended(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,
            codec,current,&extra,|history,verify|{
                let previous=history.current()?;
                let held=[(&p,&jlease,pw.as_slice()),(&m,&jlease,mw.as_slice()),(&i,&self.journal,iw.as_slice()),
                    (&a,&self.journal,aw.as_slice()),(&c,&self.catalog,cw.as_slice()),(&b,&jlease,bw.as_slice())];
                let link=verify_metadata_link(key,previous,3,&held,&group,&group_lease,members)?;
                ensure!(link.current.core.row==row&&history.member_count.checked_add(members).is_some_and(|n|n<=MAX_HELD_HISTORY_MEMBERS),
                    "V4 third retained member bound/row");
                // Reapply full history alias and gap rules before output.
                let mut checked=BoundedHistory::seed(history.anchors[0].clone(),history.anchors[1].clone())?;
                checked.append(link)?;ensure!(checked.generation()?==3,"V4 third exact current chain");
                let recheck=||->Result<()>{verify()?;chain_lease.verify()?;jlease.verify()?;group_lease.verify()?;
                    exact_names(&chain,&["generation-00000000000000000003"])?;
                    exact_names(&journal,&["selected.pending","p5","manifest.v4","baseline.v4"])?;
                    for (blob,lease,_) in held{blob.check(lease)?;}Ok(())};
                recheck()?;
                let result=use_history(checked.current()?,&group,&mw,&recheck)?;recheck()?;Ok(result)
            })
    }
    pub(in super::super) fn with_rearm_later_data<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        generation:u64,workspace_id:&str,journal_root:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,codec:&LargeChunkManifestCodecV4,
        current:impl Fn()->Result<()>,use_data:impl FnOnce(&RearmDataWitness,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        ensure!(matches!(generation,2|3),"V4 later rearm requires explicit committed generation2 or generation3; no fallback");
        self.with_rearm_any_data(key,route,revision,logical_path,logical_id,generation,workspace_id,journal_root,profile_digest,content_key,codec,current,
            |data,_,verify|use_data(data,verify))
    }
    pub(in super::super) fn with_rearm_any_data<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        generation:u64,workspace_id:&str,journal_root:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,codec:&LargeChunkManifestCodecV4,
        current:impl Fn()->Result<()>,use_data:impl FnOnce(&RearmDataWitness,usize,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        ensure!((1..=MAX_GENERATIONS).contains(&generation),"V4 rearm generation out of supported 1..=8 range");
        match generation{
            1=>{
                self.with_committed_context(key,route,revision,logical_path,logical_id,journal_root,workspace_id,content_key,&current,
                    |row,selected,baseline,group,sealed,baseline_digest,verify|{
                        with_current_manifest_proof(group,route,&self.binding,&self.repo_id,row,&selected.transform,sealed,codec,|manifest,members|{
                            let count=manifest.data_group.members.len().checked_add(manifest.sidecar_group.as_ref().map_or(0,|g|g.members.len()))
                                .context("V4 generation1 rearm member count")?;
                            let data=RearmDataWitness{generation:1,catalog_id:baseline.catalog_file_id.clone(),
                                catalog_digest:baseline.catalog_digest.clone(),baseline_digest:baseline_digest.to_owned(),
                                logical_id:row.logical_id.clone(),source_id:selected.source_id.clone(),
                                logical_bytes:row.logical_bytes,logical_digest:row.logical_digest.clone()};
                            let qualify=||->Result<()>{verify()?;members()};
                            qualify()?;let result=use_data(&data,count,&qualify)?;qualify()?;Ok(result)
                        })
                    })
            }
            2=>{
                self.with_actual_chain_seed(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,codec,current,
                    |history,verify|{
                        let anchor=history.current()?;ensure!(anchor.core.generation==2,"V4 rearm exact second head");
                        let data=RearmDataWitness::of(anchor);
                        verify()?;let result=use_data(&data,history.retained_members(),verify)?;verify()?;Ok(result)
                    })
            }
            3..=MAX_GENERATIONS=>{
                self.with_committed_chain_up_to(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,codec,current,
                    |history,_,_,verify|{
                        ensure!(history.generation()?==generation,"V4 rearm exact committed chain head mismatch; no fallback");
                        let anchor=history.current()?;let data=RearmDataWitness::of(anchor);
                        verify()?;let result=use_data(&data,history.retained_members(),verify)?;verify()?;Ok(result)
                    })
            }
            _=>anyhow::bail!("V4 unsupported rearm generation"),
        }
    }
    fn with_committed_chain_up_to<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        workspace_id:&str,journal_root:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,codec:&LargeChunkManifestCodecV4,
        current:impl Fn()->Result<()>,
        use_chain:impl FnOnce(&BoundedHistory,&[LoadedChainLink],&[&LargeChunkManifestV4],&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        self.guard()?;current()?;
        let inventory=admission::ChainInventory::collect(&self.path,journal_root)?;
        let last=admission::ChainInventory::discover_last(&inventory.chain_dirs)?;
        ensure!((3..=MAX_GENERATIONS).contains(&last),"V4 committed chain requires generation 3..=8");
        let chain=journal_root.join("chain");let chain_lease=RootLease::open(&chain)?;
        let expected_chain_names:Vec<String>=(3..=last).map(|g|format!("generation-{g:020}")).collect();
        let expected_chain_refs:Vec<&str>=expected_chain_names.iter().map(String::as_str).collect();
        exact_names(&chain,&expected_chain_refs)?;
        let catdir=self.path.join(DIRS[1]);let propdir=self.path.join(DIRS[2]);
        let mut links=Vec::with_capacity((last-2) as usize);
        let mut census=ChainCensus{journal:vec!["chain".into()],logical:Vec::new(),catalog:Vec::new(),proposal:Vec::new()};
        for g in 3..=last{
            let journal_path=gen(&chain,g);let jlease=RootLease::open(&journal_path)?;
            exact_names(&journal_path,&["selected.pending","p5","manifest.v4","baseline.v4"])?;
            let g_str=g.to_string();
            let(c,cw)=Blob::open(gen(&catdir,g),&self.catalog,META_CAP)?;
            let catalog:ChainCatalog=key.open(CHAIN_CATALOG,&g_str,&cw)?;
            ensure!(catalog.schema==4&&catalog.expected==g-1&&catalog.generation==g,"V4 chain catalog generation shape");
            let row=catalog.observed.first_row_scope()?;ensure!(hash_shape(&row.storage_id),"V4 chain group name");
            let group=self.path.join(DIRS[0]).join(&row.storage_id);let group_lease=RootLease::open(&group)?;
            let(p,pw)=Blob::open(journal_path.join("selected.pending"),&jlease,META_CAP)?;
            let(m,mw)=Blob::open(journal_path.join("manifest.v4"),&jlease,META_CAP)?;
            let(b,bw)=Blob::open(journal_path.join("baseline.v4"),&jlease,META_CAP)?;
            let intent_name=format!("chain-{g:020}.intent");let attempt_name=format!("chain-{g:020}.attempt");
            let(i,iw)=Blob::open(propdir.join(&intent_name),&self.journal,META_CAP)?;
            let(a,aw)=Blob::open(propdir.join(&attempt_name),&self.journal,META_CAP)?;
            let manifest=codec.open(&mw,LargeScaleLimits::standard_large())?;
            let members=manifest.data_group.members.len().checked_add(manifest.sidecar_group.as_ref().map_or(0,|sg|sg.members.len()))
                .context("V4 chain actual member count")?;
            census.logical.push(row.storage_id.clone());
            census.catalog.push(format!("generation-{g:020}"));
            census.proposal.push(intent_name);census.proposal.push(attempt_name);
            links.push(LoadedChainLink{generation:g,journal_path,jlease,group,group_lease,row,p,pw,m,mw,b,bw,i,iw,a,aw,c,cw,members});
        }
        let extra=std::cell::RefCell::new(census);
        self.with_actual_chain_seed_extended(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,
            codec,current,&extra,|seed_history,verify_seed|{
                let mut checked=BoundedHistory::seed(seed_history.anchors[0].clone(),seed_history.anchors[1].clone())?;
                for link in &links{
                    let prev=checked.current()?.clone();
                    let held=[(&link.p,&link.jlease,link.pw.as_slice()),(&link.m,&link.jlease,link.mw.as_slice()),
                        (&link.i,&self.journal,link.iw.as_slice()),(&link.a,&self.journal,link.aw.as_slice()),
                        (&link.c,&self.catalog,link.cw.as_slice()),(&link.b,&link.jlease,link.bw.as_slice())];
                    let verified=verify_metadata_link(key,&prev,link.generation,&held,&link.group,&link.group_lease,link.members)?;
                    ensure!(verified.current.core.row==link.row,"V4 chain link row mismatch");
                    checked.append(verified)?;
                }
                ensure!(checked.generation()?==last,"V4 chain final generation mismatch");
                let refreshed=admission::ChainInventory::collect(&self.path,journal_root)?;
                refreshed.qualify_exact(&checked)?;
                let transform=&checked.current()?.core.scope.transform;
                let group_refs:Vec<ManifestGroupRef<'_>>=links.iter().map(|link|ManifestGroupRef{
                    path:&link.group,row:&link.row,transform,sealed:&link.mw
                }).collect();
                with_current_manifest_proofs_batch(route,&self.binding,&self.repo_id,&group_refs,codec,|manifests,members_held|{
                    let recheck=||->Result<()>{
                        verify_seed()?;members_held()?;chain_lease.verify()?;
                        exact_names(&chain,&expected_chain_refs)?;
                        for link in &links{
                            link.jlease.verify()?;link.group_lease.verify()?;
                            exact_names(&link.journal_path,&["selected.pending","p5","manifest.v4","baseline.v4"])?;
                            link.p.check(&link.jlease)?;link.m.check(&link.jlease)?;link.b.check(&link.jlease)?;
                            link.i.check(&self.journal)?;link.a.check(&self.journal)?;link.c.check(&self.catalog)?;
                        }
                        admission::ChainInventory::collect(&self.path,journal_root)?.qualify_exact(&checked)
                    };
                    recheck()?;
                    let out=use_chain(&checked,&links,manifests,&recheck)?;
                    recheck()?;
                    Ok(out)
                })
            })
    }
    pub(in super::super) fn sync_chain_generation_selected(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,
        logical_path:&str,logical_id:&str,workspace:&Path,workspace_id:&str,journal_root:&Path,scratch_root:&Path,profile_digest:&str,
        content_key:Option<&ContentKeyMaterial<'_>>,codec:&LargeChunkManifestCodecV4,expected:u64,
        current:impl Fn()->Result<()>,fault:u8)->Result<ChainSyncOutcome>{
        ensure!((2..=MAX_GENERATIONS).contains(&expected)&&fault<=2&&(fault==0||cfg!(test)),"V4 chain sync explicit expected generation/fault");
        if expected==2{
            absent(&journal_root.join("chain")).context("V4 chain already started or committed past generation2; no fallback")?;
            let precheck=self.with_actual_chain_seed(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,
                content_key,codec,&current,|history,verify|{
                    let inv=admission::ChainInventory::collect(&self.path,journal_root)?;
                    let anchor=history.current()?;
                    let source=workspace.join(logical_path);v4_resident_metadata(&security::ordinary(&source,false)?)?;
                    ensure!(source.canonicalize()?==source,"V4 chain selected source canonical");
                    let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
                    let mut sf=source_guard.open_reader()?;
                    security::private_file_locked(&sf)?;security::locked_path_matches(&sf,&source)?;
                    let sid=security::locked_id(&sf)?;let sbytes=sf.metadata()?.len();v4_resident_metadata(&sf.metadata()?)?;
                    ensure!(sbytes<=LargeScaleLimits::standard_large().max_logical_bytes,"V4 chain source bound");
                    let mut h=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut left=sbytes;
                    while left>0{let n=left.min(buf.len() as u64) as usize;sf.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
                    ensure!(sf.read(&mut [0])?==0,"V4 chain source EOF");
                    source_guard.verify_unchanged()?;let sdigest=h.finalize().to_hex().to_string();verify()?;
                    let obs=admission::classify_advance(history,&inv,2,&anchor.core.catalog.digest,&anchor.baseline.digest,&sid,sbytes,&sdigest)?;
                    Ok((obs,history.retained_members()))
                })?;
            return match precheck.0{
                admission::AdvanceObservation::NoChange=>Ok(ChainSyncOutcome::NoChange{generation:2}),
                admission::AdvanceObservation::GenerationLimit=>Ok(ChainSyncOutcome::GenerationLimitHold{generation:2}),
                admission::AdvanceObservation::MemberLimit=>Ok(ChainSyncOutcome::MemberLimitHold{generation:2,retained_members:precheck.1}),
                admission::AdvanceObservation::Prepare{generation:3}=>{
                    match self.sync_third_selected(key,route,revision,logical_path,logical_id,workspace,workspace_id,journal_root,scratch_root,
                        profile_digest,content_key,codec,current,fault)?{
                        ThirdOutcome::NoChange=>Ok(ChainSyncOutcome::NoChange{generation:2}),
                        ThirdOutcome::CommittedGeneration3=>Ok(ChainSyncOutcome::Committed{generation:3}),
                        ThirdOutcome::UncertainAfterAttempt=>Ok(ChainSyncOutcome::UncertainAfterAttempt),
                    }
                }
                _=>anyhow::bail!("V4 unexpected advance observation from generation2"),
            };
        }
        ensure!(workspace.canonicalize()?==workspace&&security::identity(workspace,true)?==workspace_id&&
            scratch_root.canonicalize()?==scratch_root&&!workspace.starts_with(&self.path)&&!self.path.starts_with(workspace)&&
            !workspace.starts_with(journal_root)&&!journal_root.starts_with(workspace)&&
            !scratch_root.starts_with(&self.path)&&!self.path.starts_with(scratch_root)&&
            !scratch_root.starts_with(workspace)&&!workspace.starts_with(scratch_root)&&
            !scratch_root.starts_with(journal_root)&&!journal_root.starts_with(scratch_root),"V4 chain owner root overlap");
        let ws=RootLease::open(workspace)?;let scratch=RootLease::open(scratch_root)?;
        self.guard()?;current()?;
        let inventory=admission::ChainInventory::collect(&self.path,journal_root)?;
        let last=admission::ChainInventory::discover_last(&inventory.chain_dirs)?;
        ensure!(last==expected,"V4 chain expected generation differs from committed chain head; no fallback");
        let chain=journal_root.join("chain");let chain_lease=RootLease::open(&chain)?;
        let catdir=self.path.join(DIRS[1]);let propdir=self.path.join(DIRS[2]);
        let mut links=Vec::with_capacity((last-2) as usize);
        let mut census=ChainCensus{journal:vec!["chain".into()],logical:Vec::new(),catalog:Vec::new(),proposal:Vec::new()};
        for g in 3..=last{
            let journal_path=gen(&chain,g);let jlease=RootLease::open(&journal_path)?;
            exact_names(&journal_path,&["selected.pending","p5","manifest.v4","baseline.v4"])?;
            let g_str=g.to_string();
            let(c,cw)=Blob::open(gen(&catdir,g),&self.catalog,META_CAP)?;
            let catalog:ChainCatalog=key.open(CHAIN_CATALOG,&g_str,&cw)?;
            ensure!(catalog.schema==4&&catalog.expected==g-1&&catalog.generation==g,"V4 chain predecessor catalog shape");
            let row=catalog.observed.first_row_scope()?;ensure!(hash_shape(&row.storage_id),"V4 chain predecessor group");
            let group=self.path.join(DIRS[0]).join(&row.storage_id);let group_lease=RootLease::open(&group)?;
            let(p,pw)=Blob::open(journal_path.join("selected.pending"),&jlease,META_CAP)?;
            let(m,mw)=Blob::open(journal_path.join("manifest.v4"),&jlease,META_CAP)?;
            let(b,bw)=Blob::open(journal_path.join("baseline.v4"),&jlease,META_CAP)?;
            let intent_name=format!("chain-{g:020}.intent");let attempt_name=format!("chain-{g:020}.attempt");
            let(i,iw)=Blob::open(propdir.join(&intent_name),&self.journal,META_CAP)?;
            let(a,aw)=Blob::open(propdir.join(&attempt_name),&self.journal,META_CAP)?;
            let manifest=codec.open(&mw,LargeScaleLimits::standard_large())?;
            let members=manifest.data_group.members.len().checked_add(manifest.sidecar_group.as_ref().map_or(0,|sg|sg.members.len()))
                .context("V4 chain predecessor member count")?;
            census.logical.push(row.storage_id.clone());
            census.catalog.push(format!("generation-{g:020}"));
            census.proposal.push(intent_name);census.proposal.push(attempt_name);
            links.push(LoadedChainLink{generation:g,journal_path,jlease,group,group_lease,row,p,pw,m,mw,b,bw,i,iw,a,aw,c,cw,members});
        }
        let extra=std::cell::RefCell::new(census);
        let attempted=std::cell::Cell::new(false);
        let result=self.with_actual_chain_seed_extended(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,
            content_key,codec,current,&extra,|seed_history,verify_seed|{
                let mut checked=BoundedHistory::seed(seed_history.anchors[0].clone(),seed_history.anchors[1].clone())?;
                for link in &links{
                    let prev=checked.current()?.clone();
                    let held=[(&link.p,&link.jlease,link.pw.as_slice()),(&link.m,&link.jlease,link.mw.as_slice()),
                        (&link.i,&self.journal,link.iw.as_slice()),(&link.a,&self.journal,link.aw.as_slice()),
                        (&link.c,&self.catalog,link.cw.as_slice()),(&link.b,&link.jlease,link.bw.as_slice())];
                    let verified=verify_metadata_link(key,&prev,link.generation,&held,&link.group,&link.group_lease,link.members)?;
                    ensure!(verified.current.core.row==link.row,"V4 chain predecessor row differs");
                    checked.append(verified)?;
                }
                ensure!(checked.generation()?==expected,"V4 chain predecessor head differs");
                inventory.qualify_exact(&checked)?;
                let transform=checked.current()?.core.scope.transform.clone();
                let group_refs:Vec<ManifestGroupRef<'_>>=links.iter().map(|link|ManifestGroupRef{
                    path:&link.group,row:&link.row,transform:&transform,sealed:&link.mw
                }).collect();
                with_current_manifest_proofs_batch(route,&self.binding,&self.repo_id,&group_refs,codec,|_,members_held|{
                    let prior_verify=||->Result<()>{
                        ws.verify()?;scratch.verify()?;verify_seed()?;members_held()?;chain_lease.verify()?;
                        for link in &links{
                            link.jlease.verify()?;link.group_lease.verify()?;
                            exact_names(&link.journal_path,&["selected.pending","p5","manifest.v4","baseline.v4"])?;
                            link.p.check(&link.jlease)?;link.m.check(&link.jlease)?;link.b.check(&link.jlease)?;
                            link.i.check(&self.journal)?;link.a.check(&self.journal)?;link.c.check(&self.catalog)?;
                        }
                        Ok(())
                    };
                    prior_verify()?;
                    let previous=checked.current()?;
                    let source=workspace.join(logical_path);v4_resident_metadata(&security::ordinary(&source,false)?)?;
                    ensure!(source.canonicalize()?==source,"V4 chain selected source canonical");
                    let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
                    let mut source_file=source_guard.open_reader()?;
                    let source_bytes=source_file.metadata()?.len();
                    ensure!(source_bytes<=LargeScaleLimits::standard_large().max_logical_bytes,"V4 chain source bound");
                    let check_source=|f:&File|->Result<()>{source_guard.verify_unchanged()?;
                        prior_verify()?;security::private_file_locked(f)?;security::locked_path_matches(f,&source)?;
                        v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=f.metadata()?;v4_resident_metadata(&meta)?;
                        ensure!(security::locked_id(f)?==previous.core.scope.source_file_id&&meta.len()==source_bytes&&
                            security::identity(workspace,true)?==workspace_id,"V4 chain same original selected source required");
                        Ok(())
                    };
                    check_source(&source_file)?;
                    let mut h=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut left=source_bytes;
                    while left>0{let n=left.min(buf.len() as u64) as usize;source_file.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
                    ensure!(source_file.read(&mut [0])?==0,"V4 chain source EOF");
                    let source_digest=h.finalize().to_hex().to_string();
                    check_source(&source_file)?;
                    let obs=admission::classify_advance(&checked,&inventory,expected,&previous.core.catalog.digest,&previous.baseline.digest,
                        &previous.core.scope.source_file_id,source_bytes,&source_digest)?;
                    let next=match obs{
                        admission::AdvanceObservation::NoChange=>return Ok(ChainSyncOutcome::NoChange{generation:expected}),
                        admission::AdvanceObservation::GenerationLimit=>return Ok(ChainSyncOutcome::GenerationLimitHold{generation:expected}),
                        admission::AdvanceObservation::MemberLimit=>return Ok(ChainSyncOutcome::MemberLimitHold{generation:expected,retained_members:checked.retained_members()}),
                        admission::AdvanceObservation::Prepare{generation}=>generation,
                    };
                    ensure!(next==expected+1&&(4..=MAX_GENERATIONS).contains(&next),"V4 chain next generation bound");
                    let next_str=next.to_string();
                    let gen_name=format!("generation-{next:020}");
                    let stage_name=format!(".staging-chain-{next:020}");
                    let intent_name=format!("chain-{next:020}.intent");
                    let attempt_name=format!("chain-{next:020}.attempt");
                    let journal=chain.join(&gen_name);
                    let output=scratch_root.join(format!("chain-readback-{next:020}.bin"));
                    v4_first_path_budget(workspace,&self.path,&journal,scratch_root,logical_path)?;
                    v4_cold_output_budget(&output)?;
                    absent(&output)?;
                    let proposal=PreparedStreamingProposal::reserve()?;
                    let storage=storage_id(logical_id,proposal.id());
                    ensure!(!checked.proposals.contains(proposal.id())&&!checked.storages.contains(&storage),"V4 chain proposal collision");
                    let group=self.path.join(DIRS[0]).join(&storage);
                    for p in [&journal,&group,&catdir.join(&stage_name),&catdir.join(&gen_name),&propdir.join(&intent_name),&propdir.join(&attempt_name)]{absent(p)?;}
                    let mut chain_expected:Vec<String>=(3..=expected).map(|g|format!("generation-{g:020}")).collect();
                    let chain_refs:Vec<&str>=chain_expected.iter().map(String::as_str).collect();
                    exact_names(&chain,&chain_refs)?;
                    check_source(&source_file)?;
                    attempted.set(true);
                    security::create_private(&journal)?;let jlease=RootLease::open(&journal)?;
                    chain_expected.push(gen_name.clone());
                    let chain_refs_after:Vec<&str>=chain_expected.iter().map(String::as_str).collect();
                    exact_names(&chain,&chain_refs_after)?;
                    let scope=&previous.core.scope;
                    let pending=ChainPending{schema:4,expected,generation:next,previous:previous.clone(),proposal_id:proposal.id().to_owned(),
                        storage_id:storage.clone(),source_bytes,source_digest:source_digest.clone(),next_journal_id:security::identity(&journal,true)?};
                    pending.check(previous)?;
                    let pw=key.seal(CHAIN_PENDING,&next_str,&pending)?;ensure!(pw.len()<=META_CAP,"V4 chain pending bound");
                    let mut p=Blob::create(journal.join("selected.pending"),&jlease,&pw)?;
                    ensure!(p.read(&jlease)?==pw&&key.open::<ChainPending>(CHAIN_PENDING,&next_str,&pw)?==pending,"V4 chain pending readback");
                    check_source(&source_file)?;exact_names(&journal,&["selected.pending"])?;
                    security::create_private(&group)?;extra.borrow_mut().logical.push(storage.clone());
                    let group_lease=RootLease::open(&group)?;
                    let p5=journal.join("p5");security::create_private(&p5)?;let p5lease=RootLease::open(&p5)?;
                    exact_names(&group,&[])?;exact_names(&p5,&[])?;exact_names(&journal,&["selected.pending","p5"])?;
                    check_source(&source_file)?;
                    let mut limits=LargeScaleLimits::standard_large();limits.max_data_parts=60;
                    let split=LargeSplitMode::Explicit(route.explicit()?.clone());
                    let outcome=export_large_streaming_prepared(&source,logical_path,&group,&p5,scope.transform.clone(),
                        content_key,&split,limits,Some((&self.binding,&self.repo_id,codec)),FaultInjection::None,proposal)?;
                    let ExportOutcome::Committed(receipt)=&outcome else{anyhow::bail!("V4 chain streaming outcome uncertain");};
                    ensure!(receipt.proposal_id==pending.proposal_id&&receipt.logical_bytes==source_bytes&&receipt.logical_blake3==source_digest,
                        "V4 chain streaming result differs from selected pending");
                    let sealed=receipt.sealed_manifest_v4.as_deref().context("V4 chain sealed manifest absent")?;
                    let manifest=codec.open(sealed,limits)?;
                    let member_count=manifest.data_group.members.len().checked_add(manifest.sidecar_group.as_ref().map_or(0,|sg|sg.members.len()))
                        .context("V4 chain member count overflow")?;
                    ensure!((1..=MAX_GROUP_MEMBERS).contains(&member_count)&&
                        checked.retained_members().checked_add(member_count).is_some_and(|n|n<=MAX_HELD_HISTORY_MEMBERS),
                        "V4 chain aggregate member limit");
                    let m=Blob::create(journal.join("manifest.v4"),&jlease,sealed)?;
                    with_observed_first_candidate(&group,route,&self.binding,&self.repo_id,logical_path,logical_id,revision,source_bytes,&source_digest,
                        &scope.transform,&outcome,codec,&output,content_key,|candidate,held|{
                            let catalog=ChainCatalog{schema:4,expected,generation:next,previous:previous.clone(),pending:FileSeal::of(&p),observed:candidate.clone()};
                            let row=catalog.check(previous,&pending,&FileSeal::of(&p))?;
                            ensure!(row.sealed_manifest_digest==m.digest&&row.storage_id==storage&&
                                !checked.manifest_digests.contains(&row.sealed_manifest_digest)&&
                                !checked.census_digests.contains(&row.physical_census_digest)&&
                                !checked.receipt_digests.contains(&row.terminal_receipt_digest)&&
                                !checked.physical_ids.contains(&security::identity(&group,true)?)&&
                                !checked.physical_ids.contains(&pending.next_journal_id)&&
                                !checked.physical_ids.contains(&p.id)&&!checked.physical_ids.contains(&m.id),
                                "V4 chain exact new candidate/history");
                            let cw=key.seal(CHAIN_CATALOG,&next_str,&catalog)?;ensure!(cw.len()<=META_CAP,"V4 chain catalog bound");
                            let fence=||->Result<()>{
                                check_source(&source_file)?;held()?;jlease.verify()?;group_lease.verify()?;p5lease.verify()?;
                                p.check(&jlease)?;m.check(&jlease)?;exact_names(&chain,&chain_refs_after)
                            };
                            fence()?;exact_names(&journal,&["selected.pending","p5","manifest.v4"])?;
                            let mut c=Blob::create(catdir.join(&stage_name),&self.catalog,&cw)?;
                            extra.borrow_mut().catalog.push(stage_name.clone());
                            let intent=ChainIntent{schema:4,expected,generation:next,previous:previous.clone(),row:row.clone(),
                                group_id:security::identity(&group,true)?,generation_journal_id:pending.next_journal_id.clone(),member_count,
                                pending:FileSeal::of(&p),manifest:FileSeal::of(&m),catalog_stage:FileSeal::of(&c)};
                            let iw=key.seal(CHAIN_INTENT,&next_str,&intent)?;ensure!(iw.len()<=META_CAP,"V4 chain intent bound");
                            let mut i=Blob::create(propdir.join(&intent_name),&self.journal,&iw)?;
                            extra.borrow_mut().proposal.push(intent_name.clone());
                            ensure!(i.read(&self.journal)?==iw&&key.open::<ChainIntent>(CHAIN_INTENT,&next_str,&iw)?==intent,"V4 chain intent readback");
                            fence()?;c.check(&self.catalog)?;i.check(&self.journal)?;
                            let attempt=ChainAttempt{schema:4,expected,generation:next,proposal_id:pending.proposal_id.clone(),
                                previous_catalog:previous.core.catalog.clone(),intent:FileSeal::of(&i)};
                            let aw=key.seal(CHAIN_ATTEMPT,&next_str,&attempt)?;ensure!(aw.len()<=META_CAP,"V4 chain attempt bound");
                            let mut a=Blob::create(propdir.join(&attempt_name),&self.journal,&aw)?;
                            extra.borrow_mut().proposal.push(attempt_name.clone());
                            ensure!(a.read(&self.journal)?==aw&&key.open::<ChainAttempt>(CHAIN_ATTEMPT,&next_str,&aw)?==attempt,"V4 chain attempt readback");
                            fence()?;c.check(&self.catalog)?;i.check(&self.journal)?;a.check(&self.journal)?;
                            ensure!(fault!=1,"V4 chain fixture interrupted before catalog publication");
                            let dest=catdir.join(&gen_name);absent(&dest)?;security::rename_locked(&c.file,&dest)?;c.path=dest;
                            {
                                let mut cat_extra=extra.borrow_mut();
                                cat_extra.catalog.retain(|n|n!=&stage_name);
                                cat_extra.catalog.push(gen_name.clone());
                            }
                            ensure!(fault!=2,"V4 chain fixture lost result after generation publication");
                            fence()?;ensure!(c.read(&self.catalog)?==cw&&key.open::<ChainCatalog>(CHAIN_CATALOG,&next_str,&cw)?==catalog,
                                "V4 chain exact catalog readback");
                            let core=AnchorCore{generation:next,scope:scope.clone(),row,group_id:intent.group_id.clone(),
                                generation_journal_id:pending.next_journal_id.clone(),member_count,catalog:FileSeal::of(&c),
                                pending:FileSeal::of(&p),manifest:FileSeal::of(&m),intent:FileSeal::of(&i),attempt:FileSeal::of(&a)};
                            let baseline=ChainBaseline{schema:4,previous_catalog:previous.core.catalog.clone(),
                                previous_baseline:previous.baseline.clone(),current:core,requires_current_requalification:true};
                            let bw=key.seal(CHAIN_BASELINE,&next_str,&baseline)?;ensure!(bw.len()<=META_CAP,"V4 chain baseline bound");
                            let mut b=Blob::create(journal.join("baseline.v4"),&jlease,&bw)?;
                            ensure!(b.read(&jlease)?==bw,"V4 chain baseline readback");
                            let held_meta=[(&p,&jlease,pw.as_slice()),(&m,&jlease,sealed),(&i,&self.journal,iw.as_slice()),
                                (&a,&self.journal,aw.as_slice()),(&c,&self.catalog,cw.as_slice()),(&b,&jlease,bw.as_slice())];
                            let link=verify_metadata_link(key,previous,next,&held_meta,&group,&group_lease,member_count)?;
                            let mut final_history=BoundedHistory::seed(checked.anchors[0].clone(),checked.anchors[1].clone())?;
                            for existing in checked.anchors.iter().skip(2){final_history.record(existing.clone())?;}
                            final_history.append(link)?;
                            ensure!(final_history.generation()?==next,"V4 chain exact committed history");
                            admission::ChainInventory::collect(&self.path,journal_root)?.qualify_exact(&final_history)?;
                            fence()?;exact_names(&journal,&["selected.pending","p5","manifest.v4","baseline.v4"])?;
                            Ok(ChainSyncOutcome::Committed{generation:next})
                        })
                })
            });
        match result{
            Ok(value)=>Ok(value),
            Err(_) if attempted.get()=>Ok(ChainSyncOutcome::UncertainAfterAttempt),
            Err(e)=>Err(e),
        }
    }
    pub(in super::super) fn inspect_committed_state(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,
        logical_path:&str,logical_id:&str,workspace_id:&str,journal_root:&Path,scratch_root:&Path,profile_digest:&str,
        content_key:Option<&ContentKeyMaterial<'_>>,codec:&LargeChunkManifestCodecV4,
        current:impl Fn()->Result<()>)->Result<CommittedHeadInspection>{
        self.guard()?;current()?;
        ensure!(key.binding==self.binding&&key.repo_id==self.repo_id&&opaque(profile_digest)&&
            self.authority.object(&self.binding,logical_id,logical_path),"V4 inspect current selected owner denied");
        let cat=self.path.join(DIRS[1]);let logical=self.path.join(DIRS[0]);let proposals=self.path.join(DIRS[2]);
        if exact_names(&cat,&[]).is_ok(){
            let journal_lease=RootLease::open(journal_root)?;let scratch_lease=RootLease::open(scratch_root)?;
            exact_names(&logical,&[])?;exact_names(&proposals,&[])?;exact_names(journal_root,&[])?;exact_names(scratch_root,&[])?;
            journal_lease.verify()?;scratch_lease.verify()?;self.guard()?;current()?;
            return Ok(CommittedHeadInspection{generation:0,retained_members:0,source_id:None,logical_bytes:0,logical_digest:None,
                catalog_digest:None,baseline_digest:None,actual_split:false,data_parts:0});
        }
        if !journal_root.join("chain").exists()&&!journal_root.join("next").exists()&&
            exact_names(&cat,&["generation-00000000000000000001"]).is_ok(){
            return self.with_committed_context(key,route,revision,logical_path,logical_id,journal_root,workspace_id,content_key,current,
                |row,selected,baseline,group,sealed,baseline_digest,verify|{
                    with_current_manifest_proof(group,route,&self.binding,&self.repo_id,row,&selected.transform,sealed,codec,|manifest,members|{
                        verify()?;members()?;
                        let count=manifest.data_group.members.len().checked_add(manifest.sidecar_group.as_ref().map_or(0,|g|g.members.len()))
                            .context("V4 generation1 member count")?;
                        let(data_parts,actual_split)=match manifest.data_group.outcome{
                            WireSplitOutcome::Split{data_parts}=>(data_parts,data_parts>=2),
                            WireSplitOutcome::PassThrough|WireSplitOutcome::OnePartWrapper=>(1,false),
                        };
                        Ok(CommittedHeadInspection{generation:1,retained_members:count,source_id:Some(selected.source_id.clone()),
                            logical_bytes:row.logical_bytes,logical_digest:Some(row.logical_digest.clone()),
                            catalog_digest:Some(baseline.catalog_digest.clone()),baseline_digest:Some(baseline_digest.to_owned()),
                            actual_split,data_parts})
                    })
                });
        }
        if !journal_root.join("chain").exists()&&
            exact_names(&cat,&["generation-00000000000000000001","generation-00000000000000000002"]).is_ok(){
            return self.with_second_committed_context(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,
                content_key,current,|ctx,verify|{
                    with_current_manifest_proof(ctx.old_group,route,&self.binding,&self.repo_id,ctx.old,&ctx.prior.transform,ctx.old_manifest,codec,|m1,old_held|{
                        verify()?;old_held()?;
                        with_current_manifest_proof(ctx.group,route,&self.binding,&self.repo_id,ctx.row,&ctx.selected.transform,ctx.manifest,codec,|m2,new_held|{
                            verify()?;old_held()?;new_held()?;
                            let c1=m1.data_group.members.len()+m1.sidecar_group.as_ref().map_or(0,|g|g.members.len());
                            let c2=m2.data_group.members.len()+m2.sidecar_group.as_ref().map_or(0,|g|g.members.len());
                            let(data_parts,actual_split)=match m2.data_group.outcome{
                                WireSplitOutcome::Split{data_parts}=>(data_parts,data_parts>=2),
                                WireSplitOutcome::PassThrough|WireSplitOutcome::OnePartWrapper=>(1,false),
                            };
                            Ok(CommittedHeadInspection{generation:2,retained_members:c1+c2,source_id:Some(ctx.selected.source_id.clone()),
                                logical_bytes:ctx.row.logical_bytes,logical_digest:Some(ctx.row.logical_digest.clone()),
                                catalog_digest:Some(ctx.catalog_digest.to_owned()),baseline_digest:Some(ctx.baseline_digest.to_owned()),
                                actual_split,data_parts})
                        })
                    })
                });
        }
        self.with_committed_chain_up_to(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,
            codec,current,|history,_,manifests,verify|{
                verify()?;
                let anchor=history.current()?;
                let latest_manifest=manifests.last().context("V4 chain latest manifest")?;
                let(data_parts,actual_split)=match latest_manifest.data_group.outcome{
                    WireSplitOutcome::Split{data_parts}=>(data_parts,data_parts>=2),
                    WireSplitOutcome::PassThrough|WireSplitOutcome::OnePartWrapper=>(1,false),
                };
                Ok(CommittedHeadInspection{generation:anchor.core.generation,retained_members:history.retained_members(),
                    source_id:Some(anchor.core.scope.source_file_id.clone()),logical_bytes:anchor.core.row.logical_bytes,
                    logical_digest:Some(anchor.core.row.logical_digest.clone()),
                    catalog_digest:Some(anchor.core.catalog.digest.clone()),baseline_digest:Some(anchor.baseline.digest.clone()),
                    actual_split,data_parts})
            })
    }
    pub(in super::super) fn read_any_committed_selected(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,
        logical_path:&str,logical_id:&str,workspace:&Path,workspace_id:&str,state:&Path,journal_root:&Path,
        target_generation:Option<u64>,output:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,
        codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>)->Result<(u64,u64,u64,String)>{
        self.guard()?;current()?;v4_cold_output_budget(output)?;absent(output)?;
        let parent=output.parent().context("V4 cold output parent")?;
        ensure!(parent.canonicalize()?==parent&&workspace.canonicalize()?==workspace&&state.canonicalize()?==state&&
            security::identity(workspace,true)?==workspace_id&&journal_root.parent()==Some(state)&&
            !parent.starts_with(&self.path)&&!self.path.starts_with(parent)&&
            !parent.starts_with(workspace)&&!workspace.starts_with(parent)&&
            !parent.starts_with(state)&&!state.starts_with(parent),"V4 cold output scope");
        let ws=RootLease::open(workspace)?;let state_lease=RootLease::open(state)?;let out_lease=RootLease::open(parent)?;
        let guard_roots=||{current()?;ws.verify()?;state_lease.verify()?;out_lease.verify()};
        if !journal_root.join("chain").exists()&&!journal_root.join("next").exists(){
            let target=target_generation.unwrap_or(1);
            ensure!(target==1,"V4 requested generation not committed (latest is 1)");
            return self.with_committed_context(key,route,revision,logical_path,logical_id,journal_root,workspace_id,content_key,guard_roots,
                |row,selection,_,group,sealed,_,verify|{
                    with_cold_verified_read(group,route,&self.binding,&self.repo_id,row,&selection.transform,sealed,codec,output,content_key,
                        |_,held|{verify()?;held()?;Ok((1,1,row.logical_bytes,row.logical_digest.clone()))})
                });
        }
        if !journal_root.join("chain").exists(){
            let target=target_generation.unwrap_or(2);
            ensure!(matches!(target,1|2),"V4 requested generation not committed (latest is 2)");
            return self.with_second_committed_context(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,
                content_key,guard_roots,|ctx,verify|{
                    with_current_manifest_proof(ctx.old_group,route,&self.binding,&self.repo_id,ctx.old,&ctx.prior.transform,ctx.old_manifest,codec,|_,old_held|{
                        verify()?;old_held()?;
                        with_current_manifest_proof(ctx.group,route,&self.binding,&self.repo_id,ctx.row,&ctx.selected.transform,ctx.manifest,codec,|_,new_held|{
                            verify()?;old_held()?;new_held()?;
                            let(g_path,g_row,g_tx,g_man)=if target==1{(ctx.old_group,ctx.old,&ctx.prior.transform,ctx.old_manifest)}
                                else{(ctx.group,ctx.row,&ctx.selected.transform,ctx.manifest)};
                            with_cold_verified_read(g_path,route,&self.binding,&self.repo_id,g_row,g_tx,g_man,codec,output,content_key,
                                |_,read_held|{verify()?;old_held()?;new_held()?;read_held()?;
                                    Ok((target,2,g_row.logical_bytes,g_row.logical_digest.clone()))})
                        })
                    })
                });
        }
        let extra_peek=admission::ChainInventory::collect(&self.path,journal_root)?;
        let last_hint=admission::ChainInventory::discover_last(&extra_peek.chain_dirs)?;
        let target=target_generation.unwrap_or(last_hint);
        ensure!((1..=last_hint).contains(&target),"V4 requested generation out of committed chain range");
        // Authenticate the entire chain 1..=last before reading any historical or latest generation.
        let catdir=self.path.join(DIRS[1]);let propdir=self.path.join(DIRS[2]);
        let chain=journal_root.join("chain");let chain_lease=RootLease::open(&chain)?;
        let expected_chain_names:Vec<String>=(3..=last_hint).map(|g|format!("generation-{g:020}")).collect();
        let expected_chain_refs:Vec<&str>=expected_chain_names.iter().map(String::as_str).collect();
        exact_names(&chain,&expected_chain_refs)?;
        let mut links=Vec::with_capacity((last_hint-2) as usize);
        let mut census=ChainCensus{journal:vec!["chain".into()],logical:Vec::new(),catalog:Vec::new(),proposal:Vec::new()};
        for g in 3..=last_hint{
            let journal_path=gen(&chain,g);let jlease=RootLease::open(&journal_path)?;
            exact_names(&journal_path,&["selected.pending","p5","manifest.v4","baseline.v4"])?;
            let g_str=g.to_string();
            let(c,cw)=Blob::open(gen(&catdir,g),&self.catalog,META_CAP)?;
            let catalog:ChainCatalog=key.open(CHAIN_CATALOG,&g_str,&cw)?;
            ensure!(catalog.schema==4&&catalog.expected==g-1&&catalog.generation==g,"V4 chain cold read catalog shape");
            let row=catalog.observed.first_row_scope()?;ensure!(hash_shape(&row.storage_id),"V4 chain cold read group");
            let group=self.path.join(DIRS[0]).join(&row.storage_id);let group_lease=RootLease::open(&group)?;
            let(p,pw)=Blob::open(journal_path.join("selected.pending"),&jlease,META_CAP)?;
            let(m,mw)=Blob::open(journal_path.join("manifest.v4"),&jlease,META_CAP)?;
            let(b,bw)=Blob::open(journal_path.join("baseline.v4"),&jlease,META_CAP)?;
            let intent_name=format!("chain-{g:020}.intent");let attempt_name=format!("chain-{g:020}.attempt");
            let(i,iw)=Blob::open(propdir.join(&intent_name),&self.journal,META_CAP)?;
            let(a,aw)=Blob::open(propdir.join(&attempt_name),&self.journal,META_CAP)?;
            let manifest=codec.open(&mw,LargeScaleLimits::standard_large())?;
            let members=manifest.data_group.members.len().checked_add(manifest.sidecar_group.as_ref().map_or(0,|sg|sg.members.len()))
                .context("V4 chain cold read member count")?;
            census.logical.push(row.storage_id.clone());
            census.catalog.push(format!("generation-{g:020}"));
            census.proposal.push(intent_name);census.proposal.push(attempt_name);
            links.push(LoadedChainLink{generation:g,journal_path,jlease,group,group_lease,row,p,pw,m,mw,b,bw,i,iw,a,aw,c,cw,members});
        }
        let extra=std::cell::RefCell::new(census);
        self.with_second_history_context(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,
            guard_roots,&extra,|ctx,verify_ctx|{
                let scope=ChainScope{binding:self.binding.clone(),repo_id:self.repo_id.clone(),selection_revision:revision,
                    logical_id:logical_id.to_owned(),logical_path:logical_path.to_owned(),source_file_id:ctx.selected.source_id.clone(),
                    workspace_id:workspace_id.to_owned(),repository_id:self.root_id.clone(),marker_id:self.marker.id.clone(),
                    writer_id:self.lock_id.clone(),logical_dir_id:self.dirs[0].clone(),catalog_dir_id:self.dirs[1].clone(),
                    proposal_dir_id:self.dirs[2].clone(),journal_root_id:ctx.prior.journal_id.clone(),profile_digest:profile_digest.to_owned(),
                    route:(*route).clone(),transform:ctx.selected.transform.clone(),content_key_tag:ctx.selected.content_key_tag.clone()};
                scope.check()?;
                let mut all_refs=vec![
                    ManifestGroupRef{path:ctx.old_group,row:ctx.old,transform:&ctx.prior.transform,sealed:ctx.old_manifest},
                    ManifestGroupRef{path:ctx.group,row:ctx.row,transform:&ctx.selected.transform,sealed:ctx.manifest},
                ];
                for link in &links{
                    all_refs.push(ManifestGroupRef{path:&link.group,row:&link.row,transform:&scope.transform,sealed:&link.mw});
                }
                with_current_manifest_proofs_batch(route,&self.binding,&self.repo_id,&all_refs,codec,|manifests,all_held|{
                    let first=actual_anchor(&scope,1,ctx.old,ctx.prior,ctx.old_group,manifests[0],&ctx.first_metadata)?;
                    let second=actual_anchor(&scope,2,ctx.row,ctx.selected,ctx.group,manifests[1],&ctx.second_metadata)?;
                    let mut checked=BoundedHistory::seed(first,second)?;
                    for link in &links{
                        let prev=checked.current()?.clone();
                        let held=[(&link.p,&link.jlease,link.pw.as_slice()),(&link.m,&link.jlease,link.mw.as_slice()),
                            (&link.i,&self.journal,link.iw.as_slice()),(&link.a,&self.journal,link.aw.as_slice()),
                            (&link.c,&self.catalog,link.cw.as_slice()),(&link.b,&link.jlease,link.bw.as_slice())];
                        let verified=verify_metadata_link(key,&prev,link.generation,&held,&link.group,&link.group_lease,link.members)?;
                        ensure!(verified.current.core.row==link.row,"V4 chain cold read row differs");
                        checked.append(verified)?;
                    }
                    let latest=checked.generation()?;
                    ensure!(latest==last_hint&&(1..=latest).contains(&target),"V4 chain cold read generation mismatch");
                    admission::ChainInventory::collect(&self.path,journal_root)?.qualify_exact(&checked)?;
                    let recheck=||->Result<()>{
                        verify_ctx()?;all_held()?;chain_lease.verify()?;
                        exact_names(&chain,&expected_chain_refs)?;
                        for link in &links{
                            link.jlease.verify()?;link.group_lease.verify()?;
                            exact_names(&link.journal_path,&["selected.pending","p5","manifest.v4","baseline.v4"])?;
                            link.p.check(&link.jlease)?;link.m.check(&link.jlease)?;link.b.check(&link.jlease)?;
                            link.i.check(&self.journal)?;link.a.check(&self.journal)?;link.c.check(&self.catalog)?;
                        }
                        Ok(())
                    };
                    recheck()?;
                    let(g_path,g_row,g_tx,g_man)=match target{
                        1=>(ctx.old_group,ctx.old,&ctx.prior.transform,ctx.old_manifest),
                        2=>(ctx.group,ctx.row,&ctx.selected.transform,ctx.manifest),
                        g=>{
                            let link=&links[(g-3) as usize];
                            (link.group.as_path(),&link.row,&scope.transform,link.mw.as_slice())
                        }
                    };
                    with_cold_verified_read(g_path,route,&self.binding,&self.repo_id,g_row,g_tx,g_man,codec,output,content_key,
                        |_,read_held|{
                            recheck()?;read_held()?;
                            Ok((target,latest,g_row.logical_bytes,g_row.logical_digest.clone()))
                        })
                })
            })
    }
    pub(in super::super) fn with_current_chain_layout<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,
        logical_path:&str,logical_id:&str,workspace:&Path,workspace_id:&str,journal_root:&Path,profile_digest:&str,
        expected_generation:u64,content_key:Option<&ContentKeyMaterial<'_>>,codec:&LargeChunkManifestCodecV4,
        current:impl Fn()->Result<()>,
        use_proof:impl FnOnce(&CurrentV4LayoutProof<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        ensure!((3..=MAX_GENERATIONS).contains(&expected_generation)&&workspace.canonicalize()?==workspace&&
            security::identity(workspace,true)?==workspace_id&&!workspace.starts_with(&self.path)&&
            !self.path.starts_with(workspace)&&!workspace.starts_with(journal_root)&&!journal_root.starts_with(workspace),
            "V4 chain current layout scope");
        let workspace_lease=RootLease::open(workspace)?;
        self.with_committed_chain_up_to(key,route,revision,logical_path,logical_id,workspace_id,journal_root,profile_digest,content_key,
            codec,current,|history,_,manifests,verify|{
                ensure!(history.generation()?==expected_generation,"V4 chain current proof expected generation mismatch; no fallback");
                let anchor=history.current()?;
                let prev=&history.anchors[(expected_generation-2) as usize];
                let manifest=*manifests.last().context("V4 chain current manifest")?;
                let source=workspace.join(logical_path);v4_resident_metadata(&security::ordinary(&source,false)?)?;
                ensure!(source.canonicalize()?==source,"V4 chain current source canonical");
                let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
                let mut file=source_guard.open_reader()?;
                let check_source=|f:&File|->Result<()>{source_guard.verify_unchanged()?;
                    workspace_lease.verify()?;verify()?;security::private_file_locked(f)?;security::locked_path_matches(f,&source)?;
                    v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=f.metadata()?;v4_resident_metadata(&meta)?;
                    ensure!(security::identity(workspace,true)?==workspace_id&&
                        security::locked_id(f)?==anchor.core.scope.source_file_id&&
                        meta.len()==anchor.core.row.logical_bytes,"V4 chain current source differs");
                    Ok(())
                };
                check_source(&file)?;
                let mut h=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut left=anchor.core.row.logical_bytes;
                while left>0{let n=left.min(buf.len() as u64) as usize;file.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
                ensure!(file.read(&mut [0])?==0&&h.finalize().to_hex().as_str()==anchor.core.row.logical_digest,
                    "V4 chain current source digest/EOF differs");
                check_source(&file)?;
                // Primary Data split only; sidecar chunks never establish primary split proof.
                let(data_parts,actual_split)=match manifest.data_group.outcome{
                    WireSplitOutcome::Split{data_parts}=>{
                        ensure!(data_parts>=2&&manifest.data_group.wire_bytes>0,"V4 chain primary split evidence differs");
                        (data_parts,true)
                    }
                    WireSplitOutcome::PassThrough|WireSplitOutcome::OnePartWrapper=>(1,false),
                };
                let proof=CurrentV4LayoutProof{
                    row:&anchor.core.row,manifest,source_file_id:&anchor.core.scope.source_file_id,
                    workspace_file_id:workspace_id,repository_file_id:&self.root_id,profile_digest,
                    baseline_digest:&anchor.baseline.digest,catalog_seal_digest:&anchor.core.catalog.digest,
                    pending_digest:&anchor.core.pending.digest,data_parts,data_wire_bytes:manifest.data_group.wire_bytes,
                    actual_split,catalog_generation:expected_generation,
                    previous_catalog_seal_digest:Some(&prev.core.catalog.digest),
                    previous_baseline_digest:Some(&prev.baseline.digest),
                };
                let qualify=||check_source(&file);
                qualify()?;let out=use_proof(&proof,&qualify)?;qualify()?;Ok(out)
            })
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn id(n:u64)->String{format!("deadbeef:{n:016x}")}
    fn digest(n:u64)->String{format!("{n:064x}")}
    fn seal(n:u64)->FileSeal{FileSeal{file_id:id(n),digest:digest(n+10000),bytes:64}}
    fn row(template:&FirstRowV4,generation:u64)->FirstRowV4{
        let mut row=template.clone();row.proposal_id=digest(generation+30);
        row.storage_id=storage_id(&row.logical_id,&row.proposal_id);row.logical_digest=digest(generation+50);
        row.sealed_manifest_digest=digest(generation+70);row.physical_census_digest=digest(generation+90);
        row.terminal_receipt_digest=digest(generation+110);row
    }
    fn anchor(scope:&ChainScope,template:&FirstRowV4,generation:u64,member_count:usize)->ChainAnchor{
        let n=generation*100;let row=row(template,generation);
        let mut manifest=seal(n+4);manifest.digest=row.sealed_manifest_digest.clone();
        ChainAnchor{core:AnchorCore{generation,scope:scope.clone(),row,group_id:id(n+1),
            generation_journal_id:if generation==1{scope.journal_root_id.clone()}else{id(n+2)},member_count,
            catalog:seal(n+3),manifest,pending:seal(n+5),intent:seal(n+6),attempt:seal(n+7)},baseline:seal(n+8)}
    }
    fn synthetic_scope(template:&FirstRowV4,route:&StreamingRouteV4,binding:&Binding,repo:&str)->ChainScope{
        ChainScope{binding:binding.clone(),repo_id:repo.to_owned(),selection_revision:template.selection_revision,
            logical_id:template.logical_id.clone(),logical_path:template.path.clone(),source_file_id:id(1),workspace_id:id(2),
            repository_id:id(3),marker_id:id(4),writer_id:id(5),logical_dir_id:id(6),catalog_dir_id:id(7),
            proposal_dir_id:id(8),journal_root_id:id(9),profile_digest:digest(10),route:route.clone(),
            transform:CombinedTransformSpec::default(),content_key_tag:None}
    }
    #[test]
    fn streaming_v4_chain_requires_versioned_derived_encrypted_content_identity()->Result<()>{
        let(template,route,binding,repo)=cloudsync_formats::managed_streaming_catalog_v4_model::fixture_first_wire_v4();
        let template=template.first_row_scope()?;let mut scope=synthetic_scope(&template,&route,&binding,&repo);
        let crypt=wps365_sdk::transform::RcloneCrypt::new_with_internal_digest_key("owned chain fixture key",Some("fixture salt"))?;
        let content=ContentKeyMaterial::new(1,&crypt)?;
        scope.transform=CombinedTransformSpec::crypt_only(1);
        scope.content_key_tag=Some(content.key_tag().to_owned());scope.check()?;
        // The mark of older builds: readable, and the session refuses every writing command.
        scope.content_key_tag=Some(digest(123));scope.check()?;
        scope.content_key_tag=Some(format!("keyed_b3_v9:{}",digest(123)));assert!(scope.check().is_err());
        scope.content_key_tag=Some(format!("keyed_b3_v1:{}","0".repeat(64)));assert!(scope.check().is_err());
        scope.content_key_tag=None;assert!(scope.check().is_err());
        Ok(())
    }
    #[test]
    fn streaming_v4_chain_rejects_gaps_stale_alias_and_retained_budget()->Result<()>{
        let(template,route,binding,repo)=cloudsync_formats::managed_streaming_catalog_v4_model::fixture_first_wire_v4();
        let template=template.first_row_scope()?;let scope=synthetic_scope(&template,&route,&binding,&repo);
        let first=anchor(&scope,&template,1,1);let second=anchor(&scope,&template,2,1);let third=anchor(&scope,&template,3,1);
        let mut history=BoundedHistory::seed(first.clone(),second.clone())?;
        assert!(history.append(VerifiedMetadataLink{current:anchor(&scope,&template,4,1),previous:second.clone()}).is_err());
        assert!(history.append(VerifiedMetadataLink{current:third.clone(),previous:first.clone()}).is_err());
        let mut bad=third.clone();bad.core.row.logical_digest=second.core.row.logical_digest.clone();
        assert!(history.append(VerifiedMetadataLink{current:bad,previous:second.clone()}).is_err());
        let mut alias=third.clone();alias.core.row.proposal_id=first.core.row.proposal_id.clone();
        alias.core.row.storage_id=first.core.row.storage_id.clone();
        assert!(history.append(VerifiedMetadataLink{current:alias,previous:second.clone()}).is_err());
        let mut drift=third.clone();drift.core.scope.source_file_id=id(99);
        assert!(history.append(VerifiedMetadataLink{current:drift,previous:second.clone()}).is_err());
        history.append(VerifiedMetadataLink{current:third,previous:second.clone()})?;
        assert_eq!(history.current()?.core.generation,3);
        for g in 4..=MAX_GENERATIONS{let previous=history.current()?.clone();history.append(VerifiedMetadataLink{current:anchor(&scope,&template,g,1),previous})?;}
        assert!(history.append(VerifiedMetadataLink{current:anchor(&scope,&template,MAX_GENERATIONS+1,1),previous:history.current()?.clone()}).is_err());
        let mut full=BoundedHistory::seed(anchor(&scope,&template,1,128),anchor(&scope,&template,2,128))?;
        for g in 3..=4{let previous=full.current()?.clone();full.append(VerifiedMetadataLink{current:anchor(&scope,&template,g,128),previous})?;}
        assert!(full.append(VerifiedMetadataLink{current:anchor(&scope,&template,5,1),previous:full.current()?.clone()}).is_err());
        assert_eq!(full.member_count,MAX_HELD_HISTORY_MEMBERS);assert_eq!(full.current()?.core.generation,4);Ok(())
    }
    // Actual held metadata sealing/opening, durable attempt and no-replace
    // rename in a synthetic isolated local root. Old anchors/P5 manifest are
    // shape fixtures, not real authenticated prior data or member proof.
    #[test]
    fn streaming_v4_chain_generation3_metadata_authenticates_durable_link()->Result<()>{
        let(template,route,binding,repo)=cloudsync_formats::managed_streaming_catalog_v4_model::fixture_first_wire_v4();
        let template_row=template.first_row_scope()?;
        let base=std::env::temp_dir().canonicalize()?;
        let owned=base.join(format!("c3-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
        security::create_private(&owned)?;let lease=RootLease::open(&owned)?;
        let w=owned.join("w");let r=owned.join("r");let j=owned.join("j");
        for p in [&w,&r,&j]{security::create_private(p)?;}
        let logical=r.join("logical");let catdir=r.join("catalog-generations");let proposals=r.join("proposals");
        let chain=j.join("chain");for p in [&logical,&catdir,&proposals,&chain]{security::create_private(p)?;}
        let journal=chain.join("generation-00000000000000000003");security::create_private(&journal)?;
        let source=w.join("sample.bin");let marker=r.join("repository.json");let writer=r.join("writer.lock");
        for p in [&source,&marker,&writer]{let mut f=fs::OpenOptions::new().write(true).create_new(true).open(p)?;f.write_all(b"fixture")?;f.sync_all()?;}
        let mut scope=synthetic_scope(&template_row,&route,&binding,&repo);
        scope.source_file_id=security::identity(&source,false)?;scope.workspace_id=security::identity(&w,true)?;
        scope.repository_id=security::identity(&r,true)?;scope.marker_id=security::identity(&marker,false)?;scope.writer_id=security::identity(&writer,false)?;
        scope.logical_dir_id=security::identity(&logical,true)?;scope.catalog_dir_id=security::identity(&catdir,true)?;
        scope.proposal_dir_id=security::identity(&proposals,true)?;scope.journal_root_id=security::identity(&j,true)?;
        let first=anchor(&scope,&template_row,1,3);let second=anchor(&scope,&template_row,2,3);
        let mut history=BoundedHistory::seed(first,second.clone())?;
        let mut current_row=row(&template_row,3);let manifest_wire=b"synthetic association only; not a P5 authenticated manifest".to_vec();
        current_row.sealed_manifest_digest=hash(&manifest_wire);
        let mut model=serde_json::to_value(&template)?;
        let observed=&mut model["entries"][0]["layout"]["observed"];
        observed["proposal_id"]=serde_json::json!(current_row.proposal_id);
        observed["storage_id"]=serde_json::json!(current_row.storage_id);
        observed["logical_digest"]=serde_json::json!(current_row.logical_digest);
        observed["sealed_manifest_digest"]=serde_json::json!(current_row.sealed_manifest_digest);
        observed["sealed_manifest_bytes"]=serde_json::json!(manifest_wire.len() as u64);
        observed["physical_census_digest"]=serde_json::json!(current_row.physical_census_digest);
        observed["terminal_receipt_digest"]=serde_json::json!(current_row.terminal_receipt_digest);
        let observed:StreamingCatalogWireV4=serde_json::from_value(model)?;
        assert_eq!(observed.first_row_scope()?,current_row);
        let group=logical.join(&current_row.storage_id);security::create_private(&group)?;
        let group_lease=RootLease::open(&group)?;let jlease=RootLease::open(&journal)?;
        let cle=RootLease::open(&catdir)?;let ple=RootLease::open(&proposals)?;
        let params=PublicParameters::generate(1)?;let key=CatalogKey::new("synthetic V4 chain metadata",&params,&binding,&repo)?;
        let pending=ChainPending{schema:4,expected:2,generation:3,previous:second.clone(),proposal_id:current_row.proposal_id.clone(),
            storage_id:current_row.storage_id.clone(),source_bytes:current_row.logical_bytes,source_digest:current_row.logical_digest.clone(),
            next_journal_id:security::identity(&journal,true)?};
        let pw=key.seal(CHAIN_PENDING,"3",&pending)?;let p=Blob::create(journal.join("selected.pending"),&jlease,&pw)?;
        let m=Blob::create(journal.join("manifest.v4"),&jlease,&manifest_wire)?;
        let catalog=ChainCatalog{schema:4,expected:2,generation:3,previous:second.clone(),pending:FileSeal::of(&p),observed};
        let cw=key.seal(CHAIN_CATALOG,"3",&catalog)?;
        let mut c=Blob::create(catdir.join(".staging-chain-00000000000000000003"),&cle,&cw)?;
        let intent=ChainIntent{schema:4,expected:2,generation:3,previous:second.clone(),row:current_row.clone(),
            group_id:security::identity(&group,true)?,generation_journal_id:pending.next_journal_id.clone(),member_count:3,
            pending:FileSeal::of(&p),manifest:FileSeal::of(&m),catalog_stage:FileSeal::of(&c)};
        let iw=key.seal(CHAIN_INTENT,"3",&intent)?;let i=Blob::create(proposals.join("chain-00000000000000000003.intent"),&ple,&iw)?;
        assert!(absent(&gen(&catdir,3)).is_ok());
        let attempt=ChainAttempt{schema:4,expected:2,generation:3,proposal_id:current_row.proposal_id.clone(),
            previous_catalog:second.core.catalog.clone(),intent:FileSeal::of(&i)};
        let aw=key.seal(CHAIN_ATTEMPT,"3",&attempt)?;let a=Blob::create(proposals.join("chain-00000000000000000003.attempt"),&ple,&aw)?;
        assert!(absent(&gen(&catdir,3)).is_ok());security::rename_locked(&c.file,&gen(&catdir,3))?;c.path=gen(&catdir,3);
        let core=AnchorCore{generation:3,scope:scope.clone(),row:current_row,group_id:intent.group_id.clone(),
            generation_journal_id:pending.next_journal_id.clone(),member_count:3,catalog:FileSeal::of(&c),pending:FileSeal::of(&p),
            manifest:FileSeal::of(&m),intent:FileSeal::of(&i),attempt:FileSeal::of(&a)};
        let baseline=ChainBaseline{schema:4,previous_catalog:second.core.catalog.clone(),previous_baseline:second.baseline.clone(),
            current:core,requires_current_requalification:true};
        let bw=key.seal(CHAIN_BASELINE,"3",&baseline)?;let b=Blob::create(journal.join("baseline.v4"),&jlease,&bw)?;
        let held=[(&p,&jlease,pw.as_slice()),(&m,&jlease,manifest_wire.as_slice()),(&i,&ple,iw.as_slice()),
            (&a,&ple,aw.as_slice()),(&c,&cle,cw.as_slice()),(&b,&jlease,bw.as_slice())];
        assert!(verify_metadata_link(&key,&second,4,&held,&group,&group_lease,3).is_err());
        let mut wrong=second.clone();wrong.baseline.digest=digest(999);
        assert!(verify_metadata_link(&key,&wrong,3,&held,&group,&group_lease,3).is_err());
        let mut altered=bw.clone();altered[0]^=1;let mut wrong_wire=held;wrong_wire[5]=(&b,&jlease,altered.as_slice());
        assert!(verify_metadata_link(&key,&second,3,&wrong_wire,&group,&group_lease,3).is_err());
        history.append(verify_metadata_link(&key,&second,3,&held,&group,&group_lease,3)?)?;
        assert_eq!(history.current()?.core.generation,3);assert_eq!(history.current()?.baseline,FileSeal::of(&b));
        assert!(history.append(verify_metadata_link(&key,&second,3,&held,&group,&group_lease,3)?).is_err());
        exact_names(&catdir,&["generation-00000000000000000003"])?;lease.verify()?;Ok(())
    }

    #[test]
    fn streaming_v4_chain_contiguous_retention_and_no_fallback()->Result<()>{
        use super::admission::{ChainInventory,AdvanceObservation,classify_advance};
        let(template,route,binding,repo)=cloudsync_formats::managed_streaming_catalog_v4_model::fixture_first_wire_v4();
        let row=template.first_row_scope()?;let scope=synthetic_scope(&row,&route,&binding,&repo);
        let mut history=BoundedHistory::seed(anchor(&scope,&row,1,3),anchor(&scope,&row,2,3))?;
        for generation in 3..=MAX_GENERATIONS{history.record(anchor(&scope,&row,generation,3))?;}
        let inventory=ChainInventory::expected(&history)?;
        let current=history.current()?;
        let classify=|inv:&ChainInventory,expected,catalog:&str,base:&str,source:&str,bytes,digest:&str|
            classify_advance(&history,inv,expected,catalog,base,source,bytes,digest);
        assert_eq!(ChainInventory::discover_last(&inventory.chain_dirs)?,MAX_GENERATIONS);
        assert_eq!(classify(&inventory,MAX_GENERATIONS,&current.core.catalog.digest,&current.baseline.digest,&scope.source_file_id,
            current.core.row.logical_bytes,&current.core.row.logical_digest)?,AdvanceObservation::NoChange);
        assert_eq!(classify(&inventory,MAX_GENERATIONS,&current.core.catalog.digest,&current.baseline.digest,&scope.source_file_id,
            current.core.row.logical_bytes,&digest(991))?,AdvanceObservation::GenerationLimit);
        assert!(classify(&inventory,MAX_GENERATIONS-1,&current.core.catalog.digest,&current.baseline.digest,&scope.source_file_id,
            current.core.row.logical_bytes,&digest(992)).is_err());
        assert!(classify(&inventory,MAX_GENERATIONS,&digest(993),&current.baseline.digest,&scope.source_file_id,
            current.core.row.logical_bytes,&digest(994)).is_err());
        assert!(classify(&inventory,MAX_GENERATIONS,&current.core.catalog.digest,&current.baseline.digest,&id(999),
            current.core.row.logical_bytes,&digest(995)).is_err());
        let mut gap=inventory.clone();gap.chain_dirs.remove(1);
        assert!(ChainInventory::discover_last(&gap.chain_dirs).is_err());assert!(gap.qualify_exact(&history).is_err());
        let mut incomplete=inventory.clone();incomplete.chain_members.last_mut().unwrap().1.retain(|n|n!="baseline.v4");
        assert!(incomplete.qualify_exact(&history).is_err());
        let mut attempted=inventory.clone();attempted.proposal_records.push("chain-00000000000000000009.attempt".into());
        assert!(attempted.qualify_exact(&history).is_err());
        let mut staged=inventory.clone();staged.catalog_generations.push(".staging-chain-00000000000000000009".into());
        assert!(staged.qualify_exact(&history).is_err());
        let mut duplicate=inventory.clone();duplicate.logical_groups.push(duplicate.logical_groups[0].clone());
        assert!(duplicate.qualify_exact(&history).is_err());
        assert_eq!(history.retained_generations(),MAX_GENERATIONS as usize);
        Ok(())
    }
    #[test]
    fn streaming_v4_chain_member_budget_stops_before_next_and_preserves_noop()->Result<()>{
        use super::admission::{ChainInventory,AdvanceObservation,classify_advance};
        let(template,route,binding,repo)=cloudsync_formats::managed_streaming_catalog_v4_model::fixture_first_wire_v4();
        let row=template.first_row_scope()?;let scope=synthetic_scope(&row,&route,&binding,&repo);
        let mut history=BoundedHistory::seed(anchor(&scope,&row,1,MAX_GROUP_MEMBERS),anchor(&scope,&row,2,MAX_GROUP_MEMBERS))?;
        history.record(anchor(&scope,&row,3,MAX_GROUP_MEMBERS))?;
        let inventory=ChainInventory::expected(&history)?;let current=history.current()?;
        assert_eq!(classify_advance(&history,&inventory,3,&current.core.catalog.digest,&current.baseline.digest,&scope.source_file_id,
            current.core.row.logical_bytes,&digest(987))?,AdvanceObservation::Prepare{generation:4});
        history.record(anchor(&scope,&row,4,MAX_GROUP_MEMBERS))?;
        let inventory=ChainInventory::expected(&history)?;let current=history.current()?;
        assert_eq!(history.retained_members(),MAX_HELD_HISTORY_MEMBERS);
        assert_eq!(classify_advance(&history,&inventory,4,&current.core.catalog.digest,&current.baseline.digest,&scope.source_file_id,
            current.core.row.logical_bytes,&digest(986))?,AdvanceObservation::MemberLimit);
        assert_eq!(classify_advance(&history,&inventory,4,&current.core.catalog.digest,&current.baseline.digest,&scope.source_file_id,
            current.core.row.logical_bytes,&current.core.row.logical_digest)?,AdvanceObservation::NoChange);
        let mut partial=inventory.clone();partial.chain_dirs.push("generation-00000000000000000005".into());
        assert!(classify_advance(&history,&partial,4,&current.core.catalog.digest,&current.baseline.digest,&scope.source_file_id,
            current.core.row.logical_bytes,&current.core.row.logical_digest).is_err());
        Ok(())
    }
}
