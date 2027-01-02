//! Detached fresh first V4 actual streaming/catalog transaction core.
//! No ordinary/V1 caller or automatic admission. The explicit authenticated
//! fresh profile owner and current selection issuer remain separate from this
//! core, whose tests use an isolated synthetic grant and actual P5 IO only.
use super::*;
use cloudsync_formats::{large_file_chunk_local::RootLease,managed_streaming_catalog_v4_model::{StreamingCatalogWireV4, StreamingRouteV4, FirstRowV4,storage_id,with_observed_first_candidate,with_cold_verified_read,with_current_manifest_proof,ManifestGroupRef,with_current_manifest_proofs_batch},large_file_streaming_chunk::{PreparedStreamingProposal,CombinedTransformSpec,ContentKeyMaterial,LargeChunkManifestCodecV4,
        LargeScaleLimits,LargeSplitMode,FaultInjection,ExportOutcome,export_large_streaming_prepared,v4_resident_metadata,LargeChunkManifestV4,WireSplitOutcome,ExternalChunkFormat}};
use cloudsync_base::managed_local_security as security;
use std::os::windows::fs::OpenOptionsExt;
const SELECTED_DOMAIN:&str="catalog-v4-selected-first-pending";
const BASELINE_DOMAIN:&str="catalog-v4-selected-first-baseline";
#[path="managed_streaming_catalog_v4_session.rs"] pub(super) mod session;
#[path="managed_streaming_catalog_v4_successor.rs"] mod successor;
const META_CAP: usize = CATALOG_MAX + 65536;
const CATALOG_DOMAIN: &str = "catalog-v4-streaming-first";
const INTENT_DOMAIN: &str = "catalog-v4-first-attach-intent";
const ATTEMPT_DOMAIN: &str = "catalog-v4-first-attach-attempt";
const DIRS: [&str; 3] = ["logical", "catalog-generations", "proposals"];
const TOP: [&str; 5] = ["repository.json", "writer.lock", "logical", "catalog-generations", "proposals"];
// This deliberately conservative ordinary Win32 path budget is only for the
// first explicit same-owner V4 route; it is neither a public P5 format limit
// nor an inference about other providers' paths. Count UTF-16 code units.
const V4_PATH_BUDGET:usize=240;
fn path_units(path:&Path)->usize{use std::os::windows::ffi::OsStrExt;path.as_os_str().encode_wide().count()}
fn v4_path_budget(path:&Path)->Result<()>{
    ensure!(path_units(path)<=V4_PATH_BUDGET,"V4 private path exceeds first-route budget");Ok(())
}
fn cold_temporary_projection(parent:&Path)->PathBuf{
    parent.join(".cs-p5-unclaimed-4294967295-aaaaaaaaaaaaaaaa")
}
fn v4_cold_output_budget(output:&Path)->Result<()>{
    let parent=output.parent().context("V4 output parent required")?;
    v4_path_budget(output)?;v4_path_budget(&cold_temporary_projection(parent))
}
fn first_path_projections(workspace:&Path,repo:&Path,journal_root:&Path,scratch_root:&Path,logical_path:&str)->Vec<PathBuf>{
    let id="a".repeat(64);let group=repo.join("logical").join(&id);
    let op=journal_root.join("p5").join(format!("op-{}","a".repeat(32)));
    // P5 standard rclone names: original-size Base64URL no-pad is 11 chars
    // for u64, followed by .gz/.zst then optional .bin content encryption.
    // Fixed first route has no transaction suffix and at most 60 chunks;
    // project the entire 3-digit rclone suffix for either data or sidecar.
    let data=format!("{logical_path}.AAAAAAAAAAA.zst.bin.rclone_chunk.999");
    let sidecar=format!("{logical_path}.json.bin.rclone_chunk.999");
    vec![workspace.join(logical_path),repo.join("repository.json"),repo.join("writer.lock"),
        group.join(data),group.join(sidecar),
        repo.join("catalog-generations").join(format!(".staging-v4-{id}")),
        repo.join("catalog-generations").join("generation-00000000000000000001"),
        repo.join("proposals").join(format!("{id}.v4-attempt")),
        repo.join("proposals").join(format!("{id}.v4-intent")),
        journal_root.join("selected.pending"),journal_root.join("baseline.v4"),journal_root.join("manifest.v4"),
        op.join("intent.json"),op.join("commit.json"),
        op.join("staged").join("sidecar-part-00060.receipt.json"),
        op.join("staged").join("sidecar-part-00060.part"),
        // SDK uses NamedTempFile in compress-tmp; reserve a conservative
        // 64 ASCII-unit leaf (larger than its ordinary .tmp random name).
        op.join("compress-tmp").join("a".repeat(64)),
        scratch_root.join("readback.bin"),cold_temporary_projection(scratch_root)]
}
fn v4_first_path_budget(workspace:&Path,repo:&Path,journal_root:&Path,scratch_root:&Path,logical_path:&str)->Result<()>{
    for p in first_path_projections(workspace,repo,journal_root,scratch_root,logical_path){v4_path_budget(&p)?;}Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FirstCommitV4 { CommittedPhysicalHead, NoConfirmedAttempt, UncertainAfterAttempt }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ScopeV4 {
    row: FirstRowV4,
    selected_pending_digest: String,
    source_file_id: String,
    storage_dir_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SelectedPendingV4 {
    version:u32,binding:Binding,repo_id:String,revision:u64,logical_path:String,logical_id:String,proposal_id:String,
    storage_id:String,source_id:String,source_bytes:u64,source_digest:String,workspace_id:String,journal_id:String,
    repository_id:String,writer_id:String,route:StreamingRouteV4,transform:CombinedTransformSpec,content_key_tag:Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SelectedBaselineV4 {
    version:u32,row:FirstRowV4,pending_digest:String,pending_file_id:String,manifest_file_id:String,
    catalog_digest:String,catalog_file_id:String,journal_id:String,owner_id:String,requires_current_requalification:bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct IntentV4 {
    version: u32, binding: Binding, repo_id: String,
    expected: u64, next: u64, scope: ScopeV4,
    root_id: String, marker_id: String, lock_id: String,
    catalog_dir_id: String, journal_dir_id: String,
    generation_file_id: String, seal_digest: String, seal_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct AttemptV4 { version: u32, proposal: String, intent_file_id: String, intent_digest: String }
fn hash(bytes: &[u8]) -> String { blake3::hash(bytes).to_hex().to_string() }
fn absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()), Ok(_) => anyhow::bail!("V4 occupied destination"),
    }
}
fn exact_names(path: &Path, expected: &[&str]) -> Result<()> {
    use std::collections::BTreeSet;
    let mut got = BTreeSet::new();
    for entry in fs::read_dir(path)? {
        let name = entry?.file_name();
        let name = name.to_str().context("V4 nonunicode census")?;
        ensure!(expected.contains(&name) && got.insert(name.to_owned()), "V4 unexpected census");
    }
    ensure!(got.len() == expected.len(), "V4 missing census entry"); Ok(())
}
struct Blob { file: File, path: PathBuf, id: String, bytes: u64, digest: String }
impl Blob {
    fn check(&self, lease: &RootLease) -> Result<()> {
        lease.verify()?; security::private_file_locked(&self.file)?;
        security::locked_path_matches(&self.file, &self.path)?;
        ensure!(security::locked_id(&self.file)? == self.id && self.file.metadata()?.len() == self.bytes,
            "V4 held metadata identity/extent changed"); Ok(())
    }
    fn read(&mut self, lease: &RootLease) -> Result<Vec<u8>> {
        self.check(lease)?; self.file.seek(SeekFrom::Start(0))?;
        let mut data = vec![0; self.bytes as usize]; self.file.read_exact(&mut data)?;
        ensure!(self.file.read(&mut [0])? == 0 && hash(&data) == self.digest, "V4 metadata changed");
        self.check(lease)?; Ok(data)
    }
    fn create(path: PathBuf, lease: &RootLease, data: &[u8]) -> Result<Self> {
        ensure!(!data.is_empty() && data.len() <= META_CAP, "V4 metadata bounds");
        lease.verify()?; absent(&path)?;
        let mut file = security::open_move_locked(&path, true)?;
        let id = security::locked_id(&file)?; security::private_file_locked(&file)?;
        file.write_all(data)?; file.sync_all()?;
        let mut blob = Self { file, path, id, bytes: data.len() as u64, digest: hash(data) };
        ensure!(blob.read(lease)? == data, "V4 same-handle write readback"); Ok(blob)
    }
    fn open(path: PathBuf, lease: &RootLease, cap: usize) -> Result<(Self, Vec<u8>)> {
        lease.verify()?; let mut file = security::private_archive_locked(&path)?;
        let bytes = file.metadata()?.len();
        ensure!((1..=cap.min(META_CAP) as u64).contains(&bytes), "V4 metadata bounds");
        let id = security::locked_id(&file)?; let mut data = vec![0; bytes as usize];
        file.read_exact(&mut data)?; ensure!(file.read(&mut [0])? == 0, "V4 metadata EOF");
        let blob = Self { file, path, id, bytes, digest: hash(&data) }; blob.check(lease)?; Ok((blob, data))
    }
}
/// Non-serializable, non-cloneable, callback-scoped proof. Private fields
/// cannot be constructed by callers. This does NOT issue a CF registration,
/// Explorer acknowledgement, live shell authority, or persisted grant.
#[doc(hidden)] pub struct CurrentV4LayoutProof<'a>{
    row:&'a FirstRowV4,manifest:&'a LargeChunkManifestV4,source_file_id:&'a str,workspace_file_id:&'a str,
    repository_file_id:&'a str,profile_digest:&'a str,baseline_digest:&'a str,catalog_seal_digest:&'a str,pending_digest:&'a str,
    data_parts:u32,data_wire_bytes:u64,actual_split:bool,catalog_generation:u64,
    previous_catalog_seal_digest:Option<&'a str>,previous_baseline_digest:Option<&'a str>,
}
impl CurrentV4LayoutProof<'_>{
    #[doc(hidden)] pub fn row(&self)->&FirstRowV4{self.row}
    #[doc(hidden)] pub fn manifest(&self)->&LargeChunkManifestV4{self.manifest}
    #[doc(hidden)] pub fn source_file_id(&self)->&str{self.source_file_id}
    #[doc(hidden)] pub fn workspace_file_id(&self)->&str{self.workspace_file_id}
    #[doc(hidden)] pub fn repository_file_id(&self)->&str{self.repository_file_id}
    #[doc(hidden)] pub fn profile_digest(&self)->&str{self.profile_digest}
    #[doc(hidden)] pub fn baseline_digest(&self)->&str{self.baseline_digest}
    #[doc(hidden)] pub fn catalog_seal_digest(&self)->&str{self.catalog_seal_digest}
    #[doc(hidden)] pub fn pending_digest(&self)->&str{self.pending_digest}
    #[doc(hidden)] pub fn data_parts(&self)->u32{self.data_parts}
    #[doc(hidden)] pub fn data_wire_bytes(&self)->u64{self.data_wire_bytes}
    #[doc(hidden)] pub fn actual_split(&self)->bool{self.actual_split}
    #[doc(hidden)] pub fn generation(&self)->u64{self.catalog_generation}
    #[doc(hidden)] pub fn previous_catalog_seal_digest(&self)->Option<&str>{self.previous_catalog_seal_digest}
    #[doc(hidden)] pub fn previous_baseline_digest(&self)->Option<&str>{self.previous_baseline_digest}
}
// Narrow scheduler routing observation, not a publication grant. The
// mutation or read-only no-op path requalifies full current physical proof.
#[derive(Clone,Debug,PartialEq,Eq)]
struct WatchHead{generation:u64,source_id:Option<String>,logical_bytes:u64,logical_digest:Option<String>}
struct FirstStore<'a, A: Authority> {
    path: PathBuf, binding: Binding, repo_id: String, authority: &'a A,
    root: RootLease, marker: Blob, lock: File, lock_id: String,
    logical: RootLease, catalog: RootLease, journal: RootLease,
    root_id: String, dirs: [String; 3],
}
impl<'a, A: Authority> FirstStore<'a, A> {
    fn initialize(path: &Path, binding: Binding, repo: &str, authority: &'a A,
        route: &StreamingRouteV4, revision: u64) -> Result<Self> {
        StreamingCatalogWireV4::fresh(route.clone(), binding.clone(), repo.to_owned(), revision)?;
        let parent = path.parent().context("V4 parent")?;
        let parent_lease = RootLease::open(parent)?;
        ensure!(parent.canonicalize()? == parent && parent.join(path.file_name().context("V4 leaf")?) == path,
            "V4 noncanonical root");
        ensure!(authority.root(&binding, repo, path) && authority.local_atomic(path) && authority.catalog(&binding),
            "V4 root creation denied");
        absent(path)?; parent_lease.verify()?; authority.create_repository_root(path)?;
        let fresh = RootLease::open(path)?; exact_names(path, &[])?;
        for name in DIRS { fresh.verify()?; security::create_private(&path.join(name))?; }
        let marker = Marker { format: 4, binding: binding.clone(), repo_id: repo.to_owned() };
        drop(Blob::create(path.join("repository.json"), &fresh, &serde_json::to_vec(&marker)?)?);
        drop(Blob::create(path.join("writer.lock"), &fresh, b"V4-first-writer-lock")?);
        parent_lease.verify()?; fresh.verify()?;
        Self::open(path, binding, repo, authority, route, revision)
    }
    fn open(path: &Path, binding: Binding, repo: &str, authority: &'a A,
        route: &StreamingRouteV4, revision: u64) -> Result<Self> {
        StreamingCatalogWireV4::fresh(route.clone(), binding.clone(), repo.to_owned(), revision)?;
        ensure!(authority.root(&binding, repo, path) && authority.local_atomic(path) && authority.catalog(&binding),
            "V4 root opening denied");
        let root = RootLease::open(path)?; exact_names(path, &TOP)?;
        let lock_path = path.join("writer.lock"); let mut lock = security::existing_exclusive_lock(&lock_path)?;
        security::private_file_locked(&lock)?; let lock_id = security::locked_id(&lock)?;
        ensure!(lock.metadata()?.len() == b"V4-first-writer-lock".len() as u64, "V4 lock marker extent");
        let mut lock_marker = [0; b"V4-first-writer-lock".len()]; lock.read_exact(&mut lock_marker)?;
        ensure!(&lock_marker == b"V4-first-writer-lock", "V4 lock marker mismatch");
        let (marker, wire) = Blob::open(path.join("repository.json"), &root, 8192)?;
        ensure!(serde_json::from_slice::<Marker>(&wire)? == (Marker {format:4,binding:binding.clone(),repo_id:repo.to_owned()}),
            "V4 marker mismatch; no legacy adoption");
        let root_id = security::identity(path, true)?;
        let logical = RootLease::open(&path.join(DIRS[0]))?;
        let catalog = RootLease::open(&path.join(DIRS[1]))?;
        let journal = RootLease::open(&path.join(DIRS[2]))?;
        let dirs = [security::identity(&path.join(DIRS[0]),true)?,security::identity(&path.join(DIRS[1]),true)?,security::identity(&path.join(DIRS[2]),true)?];
        let store = Self {path:path.to_owned(),binding,repo_id:repo.to_owned(),authority,root,marker,lock,lock_id,
            logical,catalog,journal,root_id,dirs}; store.guard()?; Ok(store)
    }
    fn guard(&self) -> Result<()> {
        self.root.verify()?; self.logical.verify()?; self.catalog.verify()?; self.journal.verify()?;
        self.marker.check(&self.root)?; exact_names(&self.path, &TOP)?;
        security::private_file_locked(&self.lock)?;
        security::locked_path_matches(&self.lock, &self.path.join("writer.lock"))?;
        ensure!(security::locked_id(&self.lock)? == self.lock_id && security::identity(&self.path,true)? == self.root_id,
            "V4 retained lock/root identity changed");
        for (i,name) in DIRS.iter().enumerate() { ensure!(security::identity(&self.path.join(name),true)?==self.dirs[i],"V4 dir identity changed"); }
        ensure!(self.authority.root(&self.binding,&self.repo_id,&self.path) && self.authority.local_atomic(&self.path)
            && self.authority.catalog(&self.binding), "V4 root authority changed"); Ok(())
    }
    fn scoped(&self, scope: &ScopeV4, storage: &RootLease, fence: &impl Fn() -> Result<()>) -> Result<()> {
        self.guard()?; storage.verify()?;
        ensure!(opaque(&scope.selected_pending_digest) && scope.selected_pending_digest.bytes().any(|b| b != b'0') && opaque(&scope.row.logical_id) && opaque(&scope.row.proposal_id) && opaque(&scope.row.storage_id) && !scope.source_file_id.is_empty() &&
            self.authority.object(&self.binding,&scope.row.logical_id,&scope.row.path), "V4 selected scope denied");
        let target = self.path.join(DIRS[0]).join(&scope.row.storage_id);
        exact_names(&self.path.join(DIRS[0]), &[&scope.row.storage_id])?;
        ensure!(security::identity(&target,true)? == scope.storage_dir_id, "V4 storage identity changed");
        fence()?; Ok(())
    }
    // First fresh selected root leaf only. The separate explicit owner issuer
    // must provide the current policy/selection fence; no ordinary V1 caller
    // can infer it from filesystem existence. This detached transaction
    // actually executes P5 and commits one authenticated catalog successor.
    // Journal/scratch are dedicated fresh private siblings, never an old
    // source/repository or existing shared directory. No replay or cleanup.
    fn export_attach_selected_first(&self,key:&CatalogKey,route:StreamingRouteV4,revision:u64,
        workspace:&Path,logical_path:&str,logical_id:&str,journal_root:&Path,scratch_root:&Path,
        transform:CombinedTransformSpec,content_key:Option<&ContentKeyMaterial<'_>>,
        codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>,fault:u8)->Result<FirstCommitV4>{
        // First selected held-members scope is deliberately bounded; standard
        // public P5 limits remain unchanged. Two groups plus their markers
        // cannot exceed the 128 simultaneous held-member budget.
        let mut limits=LargeScaleLimits::standard_large();limits.max_data_parts=60;self.guard()?;current()?;
        ensure!(fault==0||(cfg!(test)&&fault<=2),"V4 synthetic fault only");
        ensure!(key.binding==self.binding&&key.repo_id==self.repo_id&&revision>0&&opaque(logical_id)&&
            valid_path(logical_path)&&logical_path.is_ascii()&&!logical_path.contains('/')&&
            !cloudsync_base::local_apply_contract::reserved(logical_path)&&!logical_path.to_ascii_lowercase().starts_with(".cloudsync")&&
            self.authority.object(&self.binding,logical_id,logical_path),"V4 selected fresh scope denied");
        let config=route.explicit()?;
        ensure!(config.format==ExternalChunkFormat::rclone_default(None),"V4 first route requires fixed standard rclone name profile");
        let split=LargeSplitMode::Explicit(config.clone());
        for root in [workspace,journal_root,scratch_root,&self.path]{
            ensure!(root.canonicalize()?==root,"V4 noncanonical root");
        }
        let roots=[workspace,journal_root,scratch_root,self.path.as_path()];
        for (i,a) in roots.iter().enumerate(){for b in roots.iter().skip(i+1){
            ensure!(!a.starts_with(b)&&!b.starts_with(a),"V4 fresh roots overlap");
        }}
        // Reject even the longest projected compressed/crypt/sidecar
        // path before creating selected.pending or any P5 member.
        v4_first_path_budget(workspace,&self.path,journal_root,scratch_root,logical_path)?;
        let workspace_lease=RootLease::open(workspace)?;
        let journal_lease=RootLease::open(journal_root)?;let scratch_lease=RootLease::open(scratch_root)?;
        exact_names(journal_root,&[])?;exact_names(scratch_root,&[])?;exact_names(&self.path.join(DIRS[0]),&[])?;
        exact_names(&self.path.join(DIRS[1]),&[])?;exact_names(&self.path.join(DIRS[2]),&[])?;
        let source=workspace.join(logical_path);v4_resident_metadata(&security::ordinary(&source,false)?)?;
        ensure!(source.canonicalize()?==source,"V4 selected source canonical");
        let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
        let mut source_file=source_guard.open_reader()?;
        security::private_file_locked(&source_file)?;security::locked_path_matches(&source_file,&source)?;
        let source_id=security::locked_id(&source_file)?;let source_meta=source_file.metadata()?;v4_resident_metadata(&source_meta)?;
        let source_bytes=source_meta.len();
        ensure!(source_bytes<=limits.max_logical_bytes,"V4 selected source bound");
        let mut hasher=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut remaining=source_bytes;
        while remaining>0{let n=remaining.min(buf.len() as u64) as usize;source_file.read_exact(&mut buf[..n])?;
            hasher.update(&buf[..n]);remaining-=n as u64;}
        ensure!(source_file.read(&mut [0])?==0,"V4 selected source EOF");
        let source_digest=hasher.finalize().to_hex().to_string();let proposal=PreparedStreamingProposal::reserve()?;
        let storage_id=storage_id(logical_id,proposal.id());let group=self.path.join(DIRS[0]).join(&storage_id);
        let selection=SelectedPendingV4{version:4,binding:self.binding.clone(),repo_id:self.repo_id.clone(),revision,
            logical_path:logical_path.to_owned(),logical_id:logical_id.to_owned(),proposal_id:proposal.id().to_owned(),
            storage_id:storage_id.clone(),source_id:source_id.clone(),source_bytes,source_digest:source_digest.clone(),
            workspace_id:security::identity(workspace,true)?,journal_id:security::identity(journal_root,true)?,
            repository_id:self.root_id.clone(),writer_id:self.lock_id.clone(),route:route.clone(),transform:transform.clone(),content_key_tag:content_key.map(|k|k.key_tag().to_owned())};
        let scope_check=||->Result<()>{source_guard.verify_unchanged()?;
            self.guard()?;current()?;workspace_lease.verify()?;journal_lease.verify()?;scratch_lease.verify()?;
            security::private_file_locked(&source_file)?;security::locked_path_matches(&source_file,&source)?;
            v4_resident_metadata(&security::ordinary(&source,false)?)?;let held_meta=source_file.metadata()?;v4_resident_metadata(&held_meta)?;
            ensure!(security::locked_id(&source_file)?==source_id&&held_meta.len()==source_bytes&&
                security::identity(workspace,true)?==selection.workspace_id&&security::identity(journal_root,true)?==selection.journal_id&&
                self.authority.object(&self.binding,logical_id,logical_path),"V4 selected source/owner changed");Ok(())
        };
        scope_check()?;
        let pending_wire=key.seal(SELECTED_DOMAIN,&selection.proposal_id,&selection)?;
        // Any failure after attempting this durable create is unknown. The
        // nonempty private journal root blocks fresh attempts, no cleanup.
        let result=(||->Result<FirstCommitV4>{
            let mut pending=Blob::create(journal_root.join("selected.pending"),&journal_lease,&pending_wire)?;
            ensure!(key.open::<SelectedPendingV4>(SELECTED_DOMAIN,&selection.proposal_id,&pending.read(&journal_lease)?)?==selection,
                "V4 selected pending authentication differs");
            scope_check()?;exact_names(journal_root,&["selected.pending"])?;
            absent(&group)?;security::create_private(&group)?;let group=group.canonicalize()?;let group_lease=RootLease::open(&group)?;
            let p5_root=journal_root.join("p5");security::create_private(&p5_root)?;let p5_root=p5_root.canonicalize()?;
            let p5_lease=RootLease::open(&p5_root)?;
            let outcome=export_large_streaming_prepared(&source,logical_path,&group,&p5_root,transform.clone(),content_key,&split,
                limits,Some((&self.binding,&self.repo_id,codec)),FaultInjection::None,proposal)?;
            let ExportOutcome::Committed(receipt)=&outcome else{return Ok(FirstCommitV4::UncertainAfterAttempt)};
            ensure!(receipt.proposal_id==selection.proposal_id&&receipt.logical_bytes==source_bytes&&receipt.logical_blake3==source_digest,
                "V4 P5 result differs from selected pending");
            let sealed=receipt.sealed_manifest_v4.as_deref().context("V4 committed manifest absent")?;
            // Persist actual authenticated manifest bytes before any catalog
            // generation; catalog stores the exact digest, never a summary as
            // authority. Cold issuer must separately reopen and bind this file.
            let manifest=Blob::create(journal_root.join("manifest.v4"),&journal_lease,sealed)?;
            let output=scratch_root.join("readback.bin");
            let value=with_observed_first_candidate(&group,&route,&self.binding,&self.repo_id,logical_path,logical_id,revision,
                source_bytes,&source_digest,&transform,&outcome,codec,&output,content_key,|candidate,held_verify|{
                    let row=candidate.first_row_scope()?;
                    ensure!(row.storage_id==storage_id&&row.proposal_id==selection.proposal_id&&
                        row.sealed_manifest_digest==manifest.digest&&row.logical_digest==source_digest,"V4 candidate differs from actual pending/manifest");
                    let scope=ScopeV4{row,selected_pending_digest:pending.digest.clone(),source_file_id:source_id.clone(),
                        storage_dir_id:security::identity(&group,true)?};
                    let committed=self.attach_first(key,route.clone(),revision,candidate,scope.clone(),||{
                        scope_check()?;pending.check(&journal_lease)?;manifest.check(&journal_lease)?;
                        group_lease.verify()?;p5_lease.verify()?;held_verify()
                    },fault)?;
                    if committed==FirstCommitV4::CommittedPhysicalHead{
                        scope_check()?;held_verify()?;
                        let(head,wire)=Blob::open(gen(&self.path.join(DIRS[1]),1),&self.catalog,META_CAP)?;
                        ensure!(key.open::<StreamingCatalogWireV4>(CATALOG_DOMAIN,"1",&wire)?==*candidate,"V4 exact committed catalog readback");
                        let baseline=SelectedBaselineV4{version:4,row:scope.row.clone(),pending_digest:pending.digest.clone(),
                            pending_file_id:pending.id.clone(),manifest_file_id:manifest.id.clone(),catalog_digest:head.digest.clone(),
                            catalog_file_id:head.id.clone(),journal_id:selection.journal_id.clone(),owner_id:self.root_id.clone(),
                            requires_current_requalification:true};
                        let mut baseline_file=Blob::create(journal_root.join("baseline.v4"),&journal_lease,
                            &key.seal(BASELINE_DOMAIN,&selection.proposal_id,&baseline)?)?;
                        ensure!(key.open::<SelectedBaselineV4>(BASELINE_DOMAIN,&selection.proposal_id,&baseline_file.read(&journal_lease)?)?==baseline,
                            "V4 baseline exact authenticated readback");
                        scope_check()?;head.check(&self.catalog)?;pending.check(&journal_lease)?;manifest.check(&journal_lease)?;
                        baseline_file.check(&journal_lease)?;held_verify()?;
                    }
                    Ok(committed)
                })?;
            scope_check()?;pending.check(&journal_lease)?;manifest.check(&journal_lease)?;Ok(value)
        })();
        Ok(result.unwrap_or(FirstCommitV4::UncertainAfterAttempt))
    }
    // Current authenticated cold observation, no source leaf or original
    // scratch readback is needed. Existing committed baseline is mandatory;
    // an uncertain or after-CAS-before-baseline attempt remains HOLD.
    fn cold_read_selected_first(&self,key:&CatalogKey,route:StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        journal_root:&Path,output:&Path,expected_workspace_id:&str,content_key:Option<&ContentKeyMaterial<'_>>,
        codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>)->Result<()>{
        v4_cold_output_budget(output)?;
        let parent=output.parent().context("V4 cold output parent")?;
        ensure!(parent.canonicalize()?==parent&&!parent.starts_with(&self.path)&&!self.path.starts_with(parent)&&
            !parent.starts_with(journal_root)&&!journal_root.starts_with(parent),"V4 cold root overlap or noncanonical");
        let out_lease=RootLease::open(parent)?;
        self.with_committed_context(key,&route,revision,logical_path,logical_id,journal_root,expected_workspace_id,content_key,
            ||{current()?;out_lease.verify()},|row,selection,_,group,sealed,_,verify|{
                with_cold_verified_read(group,&route,&self.binding,&self.repo_id,row,&selection.transform,sealed,codec,output,content_key,
                    |_,held_verify|{verify()?;held_verify()?;out_lease.verify()})
            })
    }
    fn with_committed_context<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        journal_root:&Path,expected_workspace_id:&str,content_key:Option<&ContentKeyMaterial<'_>>,
        current:impl Fn()->Result<()>,use_context:impl FnOnce(&FirstRowV4,&SelectedPendingV4,&SelectedBaselineV4,&Path,&[u8],&str,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        self.guard()?;current()?;
        ensure!(key.binding==self.binding&&key.repo_id==self.repo_id&&self.authority.object(&self.binding,logical_id,logical_path),
            "V4 current owner/selection denied");
        ensure!(journal_root.canonicalize()?==journal_root&&!journal_root.starts_with(&self.path)&&!self.path.starts_with(journal_root),
            "V4 current journal scope");
        let journal_lease=RootLease::open(journal_root)?;
        exact_names(journal_root,&["selected.pending","manifest.v4","baseline.v4","p5"])?;
        let (head,head_wire)=Blob::open(gen(&self.path.join(DIRS[1]),1),&self.catalog,META_CAP)?;
        let candidate:StreamingCatalogWireV4=key.open(CATALOG_DOMAIN,"1",&head_wire)?;
        let body=candidate.canonical_wire()?;
        let shape=StreamingCatalogWireV4::parse_wire_shape(&body,(*route).clone(),&self.binding,&self.repo_id,revision,1)?;
        let row=shape.first_row_scope()?;ensure!(row.path==logical_path&&row.logical_id==logical_id,"V4 cold selected row differs");
        let (pending,pending_wire)=Blob::open(journal_root.join("selected.pending"),&journal_lease,META_CAP)?;
        let selection:SelectedPendingV4=key.open(SELECTED_DOMAIN,&row.proposal_id,&pending_wire)?;
        ensure!(selection.version==4&&selection.binding==self.binding&&selection.repo_id==self.repo_id&&selection.revision==revision&&
            selection.logical_path==row.path&&selection.logical_id==row.logical_id&&selection.proposal_id==row.proposal_id&&
            selection.storage_id==row.storage_id&&selection.source_bytes==row.logical_bytes&&selection.source_digest==row.logical_digest&&
            selection.workspace_id==expected_workspace_id&&selection.journal_id==security::identity(journal_root,true)?&&selection.repository_id==self.root_id&&selection.writer_id==self.lock_id&&
            &selection.route==route&&selection.content_key_tag==content_key.map(|k|k.key_tag().to_owned()),"V4 cold pending association");
        let (manifest,sealed)=Blob::open(journal_root.join("manifest.v4"),&journal_lease,META_CAP)?;
        ensure!(manifest.digest==row.sealed_manifest_digest,"V4 cold manifest digest");
        let (baseline,baseline_wire)=Blob::open(journal_root.join("baseline.v4"),&journal_lease,META_CAP)?;
        let prior:SelectedBaselineV4=key.open(BASELINE_DOMAIN,&row.proposal_id,&baseline_wire)?;
        ensure!(prior==SelectedBaselineV4{version:4,row:row.clone(),pending_digest:pending.digest.clone(),
            pending_file_id:pending.id.clone(),manifest_file_id:manifest.id.clone(),catalog_digest:head.digest.clone(),
            catalog_file_id:head.id.clone(),journal_id:selection.journal_id.clone(),owner_id:self.root_id.clone(),
            requires_current_requalification:true},"V4 cold baseline association");
        let group=self.path.join(DIRS[0]).join(&row.storage_id);let group_lease=RootLease::open(&group)?;
        let scope=ScopeV4{row:row.clone(),selected_pending_digest:pending.digest.clone(),source_file_id:selection.source_id.clone(),
            storage_dir_id:security::identity(&group,true)?};
        let fence=||->Result<()>{self.guard()?;current()?;journal_lease.verify()?;group_lease.verify()?;
            pending.check(&journal_lease)?;manifest.check(&journal_lease)?;baseline.check(&journal_lease)?;
            exact_names(journal_root,&["selected.pending","manifest.v4","baseline.v4","p5"])?;Ok(())};
        // Reconcile must open its own exact held head; release our exclusive
        // historical head only after exact baseline linkage, then recheck inside
        // the writer lease and repeat after the independent cold read.
        head.check(&self.catalog)?;drop(head);
        let verify=||->Result<()>{fence()?;ensure!(self.reconcile(key,(*route).clone(),revision,&scope,&fence)==FirstCommitV4::CommittedPhysicalHead,
            "V4 committed head unavailable or changed");Ok(())};
        verify()?;let result=use_context(&row,&selection,&prior,&group,&sealed,&baseline.digest,&verify)?;verify()?;Ok(result)
    }
    // Detached future native bridge: use exact current source, not only the
    // historical baseline or a cold reconstruction. No writes or registration.
    fn with_current_selected_layout<T>(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        workspace:&Path,workspace_id:&str,journal_root:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,
        codec:&LargeChunkManifestCodecV4,current:impl Fn()->Result<()>,
        use_proof:impl FnOnce(&CurrentV4LayoutProof<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        ensure!(opaque(profile_digest)&&workspace.canonicalize()?==workspace&&security::identity(workspace,true)?==workspace_id,
            "V4 layout current profile scope");
        let workspace_lease=RootLease::open(workspace)?;
        self.with_committed_context(key,route,revision,logical_path,logical_id,journal_root,workspace_id,content_key,current,
            |row,selection,prior,group,sealed,baseline_digest,verify|{
                let source=workspace.join(logical_path);v4_resident_metadata(&security::ordinary(&source,false)?)?;
                ensure!(source.canonicalize()?==source,"V4 layout selected source canonical");
                let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
                let mut file=source_guard.open_reader()?;
                let check_source=|f:&File|->Result<()>{source_guard.verify_unchanged()?;
                    workspace_lease.verify()?;verify()?;security::private_file_locked(f)?;security::locked_path_matches(f,&source)?;
                    v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=f.metadata()?;v4_resident_metadata(&meta)?;
                    ensure!(security::identity(workspace,true)?==workspace_id&&security::locked_id(f)?==selection.source_id&&
                        meta.len()==row.logical_bytes,"V4 layout current source differs");Ok(())
                };
                check_source(&file)?;
                let mut hash=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut left=row.logical_bytes;
                while left>0{let n=left.min(buf.len() as u64) as usize;file.read_exact(&mut buf[..n])?;hash.update(&buf[..n]);left-=n as u64;}
                ensure!(file.read(&mut [0])?==0&&hash.finalize().to_hex().as_str()==row.logical_digest,"V4 layout current source digest/EOF differs");
                check_source(&file)?;
                with_current_manifest_proof(group,route,&self.binding,&self.repo_id,row,&selection.transform,sealed,codec,
                    |manifest,held_verify|{
                        let(data_parts,actual_split)=match manifest.data_group.outcome{
                            WireSplitOutcome::Split{data_parts}=>{ensure!(data_parts>=2&&manifest.data_group.wire_bytes>0,
                                "V4 primary split evidence differs");(data_parts,true)},
                            WireSplitOutcome::PassThrough|WireSplitOutcome::OnePartWrapper=>(1,false)
                        };
                        let proof=CurrentV4LayoutProof{row,manifest,source_file_id:&selection.source_id,workspace_file_id:workspace_id,
                            repository_file_id:&self.root_id,profile_digest,baseline_digest,catalog_seal_digest:&prior.catalog_digest,
                            pending_digest:&prior.pending_digest,data_parts,data_wire_bytes:manifest.data_group.wire_bytes,actual_split,
                            catalog_generation:1,previous_catalog_seal_digest:None,previous_baseline_digest:None};
                        let qualify=||->Result<()>{check_source(&file)?;held_verify()};
                        qualify()?;let result=use_proof(&proof,&qualify)?;qualify()?;Ok(result)
                    })
            })
    }
    fn inspect_watch_head(&self,key:&CatalogKey,route:&StreamingRouteV4,revision:u64,logical_path:&str,logical_id:&str,
        workspace_id:&str,journal_root:&Path,scratch_root:&Path,profile_digest:&str,content_key:Option<&ContentKeyMaterial<'_>>,
        current:impl Fn()->Result<()>)->Result<WatchHead>{
        self.guard()?;current()?;
        ensure!(key.binding==self.binding&&key.repo_id==self.repo_id&&opaque(profile_digest)&&
            self.authority.object(&self.binding,logical_id,logical_path),"V4 watch current selected owner denied");
        let cat=self.path.join(DIRS[1]);let logical=self.path.join(DIRS[0]);let proposals=self.path.join(DIRS[2]);
        if exact_names(&cat,&[]).is_ok(){
            // No first/next pending and no orphan group, stage, or prior
            // output may be interpreted as an available fresh generation.
            let journal_lease=RootLease::open(journal_root)?;let scratch_lease=RootLease::open(scratch_root)?;
            exact_names(&logical,&[])?;exact_names(&proposals,&[])?;exact_names(journal_root,&[])?;exact_names(scratch_root,&[])?;
            journal_lease.verify()?;scratch_lease.verify()?;self.guard()?;current()?;
            return Ok(WatchHead{generation:0,source_id:None,logical_bytes:0,logical_digest:None})
        }
        if exact_names(&cat,&["generation-00000000000000000001"]).is_ok(){
            return self.with_committed_context(key,route,revision,logical_path,logical_id,journal_root,workspace_id,content_key,current,
                |row,selected,_,_,_,_,verify|{
                    verify()?;Ok(WatchHead{generation:1,source_id:Some(selected.source_id.clone()),
                        logical_bytes:row.logical_bytes,logical_digest:Some(row.logical_digest.clone())})
                })
        }
        if exact_names(&cat,&["generation-00000000000000000001","generation-00000000000000000002"]).is_ok(){
            return self.inspect_second_watch_head(key,route,revision,logical_path,logical_id,workspace_id,journal_root,
                profile_digest,content_key,current)
        }
        anyhow::bail!("V4 watch committed generation unknown; do not replay")
    }
    // Low-level exact metadata CAS. Real caller above retains the current
    // pending, source and P5 membership during every fence.
    fn attach_first(&self, key: &CatalogKey, route: StreamingRouteV4, revision: u64,
        candidate: &StreamingCatalogWireV4, scope: ScopeV4, fence: impl Fn() -> Result<()>, fault: u8) -> Result<FirstCommitV4> {
        ensure!(fault == 0 || (cfg!(test) && fault <= 2), "V4 synthetic fault only");
        ensure!(key.binding == self.binding && key.repo_id == self.repo_id, "V4 wrong catalog key");
        let wire = candidate.canonical_wire()?;
        let shape = StreamingCatalogWireV4::parse_wire_shape(&wire,route,&self.binding,&self.repo_id,revision,1)?;
        ensure!(shape.first_row_scope()? == scope.row, "V4 selected candidate mismatch");
        // seal serializes the typed body directly; its existing body/envelope
        // caps govern, not the wider standalone V4 JSON shape limit.
        ensure!(wire.len() <= CATALOG_MAX/5, "V4 first catalog envelope body bound");
        let sealed = key.seal(CATALOG_DOMAIN,"1",&shape)?;
        let storage = RootLease::open(&self.path.join(DIRS[0]).join(&scope.row.storage_id))?;
        self.scoped(&scope,&storage,&fence)?;
        exact_names(&self.path.join(DIRS[1]),&[])?; exact_names(&self.path.join(DIRS[2]),&[])?;
        let proposal = scope.row.proposal_id.clone();
        let stage_name = format!(".staging-v4-{}",proposal);
        let intent_name = format!("{}.v4-intent",proposal);
        let attempt_name = format!("{}.v4-attempt",proposal);
        let mut stage = Blob::create(self.path.join(DIRS[1]).join(&stage_name),&self.catalog,&sealed)?;
        let intent = IntentV4 {version:4,binding:self.binding.clone(),repo_id:self.repo_id.clone(),expected:0,next:1,scope,
            root_id:self.root_id.clone(),marker_id:self.marker.id.clone(),lock_id:self.lock_id.clone(),
            catalog_dir_id:self.dirs[1].clone(),journal_dir_id:self.dirs[2].clone(),generation_file_id:stage.id.clone(),
            seal_digest:stage.digest.clone(),seal_bytes:stage.bytes};
        let mut held_intent = Blob::create(self.path.join(DIRS[2]).join(&intent_name),&self.journal,
            &key.seal(INTENT_DOMAIN,&proposal,&intent)?)?;
        self.scoped(&intent.scope,&storage,&fence)?;
        exact_names(&self.path.join(DIRS[1]),&[&stage_name])?; exact_names(&self.path.join(DIRS[2]),&[&intent_name])?;
        ensure!(key.open::<IntentV4>(INTENT_DOMAIN,&proposal,&held_intent.read(&self.journal)?)? == intent,
            "V4 retained intent mismatch");
        let attempt = AttemptV4 {version:4,proposal:proposal.clone(),intent_file_id:held_intent.id.clone(),intent_digest:held_intent.digest.clone()};
        // An attempt create failure can leave partial durable data. From the
        // instant it is attempted, never return an ordinary retryable error.
        let after = (|| -> Result<()> {
            let mut held_attempt = Blob::create(self.path.join(DIRS[2]).join(&attempt_name),&self.journal,
                &key.seal(ATTEMPT_DOMAIN,&proposal,&attempt)?)?;
            self.scoped(&intent.scope,&storage,&fence)?;
            ensure!(key.open::<AttemptV4>(ATTEMPT_DOMAIN,&proposal,&held_attempt.read(&self.journal)?)? == attempt,"V4 attempt mismatch");
            held_intent.check(&self.journal)?; stage.check(&self.catalog)?;
            exact_names(&self.path.join(DIRS[1]),&[&stage_name])?; exact_names(&self.path.join(DIRS[2]),&[&intent_name,&attempt_name])?;
            ensure!(fault != 1,"fixture stopped after attempt");
            let dest=gen(&self.path.join(DIRS[1]),1); absent(&dest)?;
            security::rename_locked(&stage.file,&dest)?; stage.path=dest;
            ensure!(fault != 2,"fixture lost result after rename");
            self.scoped(&intent.scope,&storage,&fence)?;
            ensure!(key.open::<StreamingCatalogWireV4>(CATALOG_DOMAIN,"1",&stage.read(&self.catalog)?)? == shape,"V4 committed head differs");
            exact_names(&self.path.join(DIRS[1]),&["generation-00000000000000000001"])?;
            held_attempt.check(&self.journal)?; held_intent.check(&self.journal)?;
            exact_names(&self.path.join(DIRS[2]),&[&intent_name,&attempt_name])?; self.scoped(&intent.scope,&storage,&fence)?; Ok(())
        })();
        Ok(if after.is_ok(){FirstCommitV4::CommittedPhysicalHead}else{FirstCommitV4::UncertainAfterAttempt})
    }
    fn reconcile(&self,key:&CatalogKey,route:StreamingRouteV4,revision:u64,scope:&ScopeV4,fence:impl Fn()->Result<()>) -> FirstCommitV4 {
        let result=(||->Result<FirstCommitV4>{
            ensure!(key.binding==self.binding && key.repo_id==self.repo_id && opaque(&scope.row.storage_id) && opaque(&scope.row.proposal_id) && scope.row.selection_revision==revision,"V4 wrong key/scope");
            let storage=RootLease::open(&self.path.join(DIRS[0]).join(&scope.row.storage_id))?;
            self.scoped(scope,&storage,&fence)?;
            let cat=self.path.join(DIRS[1]);let journal=self.path.join(DIRS[2]);
            if exact_names(&cat,&[]).is_ok() && exact_names(&journal,&[]).is_ok(){return Ok(FirstCommitV4::NoConfirmedAttempt)}
            let proposal=&scope.row.proposal_id; let intent_name=format!("{}.v4-intent",proposal);let attempt_name=format!("{}.v4-attempt",proposal);
            // A stopped/partial attempt, missing head, or any unknown census is
            // uncertain. Reconcile never writes, removes or attempts rename.
            exact_names(&cat,&["generation-00000000000000000001"])?;exact_names(&journal,&[&intent_name,&attempt_name])?;
            let (held_intent,iw)=Blob::open(journal.join(&intent_name),&self.journal,META_CAP)?;
            let (held_attempt,aw)=Blob::open(journal.join(&attempt_name),&self.journal,META_CAP)?;
            let (head,hw)=Blob::open(gen(&cat,1),&self.catalog,META_CAP)?;
            let intent:IntentV4=key.open(INTENT_DOMAIN,proposal,&iw)?;
            let attempt:AttemptV4=key.open(ATTEMPT_DOMAIN,proposal,&aw)?;
            ensure!(intent==(IntentV4{version:4,binding:self.binding.clone(),repo_id:self.repo_id.clone(),expected:0,next:1,
                scope:scope.clone(),root_id:self.root_id.clone(),marker_id:self.marker.id.clone(),lock_id:self.lock_id.clone(),
                catalog_dir_id:self.dirs[1].clone(),journal_dir_id:self.dirs[2].clone(),generation_file_id:head.id.clone(),
                seal_digest:head.digest.clone(),seal_bytes:head.bytes}) && attempt==(AttemptV4{version:4,proposal:proposal.clone(),
                intent_file_id:held_intent.id.clone(),intent_digest:held_intent.digest.clone()}),"V4 retained transaction association");
            let shape:StreamingCatalogWireV4=key.open(CATALOG_DOMAIN,"1",&hw)?;
            let body=shape.canonical_wire()?;ensure!(body.len()<=CATALOG_MAX/5,"V4 first body bound");
            let valid=StreamingCatalogWireV4::parse_wire_shape(&body,route,&self.binding,&self.repo_id,revision,1)?;
            ensure!(valid.first_row_scope()?==scope.row,"V4 first row changed");
            self.scoped(scope,&storage,&fence)?; head.check(&self.catalog)?;held_intent.check(&self.journal)?;held_attempt.check(&self.journal)?;
            exact_names(&cat,&["generation-00000000000000000001"])?;exact_names(&journal,&[&intent_name,&attempt_name])?;
            Ok(FirstCommitV4::CommittedPhysicalHead)
        })(); result.unwrap_or(FirstCommitV4::UncertainAfterAttempt)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Grant { root: PathBuf, binding: Binding, repo: String }
    impl Authority for Grant {
        fn root(&self,b:&Binding,r:&str,p:&Path)->bool{b==&self.binding && r==self.repo && p==self.root}
        fn local_atomic(&self,p:&Path)->bool{p==self.root}
        fn create_repository_root(&self,p:&Path)->Result<()>{ensure!(p==self.root,"fixture root");security::create_private(p)}
        fn catalog(&self,b:&Binding)->bool{b==&self.binding}
        fn object(&self,b:&Binding,id:&str,path:&str)->bool{b==&self.binding && id=="b".repeat(64) && path=="sample.bin"}
    }
    fn fixture(fault:u8)->Result<()> {
        use std::cell::Cell;
        let base=std::env::temp_dir().canonicalize()?;
        let owned=base.join(format!("v4c-{}",&uuid::Uuid::new_v4().simple().to_string()[..12]));
        security::create_private(&owned)?; let owner=RootLease::open(&owned)?;
        let (candidate,route,binding,repo)=cloudsync_formats::managed_streaming_catalog_v4_model::fixture_first_wire_v4();
        let root=owned.join("r"); let grant=Grant{root:root.clone(),binding:binding.clone(),repo:repo.clone()};
        let params=PublicParameters::generate(1)?; let key=CatalogKey::new("synthetic-v4-metadata-key",&params,&binding,&repo)?;
        let store=FirstStore::initialize(&root,binding.clone(),&repo,&grant,&route,1)?;
        assert!(LocalManagedRepository::open(&root,binding.clone(),&repo,&grant).is_err());
        assert!(FirstStore::open(&root,binding.clone(),&repo,&grant,&route,1).is_err()); // held exclusive writer
        let row=candidate.first_row_scope()?; let group=root.join("logical").join(&row.storage_id);
        security::create_private(&group)?;
        let scope=ScopeV4{row,selected_pending_digest:"3".repeat(64),source_file_id:"fixture-only-not-P5-authority".into(),
            storage_dir_id:security::identity(&group,true)?};
        let current=Cell::new(true); let fence=||{ensure!(current.get(),"synthetic current scope drift");Ok(())};
        assert_eq!(store.reconcile(&key,route.clone(),1,&scope,&fence),FirstCommitV4::NoConfirmedAttempt);
        current.set(false); assert!(store.attach_first(&key,route.clone(),1,&candidate,scope.clone(),&fence,0).is_err());
        exact_names(&root.join("catalog-generations"),&[])?; exact_names(&root.join("proposals"),&[])?; current.set(true);
        let actual=store.attach_first(&key,route.clone(),1,&candidate,scope.clone(),&fence,fault)?;
        assert_eq!(actual,if fault==0{FirstCommitV4::CommittedPhysicalHead}else{FirstCommitV4::UncertainAfterAttempt});
        let cat=root.join("catalog-generations");let journal=root.join("proposals");
        let before=fs::read_dir(&cat)?.count();let prior=fs::read_dir(&journal)?.count();
        assert!(store.attach_first(&key,route.clone(),1,&candidate,scope.clone(),&fence,0).is_err());
        assert_eq!(fs::read_dir(&cat)?.count(),before);assert_eq!(fs::read_dir(&journal)?.count(),prior);
        drop(store); assert!(LocalManagedRepository::open(&root,binding.clone(),&repo,&grant).is_err());
        let reopened=FirstStore::open(&root,binding,&repo,&grant,&route,1)?;
        assert_eq!(reopened.reconcile(&key,route.clone(),1,&scope,&fence),
            if fault==1{FirstCommitV4::UncertainAfterAttempt}else{FirstCommitV4::CommittedPhysicalHead});
        let mut wrong=scope.clone(); wrong.selected_pending_digest="4".repeat(64);
        assert_eq!(reopened.reconcile(&key,route.clone(),1,&wrong,&fence),FirstCommitV4::UncertainAfterAttempt);
        current.set(false);
        assert_eq!(reopened.reconcile(&key,route,1,&scope,&fence),FirstCommitV4::UncertainAfterAttempt);
        assert_eq!(fs::read_dir(&cat)?.count(),before);assert_eq!(fs::read_dir(&journal)?.count(),prior);
        owner.verify()?; Ok(())
    }
    fn actual_split_fixture(compressible:bool,fault:u8)->Result<()>{
        use cloudsync_formats::large_file_streaming_chunk::{CombinedTransformSpec,ContentKeyMaterial,LargeChunkManifestCodecV4};
        use wps365_sdk::transform::{CompressModeV2,RcloneCrypt};
        let base=std::env::temp_dir().canonicalize()?;
        let owned=base.join(format!("v4a-{}",&uuid::Uuid::new_v4().simple().to_string()[..12]));
        security::create_private(&owned)?;let owner=RootLease::open(&owned)?;
        let (_,route,binding,repo)=cloudsync_formats::managed_streaming_catalog_v4_model::fixture_first_wire_v4();
        let root=owned.join("r");let workspace=owned.join("w");let journal=owned.join("j");let scratch=owned.join("s");
        for path in [&workspace,&journal,&scratch]{security::create_private(path)?;}
        let workspace=workspace.canonicalize()?;let journal=journal.canonicalize()?;let scratch=scratch.canonicalize()?;
        let logical_id="b".repeat(64);let source=workspace.join("sample.bin");
        let mut body=vec![0u8;8*1024*1024+17];
        if !compressible{
            // Roughly 25% compressible, rest deterministic pseudo-random.
            let mut random=blake3::Hasher::new();random.update(b"owned-v4-actual-synthetic");let mut xof=random.finalize_xof();
            xof.fill(&mut body[2*1024*1024..]);
        }
        let mut source_file=security::open_move_locked(&source,true)?;
        source_file.write_all(&body)?;source_file.sync_all()?;drop(source_file);
        let grant=Grant{root:root.clone(),binding:binding.clone(),repo:repo.clone()};
        let params=PublicParameters::generate(1)?;let key=CatalogKey::new("synthetic-v4-actual-key",&params,&binding,&repo)?;
        let codec=LargeChunkManifestCodecV4::new("synthetic-v4-actual-key",&params,&binding,&repo)?;
        let crypt=RcloneCrypt::new_with_internal_digest_key("synthetic-v4-pw",Some("synthetic-v4-salt"))?;
        let content=ContentKeyMaterial::new(1,&crypt)?;
        let transform=CombinedTransformSpec::combined(CompressModeV2::Gzip,6,true,Some(1));
        let store=FirstStore::initialize(&root,binding.clone(),&repo,&grant,&route,1)?;
        let current=||Ok(());
        let actual=store.export_attach_selected_first(&key,route.clone(),1,&workspace,"sample.bin",&logical_id,
            &journal,&scratch,transform.clone(),Some(&content),&codec,current,fault)?;
        assert_eq!(actual,if fault==0{FirstCommitV4::CommittedPhysicalHead}else{FirstCommitV4::UncertainAfterAttempt});
        assert!(!scratch.join("readback.bin").exists(),"candidate verification must not write a logical scratch copy");
        let manifest=codec.open(&fs::read(journal.join("manifest.v4"))?,LargeScaleLimits::standard_large())?;
        use cloudsync_formats::large_file_streaming_chunk::WireSplitOutcome;
        assert_eq!(manifest.logical_blake3,hash(&body));
        if compressible{assert!(matches!(manifest.data_group.outcome,WireSplitOutcome::PassThrough|WireSplitOutcome::OnePartWrapper));}
        else{assert!(matches!(manifest.data_group.outcome,WireSplitOutcome::Split{data_parts} if data_parts>=2));}
        let names=|path:&Path|->Result<usize>{Ok(fs::read_dir(path)?.count())};
        let before=(names(&root.join(DIRS[0]))?,names(&root.join(DIRS[1]))?,names(&root.join(DIRS[2]))?,names(&journal)?);
        assert!(store.export_attach_selected_first(&key,route.clone(),1,&workspace,"sample.bin",&logical_id,
            &journal,&scratch,transform,Some(&content),&codec,current,0).is_err());
        assert_eq!((names(&root.join(DIRS[0]))?,names(&root.join(DIRS[1]))?,names(&root.join(DIRS[2]))?,names(&journal)?),before);
        drop(store);let reopened=FirstStore::open(&root,binding,&repo,&grant,&route,1)?;
        let cold=owned.join("c");security::create_private(&cold)?;let cold=cold.canonicalize()?;
        let out=cold.join("cold.bin");
        if fault==0{
            let workspace_id=security::identity(&workspace,true)?;
            reopened.with_current_selected_layout(&key,&route,1,"sample.bin",&logical_id,&workspace,&workspace_id,&journal,
                &"d".repeat(64),Some(&content),&codec,current,|proof,verify|{
                    verify()?;assert_eq!(proof.actual_split(),!compressible);
                    assert_eq!(proof.row().logical_digest,hash(&body));assert!(proof.data_parts()>=1);
                    assert_eq!(proof.actual_split(),proof.data_parts()>=2);verify()
                })?;
            // Delete only this fixture's original selected file after successful
            // commit; independent cold read can no longer use source bytes.
            fs::remove_file(&source)?;
            assert!(reopened.with_current_selected_layout(&key,&route,1,"sample.bin",&logical_id,&workspace,
                &workspace_id,&journal,&"d".repeat(64),Some(&content),&codec,current,|_,_|Ok(())).is_err());
            reopened.cold_read_selected_first(&key,route.clone(),1,"sample.bin",&logical_id,&journal,&out,&security::identity(&workspace,true)?,Some(&content),&codec,current)?;
            assert_eq!(fs::read(&out)?,body);
            assert!(reopened.cold_read_selected_first(&key,route,1,"sample.bin",&logical_id,&journal,&out,&security::identity(&workspace,true)?,Some(&content),&codec,current).is_err());
        }else{
            assert!(reopened.cold_read_selected_first(&key,route,1,"sample.bin",&logical_id,&journal,&out,&security::identity(&workspace,true)?,Some(&content),&codec,current).is_err());
            assert!(absent(&out).is_ok());
        }
        owner.verify()?;Ok(())
    }
    #[test]
    fn streaming_v4_projected_path_budget_covers_transforms_and_stage_boundaries()->Result<()>{
        let short=PathBuf::from(r"C:\v");let leaf="z.bin";
        let projections=first_path_projections(&short,&short,&short,&short,leaf);
        assert!(projections.iter().any(|p|p.ends_with("z.bin.AAAAAAAAAAA.zst.bin.rclone_chunk.999")));
        assert!(projections.iter().any(|p|p.ends_with("z.bin.json.bin.rclone_chunk.999")));
        assert!(projections.iter().any(|p|p.ends_with("sidecar-part-00060.receipt.json")));
        assert!(projections.iter().any(|p|p.ends_with(".cs-p5-unclaimed-4294967295-aaaaaaaaaaaaaaaa")));
        // Independently vary each root. Last admitted extent must be exactly
        // 240 UTF-16 units, and one additional unit rejects before creation.
        for which in 0..4{
            let base_len=path_units(&short);
            let roots=[&short,&short,&short,&short];
            // Ensure the independently grown root dominates every other
            // short-root projection even when it is the source leaf only.
            let grown=PathBuf::from(format!(r"C:\{}","x".repeat(180)));
            let mut expanded=roots;expanded[which]=&grown;
            let max=first_path_projections(expanded[0],expanded[1],expanded[2],expanded[3],leaf)
                .iter().map(|p|path_units(p)).max().context("projection")?;
            let overhead=max.checked_sub(path_units(&grown)).context("root projection overhead")?;
            let exact_len=V4_PATH_BUDGET.checked_sub(overhead).context("boundary root")?;
            assert!(exact_len>=base_len);
            let exact=PathBuf::from(format!(r"C:\{}","x".repeat(exact_len-3)));
            let mut actual=roots;actual[which]=&exact;
            assert_eq!(first_path_projections(actual[0],actual[1],actual[2],actual[3],leaf).iter().map(|p|path_units(p)).max(),Some(V4_PATH_BUDGET));
            v4_first_path_budget(actual[0],actual[1],actual[2],actual[3],leaf)?;
            let too_long=PathBuf::from(format!(r"C:\{}","x".repeat(exact_len-2)));actual[which]=&too_long;
            assert!(v4_first_path_budget(actual[0],actual[1],actual[2],actual[3],leaf).is_err());
        }
        let wide=PathBuf::from(format!(r"C:\{}{}","x".repeat(235),"😀"));assert_eq!(path_units(&wide),240);
        v4_path_budget(&wide)?;assert!(v4_path_budget(&wide.join("x")).is_err());
        let cold_parent=PathBuf::from(format!(r"C:\{}","x".repeat(200)));
        let temporary=cold_temporary_projection(&cold_parent);
        let n=path_units(&temporary)-path_units(&cold_parent);
        let exact=PathBuf::from(format!(r"C:\{}","x".repeat(V4_PATH_BUDGET-n-3)));
        v4_cold_output_budget(&exact.join("a.bin"))?;
        let beyond=PathBuf::from(format!(r"C:\{}","x".repeat(V4_PATH_BUDGET-n-2)));
        assert!(v4_cold_output_budget(&beyond.join("a.bin")).is_err());Ok(())
    }
    #[test] fn streaming_v4_actual_combined_split_catalog_first()->Result<()>{actual_split_fixture(false,0)}
    #[test] fn streaming_v4_actual_compressed_below_wire_threshold()->Result<()>{actual_split_fixture(true,0)}
    #[test] fn streaming_v4_actual_interrupted_attach_no_replay()->Result<()>{actual_split_fixture(false,1)}
    #[test] fn streaming_v4_first_metadata_cas_commits_once() -> Result<()> {fixture(0)}
    #[test] fn streaming_v4_first_metadata_cas_stopped_is_sticky() -> Result<()> {fixture(1)}
    #[test] fn streaming_v4_first_metadata_cas_lost_response_readonly_reconcile() -> Result<()> {fixture(2)}
}
