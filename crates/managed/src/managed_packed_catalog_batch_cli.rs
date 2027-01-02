//! Separate explicit fresh one-folder Data Pack batch, never ordinary SyncOnce.
//! Manual two-root-leaf profile and receipt remain unchanged. Each actual pack
//! must contain at least two same-class selected records; singleton groups are
//! reported as uncommitted and never silently uploaded as ordinary Raw data.
#[path = "managed_packed_catalog_next_cli.rs"]
pub(crate) mod next_cli;
use super::*;
const BATCH_DOMAIN: &str = "packed-data-explicit-folder-batch-v1";
const MAX_BATCH_LOGICAL: u64 = 64 * 1024 * 1024;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct BatchProfile {
    schema: u32,
    public: Public,
    public_file_id: String,
    state_id: String,
    state_lock_id: String,
    workspace_id: String,
    folder_id: String,
    repository_id: String,
    workspace: PathBuf,
    state: PathBuf,
    repository: PathBuf,
    folder: String,
    selected: Vec<(String, String)>,
    format: Format,
    encrypted: bool,
    target_bytes: usize,
}
fn exact_paths(folder: &str, leaves: &[String]) -> Result<Vec<String>> {
    ensure!(
        valid_leaf(folder)
            && (2..=32).contains(&leaves.len())
            && leaves.iter().all(|s| valid_leaf(s)),
        "packed batch needs one root folder and 2–32 exact leaves"
    );
    let mut seen = BTreeSet::new();
    ensure!(
        leaves.iter().all(|s| seen.insert(s.to_ascii_lowercase())),
        "packed batch aliases"
    );
    Ok(leaves.iter().map(|s| format!("{folder}/{s}")).collect())
}
fn target_ok(n: usize) -> bool {
    PackBuilder::supports_target(Domain::Data, n)
}
fn valid_batch_path(path: &str) -> bool {
    let mut p = path.split('/');
    p.next().is_some_and(valid_leaf) && p.next().is_some_and(valid_leaf) && p.next().is_none()
}
struct BatchAuthority {
    family:Option<Arc<ManagedFamilyLease>>,
    workspace: PathBuf,
    state: PathBuf,
    repository: PathBuf,
    folder: String,
    folder_id: String,
    binding: Binding,
    repo: String,
    selected: Vec<(String, String)>,
    leases: Vec<RootLease>,
    lock: File,
    lock_id: String,
    pin: RefCell<Option<StatePin>>,
}
impl BatchAuthority {
    fn new(
        w: PathBuf,
        s: PathBuf,
        r: PathBuf,
        folder: String,
        pubkey: &Public,
        selected: Vec<(String, String)>,
        lock: File,
        lock_id: String,
    ) -> Result<Self> {
        ensure!(cfg!(test),"registered CloudSync family route required");
        Self::new_with_family(None,w,s,r,folder,pubkey,selected,lock,lock_id)
    }
    fn new_with_family(
        family:Option<Arc<ManagedFamilyLease>>,
        w: PathBuf,
        s: PathBuf,
        r: PathBuf,
        folder: String,
        pubkey: &Public,
        selected: Vec<(String, String)>,
        lock: File,
        lock_id: String,
    ) -> Result<Self> {
        if let Some(f)=&family{f.verify_layout_scope(&w,&s,&r)?;}else{ensure!(cfg!(test),"registered CloudSync family route required");}
        ensure!(
            disjoint(&w, &s) && disjoint(&w, &r) && disjoint(&s, &r),
            "packed batch roots overlap"
        );
        let leaves = selected
            .iter()
            .map(|(p, _)| {
                p.strip_prefix(&format!("{folder}/"))
                    .map(str::to_owned)
                    .context("packed batch path outside folder")
            })
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            exact_paths(&folder, &leaves)?
                == selected.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>(),
            "packed batch scope differs"
        );
        let mut ids = BTreeSet::new();
        ensure!(
            selected.iter().all(|(_, id)| digest(id) && ids.insert(id)),
            "packed batch logical IDs invalid"
        );
        let folder_path = w.join(&folder);
        ensure!(
            folder_path.canonicalize()?.file_name() == Some(std::ffi::OsStr::new(&folder)),
            "packed batch folder spelling changed"
        );
        let leases = vec![
            RootLease::open(&w)?,
            RootLease::open(&s)?,
                RootLease::open(r.parent().context("packed batch repo parent")?)?,
            RootLease::open(&folder_path)?,
        ];
        let folder_id = security::identity(&folder_path, true)?;
        let this = Self {
            family,
            workspace: w,
            state: s,
            repository: r,
            folder,
            folder_id,
            binding: pubkey.binding.clone(),
            repo: pubkey.repo_id.clone(),
            selected,
            leases,
            lock,
            lock_id,
            pin: RefCell::new(None),
        };
        this.current()?;
        Ok(this)
    }
    fn current(&self) -> Result<()> {
        for lease in &self.leases {
            lease.verify()?;
        }
        if let Some(f)=&self.family{f.verify_layout_scope(&self.workspace,&self.state,&self.repository)?;}
        workspace_current_bound(&self.workspace,self.family.as_deref())?;
        let p = self.workspace.join(&self.folder);
        ensure!(
            security::identity(&p, true)? == self.folder_id,
            "packed batch folder identity changed"
        );
        workspace_current(&p)?;
        security::private_file_locked(&self.lock)?;
        security::locked_path_matches(&self.lock, &self.state.join(STATE_LOCK))?;
        ensure!(
            security::locked_id(&self.lock)? == self.lock_id,
            "packed batch state lock changed"
        );
        if let Some(pin) = self.pin.borrow().as_ref() {
            ensure!(
                pinned(&self.state.join(PUBLIC))?
                    == (pin.public_id.clone(), pin.public_hash.clone())
                    && pinned(&self.state.join(SEALED))?
                        == (pin.profile_id.clone(), pin.profile_hash.clone()),
                "packed batch authenticated profile changed"
            );
        }
        Ok(())
    }
    fn pin(&self, p: &BatchProfile, pubwire: &[u8], sealed: &[u8]) -> Result<()> {
        let (public_id, public_hash) = pinned(&self.state.join(PUBLIC))?;
        let (profile_id, profile_hash) = pinned(&self.state.join(SEALED))?;
        ensure!(
            p.schema == 1
                && target_ok(p.target_bytes)
                && p.public.binding == self.binding
                && p.public.repo_id == self.repo
                && p.folder == self.folder
                && p.folder_id == self.folder_id
                && p.workspace == self.workspace
                && p.state == self.state
                && p.repository == self.repository
                && p.selected == self.selected
                && p.state_lock_id == self.lock_id
                && public_id == p.public_file_id
                && public_hash == hash(pubwire)
                && profile_hash == hash(sealed)
                && security::identity(&self.workspace, true)? == p.workspace_id
                && security::identity(&self.state, true)? == p.state_id
                && security::identity(&self.repository, true)? == p.repository_id,
            "packed batch profile physical binding differs"
        );
        *self.pin.borrow_mut() = Some(StatePin {
            public_id,
            public_hash,
            profile_id,
            profile_hash,
        });
        self.current()
    }
}
impl Authority for BatchAuthority {
    fn root(&self, b: &Binding, r: &str, p: &Path) -> bool {
        b == &self.binding && r == self.repo && p == self.repository && self.current().is_ok()
    }
    fn local_atomic(&self, p: &Path) -> bool {
        p == self.repository && self.current().is_ok()
    }
    fn all_packs(&self, b: &Binding) -> bool {
        b == &self.binding && self.current().is_ok()
    }
    fn fresh_packed_data_catalog(&self, b: &Binding, r: &str, p: &Path) -> bool {
        self.root(b, r, p)
    }
    fn object(&self, b: &Binding, id: &str, path: &str) -> bool {
        b == &self.binding
            && self.selected.iter().any(|(p, i)| p == path && i == id)
            && self.current().is_ok()
    }
}
struct BatchSource {
    path: PathBuf,
    file: ResidentSource,
    witness: SourceWitness,
}
impl BatchSource {
    fn bytes(&mut self) -> Result<Vec<u8>> {
        self.check()?;
        self.file.seek(SeekFrom::Start(0))?;
        let mut b = Vec::new();
        (&mut self.file)
            .take(self.witness.bytes + 1)
            .read_to_end(&mut b)?;
        self.check()?;
        ensure!(
            b.len() as u64 == self.witness.bytes && hash(&b) == self.witness.digest,
            "packed batch source content changed"
        );
        Ok(b)
    }
    fn check(&self) -> Result<()> {
        self.file.verify()?;
        security::locked_path_matches(&self.file, &self.path)?;
        let m = self.file.metadata()?;
        ensure!(
            resident(&m)
                && security::locked_id(&self.file)? == self.witness.physical_id
                && m.len() == self.witness.bytes,
            "packed batch held identity changed"
        );
        Ok(())
    }
}
struct BatchSources<'a> {
    a: &'a BatchAuthority,
    files: RefCell<Vec<BatchSource>>,
}
impl FreshSourceOwner for BatchSources<'_> {
    fn current_sources(&self) -> Result<Option<Vec<SourceWitness>>> {
        self.a.current()?;
        let files = self.files.borrow();
        for f in files.iter() {
            f.check()?;
        }
        Ok(Some(files.iter().map(|f| f.witness.clone()).collect()))
    }
    fn verify_source_content(&self) -> Result<Option<Vec<SourceWitness>>> {
        self.a.current()?;
        let mut files = self.files.borrow_mut();
        for f in files.iter_mut() {
            f.bytes()?;
        }
        Ok(Some(files.iter().map(|f| f.witness.clone()).collect()))
    }
}
fn open_sources(w: &Path, selected: &[(String, String)]) -> Result<Vec<BatchSource>> {
    let mut total = 0u64;
    let mut ids = BTreeSet::new();
    let mut out = Vec::new();
    for (path, logical) in selected {
        let p = w.join(path.replace('/', "\\"));
        let mut f = open_resident_source(&p)?;
        ensure!(
            p.canonicalize()?.file_name() == p.file_name(),
            "packed batch exact leaf spelling changed"
        );
        let physical_id = security::locked_id(&f)?;
        let len = f.metadata()?.len();
        total = total
            .checked_add(len)
            .context("packed batch logical overflow")?;
        ensure!(
            ids.insert(physical_id.clone())
                && len <= immutable_pack::MAX_RECORD as u64
                && total <= MAX_BATCH_LOGICAL,
            "packed batch source extent or alias"
        );
        let mut bytes = Vec::new();
        (&mut f).take(len + 1).read_to_end(&mut bytes)?;
        security::locked_path_matches(&f, &p)?;
        ensure!(
            resident(&f.metadata()?)
                && security::locked_id(&f)? == physical_id
                && bytes.len() as u64 == len,
            "packed batch source changed"
        );
        out.push(BatchSource {
            path: p,
            file: f,
            witness: SourceWitness {
                logical_id: logical.clone(),
                path: path.clone(),
                physical_id,
                bytes: len,
                digest: hash(&bytes),
            },
        });
    }
    Ok(out)
}
fn put_batch_with_master(
    state: &Path,
    workspace: &Path,
    repository: &Path,
    folder: String,
    leaves: Vec<String>,
    target: usize,
    format: Format,
    encrypted: bool,
    execute: bool,
    m: &str,
) -> Result<serde_json::Value> {
    ensure!(cfg!(test),"registered CloudSync family route required");
    put_batch_with_family(state,workspace,repository,folder,leaves,target,format,encrypted,execute,m,None)
}
fn put_batch_with_family(
    state: &Path,
    workspace: &Path,
    repository: &Path,
    folder: String,
    leaves: Vec<String>,
    target: usize,
    format: Format,
    encrypted: bool,
    execute: bool,
    m: &str,
    preflight:Option<ManagedFamilyPreflight>,
) -> Result<serde_json::Value> {
    ensure!(
        execute && target_ok(target),
        "explicit packed folder batch execute and 8/16/32MiB target required"
    );
    let paths = exact_paths(&folder, &leaves)?;
    let s = if preflight.is_some(){state.to_path_buf()}else{security::existing_dir(state)?};
    let w = security::existing_dir(workspace)?;
    let r = security::new_path(repository)?;
    ensure!(
        disjoint(&w, &s) && disjoint(&w, &r) && disjoint(&s, &r),
        "packed batch roots overlap"
    );
    let p = w.join(&folder);
    let _leases = [
        RootLease::open(&w)?,
        RootLease::open(r.parent().context("packed repo parent")?)?,
        RootLease::open(&p)?,
    ];
    workspace_current(&w)?;
    workspace_current(&p)?;
    ensure!(
        p.canonicalize()?.file_name() == Some(std::ffi::OsStr::new(&folder)),
        "packed exact folder spelling changed"
    );
    let selected = paths
        .into_iter()
        .map(|p| Ok((p, fresh_id()?)))
        .collect::<Result<Vec<_>>>()?;
    let held = open_sources(&w, &selected)?;
    let repo_id = fresh_id()?;
    let binding = Binding::new("managed-local-packed", &repo_id, &repo_id)
        .map_err(|_| anyhow::anyhow!("packed batch binding"))?;
    let public = Public {
        schema: 1,
        repo_id,
        binding,
        parameters: PublicParameters::generate(1)?,
    };
    let key = CatalogKey::new(m, &public.parameters, &public.binding, &public.repo_id)?;
    let family=match preflight{Some(preflight)=>{let f=Arc::new(preflight.open()?);ensure!(f.create_layout()?==s,"packed managed layout differs");Some(f)},None=>{ensure!(cfg!(test),"registered CloudSync family route required");None}};
    let _state_lease=RootLease::open(&s)?;let(lock,lock_id)=state_lock(&s,true)?;
    let a = BatchAuthority::new_with_family(family,w, s, r, folder, &public, selected, lock, lock_id)?;
    let sources = BatchSources {
        a: &a,
        files: RefCell::new(held),
    };
    let session = FreshPackedCatalog::initialize(
        &a.repository,
        public.binding.clone(),
        &public.repo_id,
        &a,
        &key,
        true,
    )?;
    let wire = serde_json::to_vec(&public)?;
    write_once(&a.state.join(PUBLIC), &wire)?;
    let profile = BatchProfile {
        schema: 1,
        public,
        public_file_id: security::identity(&a.state.join(PUBLIC), false)?,
        state_id: security::identity(&a.state, true)?,
        state_lock_id: a.lock_id.clone(),
        workspace_id: security::identity(&a.workspace, true)?,
        folder_id: a.folder_id.clone(),
        repository_id: security::identity(&a.repository, true)?,
        workspace: a.workspace.clone(),
        state: a.state.clone(),
        repository: a.repository.clone(),
        folder: a.folder.clone(),
        selected: a.selected.clone(),
        format,
        encrypted,
        target_bytes: target,
    };
    let sealed = key.seal(BATCH_DOMAIN, "first", &profile)?;
    write_once(&a.state.join(SEALED), &sealed)?;
    a.pin(&profile, &wire, &sealed)?;
    let codec = DataPackKeySuite::new(
        m,
        &profile.public.parameters,
        &profile.public.binding,
        profile.encrypted,
    )?;
    let b = session.base.pack_binding()?;
    let directory = hash(format!("packed-batch-directory/{}/{}", b, a.folder_id).as_bytes());
    let parent = hash(format!("packed-batch-parent/{}", b).as_bytes());
    let mut records = Vec::new();
    for f in sources.files.borrow_mut().iter_mut() {
        let bytes = f.bytes()?;
        let s = &f.witness;
        records.push(immutable_pack::prepare_scoped(
            s.logical_id.clone(),
            s.digest.clone(),
            1,
            1,
            b.clone(),
            directory.clone(),
            Placement {
                parent_id: parent.clone(),
                temperature: 1,
            },
            Domain::Data,
            format,
            encrypted,
            encrypted.then_some(1),
            &bytes,
            &codec,
        )?);
    }
    let (stages, entries) = PackBuilder::new(a.repository.join("stage"), target)?.build(
        Domain::Data,
        &records,
        GroupMode::Directory,
        &codec,
    )?;
    let mut counts = BTreeMap::<String, usize>::new();
    for e in &entries {
        *counts.entry(e.pack_id.clone()).or_default() += 1;
    }
    ensure!(
        counts.len() == stages.len() && entries.len() == a.selected.len(),
        "packed batch grouping incomplete"
    );
    if counts.values().any(|n| *n < 2) {
        let singletons = a
            .selected
            .iter()
            .filter_map(|(path, id)| {
                entries
                    .iter()
                    .find(|e| e.identity.logical_id == *id)
                    .filter(|e| counts.get(&e.pack_id) == Some(&1))
                    .map(|_| path)
            })
            .collect::<Vec<_>>();
        ensure!(
            session.inspect()? == FirstStatus::Empty,
            "packed singleton preflight unexpectedly mutated catalog"
        );
        return Ok(
            serde_json::json!({"schema":1,"mode":"managed_packed_data_batch","status":"held_singleton_requires_separate_scope","files":0,"pack_count":0,"catalog_mutated":false,"singleton_paths":singletons,"automatic_sync":false,"ordinary_catalog_activated":false}),
        );
    }
    let proposal = fresh_id()?;
    #[cfg(test)]
    let status = session.attach_first(&sources, &codec, &proposal, &stages, entries, true, 0)?;
    #[cfg(not(test))]
    let status = session.attach_first(&sources, &codec, &proposal, &stages, entries, true)?;
    let mut out = serde_json::json!({"schema":1,"mode":"managed_packed_data_batch","status":"held_retained_state","files":0,"pack_count":0,"automatic_sync":false,"ordinary_catalog_activated":false});
    if status == FirstStatus::VerifiedBaseline {
        let receipt = (|| -> Result<serde_json::Value> {
            for f in sources.files.borrow_mut().iter_mut() {
                f.bytes()?;
            }
            let (cat, ch) = session.read_catalog()?;
            let (_, bh) = session.baseline(&cat, &ch)?;
            let mut rows = Vec::new();
            let mut actual = BTreeMap::<String, usize>::new();
            for (path, id) in &a.selected {
                let anchor = cat.anchors.get(id).context("batch receipt target absent")?;
                ensure!(anchor.origin_path == *path, "batch receipt path changed");
                *actual.entry(anchor.pack.id.clone()).or_default() += 1;
                rows.push(serde_json::json!({"path":path,"logical_id":id,"bytes":anchor.entry.identity.plain_len,"logical_digest":anchor.entry.identity.plain_digest,"pack_id":anchor.pack.id,"sealed_manifest_digest":anchor.sealed_manifest_digest}));
            }
            ensure!(
                actual == counts && actual.values().all(|n| *n >= 2),
                "batch committed groups differ"
            );
            Ok(
                serde_json::json!({"repository_id":cat.repo_id,"catalog_generation":cat.generation,"catalog_seal_digest":ch,"baseline_seal_digest":bh,"pack_manifest_generation":1,"target_bytes":target,"pack_member_counts":actual,"selected":rows}),
            )
        })();
        if let Ok(receipt) = receipt {
            out["status"] = serde_json::json!("committed_baseline_observed");
            out["files"] = serde_json::json!(a.selected.len());
            out["pack_count"] = serde_json::json!(stages.len());
            out["verified"] = receipt;
        }
    }
    Ok(out)
}
fn read_batch_with_master(
    state: &Path,
    path: &str,
    output: &Path,
    execute: bool,
    m: &str,
) -> Result<serde_json::Value> {
    ensure!(cfg!(test),"registered CloudSync family route required");
    read_batch_with_family(state,path,output,execute,m,None)
}
fn read_batch_with_family(
    state: &Path,
    path: &str,
    output: &Path,
    execute: bool,
    m: &str,
    family:Option<Arc<ManagedFamilyLease>>,
) -> Result<serde_json::Value> {
    ensure!(
        execute && valid_batch_path(path),
        "explicit packed batch read path/execute required"
    );
    let state = security::existing_dir(state)?;
    let _lease = RootLease::open(&state)?;
    let (lock, lock_id) = state_lock(&state, false)?;
    let wire = read_held(&state.join(PUBLIC))?;
    let public: Public = serde_json::from_slice(&wire)?;
    ensure!(
        public.schema == 1 && digest(&public.repo_id) && public.parameters.key_version == 1,
        "packed batch public profile invalid"
    );
    let key = CatalogKey::new(m, &public.parameters, &public.binding, &public.repo_id)?;
    let sealed = read_held(&state.join(SEALED))?;
    let profile: BatchProfile = key.open(BATCH_DOMAIN, "first", &sealed)?;
    ensure!(
        profile.schema == 1 && profile.public == public && profile.state == state,
        "packed batch profile mismatch"
    );
    let a = BatchAuthority::new_with_family(
        family,profile.workspace.clone(),
        state,
        profile.repository.clone(),
        profile.folder.clone(),
        &public,
        profile.selected.clone(),
        lock,
        lock_id,
    )?;
    a.pin(&profile, &wire, &sealed)?;
    let session = FreshPackedCatalog::open(
        &a.repository,
        public.binding.clone(),
        &public.repo_id,
        &a,
        &key,
    )?;
    let id = a
        .selected
        .iter()
        .find(|(p, _)| p == path)
        .context("packed batch read outside selection")?
        .1
        .clone();
    let selected = SelectedOwner {
        session: &session,
        path: path.to_owned(),
        id: id.clone(),
    };
    let output = security::new_path(output)?;
    ensure!(
        [&a.workspace, &a.state, &a.repository]
            .iter()
            .all(|root| disjoint(root, &output)),
        "packed batch output overlaps profile"
    );
    let parent = RootLease::open(output.parent().context("packed batch output parent")?)?;
    let expected = selected
        .current_selected()?
        .context("packed batch selected owner absent")?;
    let codec = DataPackKeySuite::new(m, &public.parameters, &public.binding, profile.encrypted)?;
    let bytes = read_selected_packed_data(
        &selected,
        &session.base,
        &codec,
        &public.repo_id,
        &session.base.pack_binding()?,
        1,
        path,
        &id,
    )?;
    parent.verify()?;
    a.current()?;
    absent(&output)?;
    let mut f = security::open_move_locked(&output, true)?;
    security::private_file_locked(&f)?;
    let physical = security::locked_id(&f)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    f.seek(SeekFrom::Start(0))?;
    let mut got = Vec::new();
    (&mut f)
        .take(bytes.len() as u64 + 1)
        .read_to_end(&mut got)?;
    security::locked_path_matches(&f, &output)?;
    ensure!(
        got == bytes && security::locked_id(&f)? == physical,
        "packed batch output readback uncertain"
    );
    parent.verify()?;
    a.current()?;
    ensure!(
        selected.current_selected()?.as_ref() == Some(&expected),
        "packed batch selected owner changed after output; inspect"
    );
    Ok(
        serde_json::json!({"schema":1,"mode":"managed_packed_data_batch","status":"verified_readback","repository_id":public.repo_id,"catalog_generation":expected.catalog_generation,"catalog_seal_digest":expected.catalog_seal_digest,"baseline_seal_digest":expected.baseline_seal_digest,"pack_id":expected.anchor.pack.id,"pack_manifest_generation":expected.anchor.pack_manifest_generation,"sealed_manifest_digest":expected.anchor.sealed_manifest_digest,"path":path,"logical_id":id,"bytes":bytes.len(),"logical_digest":hash(&bytes),"output":output,"output_file_id":physical,"automatic_sync":false,"ordinary_catalog_activated":false}),
    )
}
pub(crate) fn cli_put_batch(
    state: &Path,
    workspace: &Path,
    repository: &Path,
    folder: String,
    leaves: Vec<String>,
    target: usize,
    format: Format,
    encrypted: bool,
    execute: bool,
) -> Result<serde_json::Value> {
    ensure!(execute, "explicit packed batch execute required");
    let m = master()?;
    put_batch_with_master(
        state, workspace, repository, folder, leaves, target, format, encrypted, execute, &m,
    )
}
pub(crate) fn cli_read_batch(
    state: &Path,
    path: &str,
    output: &Path,
    execute: bool,
) -> Result<serde_json::Value> {
    ensure!(execute, "explicit packed batch read execute required");
    let m = master()?;
    read_batch_with_master(state, path, output, execute, &m)
}

pub(crate) fn cli_put_batch_registered(preflight:ManagedFamilyPreflight,folder:String,leaves:Vec<String>,target:usize,format:Format,encrypted:bool,execute:bool)->Result<serde_json::Value>{
    preflight.require_selected_creation()?;ensure!(execute,"explicit packed batch execute required");let m=master()?;
    let state=preflight.state().join("managed-layout");let workspace=preflight.root().to_path_buf();let repo=preflight.repository().to_path_buf();
    put_batch_with_family(&state,&workspace,&repo,folder,leaves,target,format,encrypted,execute,&m,Some(preflight))
}
pub(crate) fn cli_read_batch_registered(family:ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{
    family.validate_detached_output(output)?;let state=family.existing_layout()?;let m=master()?;
    read_batch_with_family(&state,path,output,execute,&m,Some(Arc::new(family)))
}
#[cfg(test)]
#[test]
fn explicit_folder_batch_rollover_two_packs_and_singleton_stays_uncommitted() -> Result<()> {
    let owned = tempfile::Builder::new()
        .prefix("dot-packed-batch-")
        .tempdir()?
        .keep()
        .canonicalize()?;
    let workspace = owned.join("work");
    let folder = workspace.join("Docs");
    let state = owned.join("state");
    let state2 = owned.join("state2");
    let parent = owned.join("repo-parent");
    let output = owned.join("output");
    for p in [&workspace, &folder, &state, &state2, &parent, &output] {
        security::create_private(p)?;
    }
    let leaves = (1..=4).map(|n| format!("{n}.bin")).collect::<Vec<_>>();
    for (i, name) in leaves.iter().enumerate() {
        write_once(&folder.join(name), &vec![(i + 1) as u8; 3 * 1024 * 1024])?;
    }
    write_once(&folder.join("excluded.bin"), b"excluded")?;
    let repo = parent.join("batch");
    let master = "synthetic exact packed folder batch";
    assert!(put_batch_with_master(
        &state,
        &workspace,
        &repo,
        "Docs".into(),
        leaves.clone(),
        7 * 1024 * 1024,
        Format::Raw,
        false,
        true,
        master
    )
    .is_err());
    assert!(fs::read_dir(&state)?.next().is_none());
    let result = put_batch_with_master(
        &state,
        &workspace,
        &repo,
        "Docs".into(),
        leaves.clone(),
        8 * 1024 * 1024,
        Format::Raw,
        false,
        true,
        master,
    )?;
    assert_eq!(result["status"], "committed_baseline_observed");
    assert_eq!(result["files"], 4);
    assert_eq!(result["pack_count"], 2);
    let counts = result["verified"]["pack_member_counts"]
        .as_object()
        .unwrap();
    assert_eq!(counts.len(), 2);
    assert!(counts.values().all(|v| v.as_u64() == Some(2)));
    let first =
        read_batch_with_master(&state, "Docs/1.bin", &output.join("one.bin"), true, master)?;
    let third = read_batch_with_master(
        &state,
        "Docs/3.bin",
        &output.join("three.bin"),
        true,
        master,
    )?;
    assert_eq!(first["status"], "verified_readback");
    assert_eq!(third["status"], "verified_readback");
    assert_ne!(first["pack_id"], third["pack_id"]);
    assert_eq!(fs::read(output.join("one.bin"))?, vec![1; 3 * 1024 * 1024]);
    assert_eq!(
        fs::read(output.join("three.bin"))?,
        vec![3; 3 * 1024 * 1024]
    );
    assert_eq!(fs::read(folder.join("excluded.bin"))?, b"excluded");
    assert!(read_batch_with_master(
        &state,
        "Docs/excluded.bin",
        &output.join("excluded.bin"),
        true,
        master
    )
    .is_err());
    assert!(absent(&output.join("excluded.bin")).is_ok());
    let repo2 = parent.join("singleton");
    let result = put_batch_with_master(
        &state2,
        &workspace,
        &repo2,
        "Docs".into(),
        leaves[..3].to_vec(),
        8 * 1024 * 1024,
        Format::Raw,
        false,
        true,
        master,
    )?;
    assert_eq!(result["status"], "held_singleton_requires_separate_scope");
    assert_eq!(result["files"], 0);
    assert_eq!(result["catalog_mutated"], false);
    assert_eq!(result["singleton_paths"], serde_json::json!(["Docs/3.bin"]));
    assert_eq!(repository::latest(&repo2.join("catalog-generations"))?, 0);
    assert_eq!(repository::latest(&repo2.join("pack-generations"))?, 0);
    assert!(read_batch_with_master(
        &state2,
        "Docs/1.bin",
        &output.join("not-committed.bin"),
        true,
        master
    )
    .is_err());
    assert!(absent(&output.join("not-committed.bin")).is_ok());
    Ok(())
}
