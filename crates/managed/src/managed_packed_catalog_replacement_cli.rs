//! Explicit marker2 existing-folder replacement entrance. One previously
//! selected physically identical changed source + one authenticated unchanged
//! sibling; old history remains. The explicit foreground ordinary wake can
//! invoke this route; generic full sync, raw fallback, retry and timer cannot.
use super::*;
use super::super::super::super::replacement::{
    ReplacementScope, ReplacementOwner, ReplacementSelected, exact_sources,
};
pub(super) const PROFILE: &str = "packed-replacement-profile-sealed";
const DOMAIN: &str = "packed-data-explicit-replacement-profile-v1";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ReplacementProfile {
    schema: u32,
    prior_profile_digest: String,
    scope: ReplacementScope,
    sources: Vec<SourceWitness>,
}
struct AuthorityReplacement {
    base: BatchAuthority,
    profile: ReplacementProfile,
    pin: RefCell<Option<(String, String)>>,
    ordinary: Option<scheduler::OrdinaryWake>,
}
impl AuthorityReplacement {
    fn new(base: BatchAuthority, profile: ReplacementProfile, prior_digest: &str) -> Result<Self> {
        ensure!(
            profile.schema == 1
                && profile.prior_profile_digest == prior_digest
                && digest(prior_digest)
                && profile.scope.repo_id == base.repo
                && profile.scope.binding_id
                    == cloudsync_formats::repository_key_codec::pack_binding(&base.binding)?
                && digest(&profile.scope.prior_catalog)
                && digest(&profile.scope.prior_baseline)
                && profile.scope.changed_id != profile.scope.sibling_id
                && profile.sources.len() == base.selected.len(),
            "replacement profile scope invalid"
        );
        let mut ids = BTreeSet::new();
        for source in &profile.sources {
            ensure!(
                ids.insert(&source.logical_id)
                    && base
                        .selected
                        .iter()
                        .any(|(p, id)| p == &source.path && id == &source.logical_id)
                    && digest(&source.digest)
                    && !source.physical_id.is_empty(),
                "replacement profile source scope altered"
            );
        }
        ensure!(
            profile
                .sources
                .iter()
                .any(|s| s.logical_id == profile.scope.changed_id)
                && profile
                    .sources
                    .iter()
                    .any(|s| s.logical_id == profile.scope.sibling_id),
            "replacement profile pair absent"
        );
        Ok(Self {
            base,
            profile,
            pin: RefCell::new(None),
            ordinary: None,
        })
    }
    fn current(&self) -> Result<()> {
        self.base.current()?;
        if let Some(w) = &self.ordinary {
            w.check()?;
        }
        if let Some(pin) = self.pin.borrow().as_ref() {
            ensure!(
                pinned(&self.base.state.join(PROFILE))? == *pin,
                "replacement sealed profile drift"
            );
        }
        Ok(())
    }
    fn set_pin(&self, wire: &[u8]) -> Result<()> {
        let pin = pinned(&self.base.state.join(PROFILE))?;
        ensure!(pin.1 == hash(wire), "replacement profile readback differs");
        *self.pin.borrow_mut() = Some(pin);
        self.current()
    }
    fn granted(&self) -> bool {
        self.pin.borrow().is_some() && self.current().is_ok()
    }
}
impl Authority for AuthorityReplacement {
    fn root(&self, b: &Binding, r: &str, p: &Path) -> bool {
        self.base.root(b, r, p) && self.current().is_ok()
    }
    fn local_atomic(&self, p: &Path) -> bool {
        self.base.local_atomic(p) && self.current().is_ok()
    }
    fn all_packs(&self, b: &Binding) -> bool {
        self.base.all_packs(b) && self.current().is_ok()
    }
    fn fresh_packed_data_catalog(&self, b: &Binding, r: &str, p: &Path) -> bool {
        self.root(b, r, p)
    }
    fn object(&self, b: &Binding, id: &str, path: &str) -> bool {
        self.base.object(b, id, path) && self.current().is_ok()
    }
}
struct Owner<'a> {
    a: &'a AuthorityReplacement,
    held: RefCell<Vec<BatchSource>>,
}
impl FreshSourceOwner for Owner<'_> {
    fn current_sources(&self) -> Result<Option<Vec<SourceWitness>>> {
        ensure!(self.a.granted(), "replacement profile unqualified");
        let held = self.held.borrow();
        for f in held.iter() {
            f.check()?;
        }
        let rows = held.iter().map(|f| f.witness.clone()).collect::<Vec<_>>();
        ensure!(
            rows == self.a.profile.sources,
            "replacement source set changed"
        );
        Ok(Some(rows))
    }
    fn verify_source_content(&self) -> Result<Option<Vec<SourceWitness>>> {
        for f in self.held.borrow_mut().iter_mut() {
            f.bytes()?;
        }
        self.current_sources()
    }
}
impl ReplacementOwner for Owner<'_> {
    fn current_replacement_scope(&self) -> Result<Option<ReplacementScope>> {
        ensure!(self.a.granted(), "replacement reviewed scope unqualified");
        Ok(Some(self.a.profile.scope.clone()))
    }
}
fn hold(status: &str) -> serde_json::Value {
    serde_json::json!({"schema":1,"mode":"managed_packed_data_replacement","status":status,"files":0,"automatic_sync":false,"ordinary_catalog_activated":false})
}
fn put_with_master(
    state: &Path,
    changed: &str,
    sibling: &str,
    prior_catalog: &str,
    prior_baseline: &str,
    execute: bool,
    m: &str,
) -> Result<serde_json::Value> {
    #[cfg(test)]
    {
        put_with_master_inner(
            state,
            changed,
            sibling,
            prior_catalog,
            prior_baseline,
            execute,
            m,
            false,
            None,
            None,
            false,
        )
    }
    #[cfg(not(test))]
    {
        put_with_master_inner(
            state,
            changed,
            sibling,
            prior_catalog,
            prior_baseline,
            execute,
            m,
            false,
            None,
            None,
        )
    }
}
fn put_with_master_inner(
    state: &Path,
    changed: &str,
    sibling: &str,
    prior_catalog: &str,
    prior_baseline: &str,
    execute: bool,
    m: &str,
    ordinary: bool,
    expected_wake: Option<&(String, String)>,
    opened: Option<OpenedPrior>,
    #[cfg(test)] fault_receipt: bool,
) -> Result<serde_json::Value> {
    ensure!(
        execute && leaf_pair(changed, sibling) && digest(prior_catalog) && digest(prior_baseline),
        "explicit replacement pair/prior receipts required"
    );
    // An ordinary wake moves the already-opened prior owner here. Keep that
    // owner alive through this call; only the direct entrance opens a new one.
    let (public, key, p, base, prior_digest) = match opened {
        Some(o) => o,
        None => open_prior(state, m)?,
    };
    base.current()?;
    ensure!(
        base.state == security::existing_dir(state)?,
        "packed replacement held owner state differs"
    );
    absent(&base.state.join(NEXT_PROFILE))?;
    absent(&base.state.join(PROFILE))?;
    absent(&base.state.join(scheduler::SCHEDULER_PROFILE)).context("existing scheduler opt-in; replacement requires a separate reviewed scope, no supersession")?;
    let changed_path = format!("{}/{}", base.folder, changed);
    let sibling_path = format!("{}/{}", base.folder, sibling);
    let changed_id = base
        .selected
        .iter()
        .find(|(path, _)| path == &changed_path)
        .context("replacement changed path not selected")?
        .1
        .clone();
    let sibling_id = base
        .selected
        .iter()
        .find(|(path, _)| path == &sibling_path)
        .context("replacement sibling path not selected")?
        .1
        .clone();
    let (prior, old_ack) = {
        let session = FreshPackedCatalog::open(
            &base.repository,
            public.binding.clone(),
            &public.repo_id,
            &base,
            &key,
        )?;
        ensure!(
            session.inspect_replacement()? == FirstStatus::Empty,
            "replacement current attempt/head not pristine"
        );
        let (prior, ch, bh) = session.prior_for_next()?;
        ensure!(
            ch == prior_catalog && bh == prior_baseline,
            "replacement prior receipt stale"
        );
        let (ack, _) = session.baseline(&prior, &ch)?;
        (prior, ack)
    };
    let b = cloudsync_formats::repository_key_codec::pack_binding(&public.binding)?;
    let scope = ReplacementScope {
        repo_id: public.repo_id.clone(),
        binding_id: b.clone(),
        prior_catalog: prior_catalog.to_owned(),
        prior_baseline: prior_baseline.to_owned(),
        changed_id: changed_id.clone(),
        sibling_id: sibling_id.clone(),
    };
    let wake = if ordinary {
        let bound = ordinary_scope_digest(&prior_digest, &scope)?;
        match scheduler::OrdinaryWake::open_bound(
            &base,
            &key,
            &bound,
            &scheduler::WakeRoute::Replacement {
                changed: changed.into(),
                sibling: sibling.into(),
                prior_catalog: prior_catalog.into(),
                prior_baseline: prior_baseline.into(),
            },
        )? {
            Some(w) => {
                w.require_pin(expected_wake)?;
                if w.check().is_err() {
                    return Ok(hold("held_paused_or_stopped"));
                }
                Some(w)
            }
            None => {
                ensure!(expected_wake.is_none(), "queued replacement wake vanished");
                return Ok(hold("waiting_for_durable_wake"));
            }
        }
    } else {
        absent(&base.state.join(scheduler::WAKE))
            .context("ordinary replacement wake exists; no bypass")?;
        None
    };
    let mut held = match open_sources(&base.workspace, &base.selected) {
        Ok(h) => h,
        Err(_) if ordinary => return Ok(hold("held_existing_source_changed")),
        Err(e) => return Err(e),
    };
    let sources = held.iter().map(|f| f.witness.clone()).collect::<Vec<_>>();
    if ordinary && sources == old_ack.sources {
        return Ok(hold("waiting_no_change"));
    }
    if let Err(e) = exact_sources(&old_ack.sources, &sources, &scope) {
        if ordinary {
            return Ok(hold("held_existing_source_changed"));
        }
        return Err(e);
    }
    let profile = ReplacementProfile {
        schema: 1,
        prior_profile_digest: prior_digest.clone(),
        scope,
        sources,
    };
    let mut a = AuthorityReplacement::new(base, profile, &prior_digest)?;
    a.ordinary = wake;
    let session = FreshPackedCatalog::open(
        &a.base.repository,
        public.binding.clone(),
        &public.repo_id,
        &a,
        &key,
    )?;
    ensure!(
        session.inspect_replacement()? == FirstStatus::Empty,
        "replacement prior attempt changed"
    );
    let old = prior
        .anchors
        .get(&changed_id)
        .context("replacement changed prior anchor absent")?;
    let old_sibling = prior
        .anchors
        .get(&sibling_id)
        .context("replacement sibling prior anchor absent")?;
    ensure!(
        old.pack.class == old_sibling.pack.class
            && old.origin_path == changed_path
            && old_sibling.origin_path == sibling_path,
        "replacement prior pair class/path differs"
    );
    let codec = DataPackKeySuite::new(m, &public.parameters, &public.binding, p.encrypted)?;
    let current = held
        .iter_mut()
        .find(|f| f.witness.logical_id == changed_id)
        .context("replacement changed source missing")?;
    let bytes = current.bytes()?;
    let witness = &current.witness;
    let new_record = immutable_pack::prepare_scoped(
        changed_id.clone(),
        witness.digest.clone(),
        old.entry
            .identity
            .logical_revision
            .checked_add(1)
            .context("replacement revision overflow")?,
        old.entry.identity.policy_revision,
        b.clone(),
        old.entry.identity.directory_id.clone(),
        old.entry.placement.clone(),
        Domain::Data,
        p.format,
        p.encrypted,
        old.entry.identity.key_version,
        &bytes,
        &codec,
    )?;
    let unchanged = immutable_pack::copy_committed_live_record(
        &session.base,
        &b,
        1,
        &sibling_id,
        Domain::Data,
        &codec,
    )?;
    let (stages, entries) = PackBuilder::new(a.base.repository.join("stage"), p.target_bytes)?
        .build(
            Domain::Data,
            &[new_record, unchanged],
            GroupMode::Directory,
            &codec,
        )?;
    if stages.len() != 1
        || entries.len() != 2
        || entries.iter().any(|e| e.pack_id != stages[0].info().id)
    {
        ensure!(
            session.inspect_replacement()? == FirstStatus::Empty,
            "replacement singleton state changed"
        );
        return Ok(hold("held_singleton_requires_separate_scope"));
    }
    let e = entries
        .iter()
        .find(|e| e.identity.logical_id == changed_id)
        .context("replacement changed record missing")?
        .clone();
    let peer = entries
        .iter()
        .find(|e| e.identity.logical_id == sibling_id)
        .context("replacement sibling record missing")?
        .clone();
    let proposal = fresh_id()?;
    let wire = key.seal(DOMAIN, "2", &a.profile)?;
    if ordinary && a.current().is_err() {
        return Ok(
            serde_json::json!({"schema":1,"status":"held_before_attempt","reason":"owner_or_control_changed","catalog_mutated":false,"stage_files_may_exist":true,"files":0,"ordinary_catalog_activated":false}),
        );
    }
    if write_once(&a.base.state.join(PROFILE), &wire)
        .and_then(|_| a.set_pin(&wire))
        .is_err()
    {
        return Ok(hold("held_retained_state"));
    }
    let owner = Owner {
        a: &a,
        held: RefCell::new(held),
    };
    #[cfg(test)]
    let status = match session.replace_pair(&owner, &codec, &proposal, &stages[0], e, peer, true, 0)
    {
        Ok(s) => s,
        Err(_) => return Ok(hold("held_retained_state")),
    };
    #[cfg(not(test))]
    let status = match session.replace_pair(&owner, &codec, &proposal, &stages[0], e, peer, true) {
        Ok(s) => s,
        Err(_) => return Ok(hold("held_retained_state")),
    };
    if status != FirstStatus::VerifiedBaseline {
        return Ok(hold("held_retained_state"));
    }
    let receipt = (|| -> Result<serde_json::Value> {
        #[cfg(test)]
        if fault_receipt {
            anyhow::bail!("fixture lost current replacement receipt after verified baseline")
        }
        session.verify_replacement_scope(&a.profile.scope, &a.profile.sources)?;
        let mut rows = Vec::new();
        let mut seals = None;
        for (id, path) in [(&changed_id, &changed_path), (&sibling_id, &sibling_path)] {
            let selected = ReplacementSelected {
                session: &session,
                path: path.clone(),
                id: id.clone(),
            };
            let current = selected
                .current_selected()?
                .context("replacement current anchor absent")?;
            let observation = (
                current.catalog_seal_digest.clone(),
                current.baseline_seal_digest.clone(),
            );
            ensure!(
                seals.as_ref().is_none_or(|v| v == &observation),
                "replacement receipt owner drift"
            );
            seals = Some(observation);
            rows.push(serde_json::json!({"path":path,"logical_id":id,"logical_revision":current.anchor.entry.identity.logical_revision,"logical_digest":current.anchor.entry.identity.plain_digest,"bytes":current.anchor.entry.identity.plain_len,"pack_id":current.anchor.pack.id,"pack_manifest_generation":current.anchor.pack_manifest_generation,"sealed_manifest_digest":current.anchor.sealed_manifest_digest}));
        }
        let (ch, bh) = seals.context("replacement empty receipt")?;
        if let Some(w) = &a.ordinary {
            a.current()?;
            w.finish(&key, 2, &ch, &bh)?;
            a.base.current()?;
        }
        Ok(
            serde_json::json!({"schema":1,"mode":"managed_packed_data_replacement","status":"committed_baseline_observed","repository_id":public.repo_id,"prior_catalog_seal_digest":prior_catalog,"prior_baseline_seal_digest":prior_baseline,"catalog_generation":2,"catalog_seal_digest":ch,"baseline_seal_digest":bh,"files":2,"changed":changed_path,"relocated_unchanged":sibling_path,"selected":rows,"automatic_sync":false,"ordinary_catalog_activated":false}),
        )
    })();
    match receipt {
        Ok(out) => Ok(out),
        Err(_) => Ok(
            serde_json::json!({"schema":1,"mode":"managed_packed_data_replacement","status":"held_committed_receipt_unknown","historical_commit_observed":true,"files_verified_in_receipt":0,"automatic_sync":false,"ordinary_catalog_activated":false}),
        ),
    }
}
fn leaf_pair(a: &str, b: &str) -> bool {
    valid_leaf(a) && valid_leaf(b) && !a.eq_ignore_ascii_case(b)
}
fn read_with_master(
    state: &Path,
    path: &str,
    output: &Path,
    execute: bool,
    m: &str,
) -> Result<serde_json::Value> {
    ensure!(cfg!(test),"registered CloudSync family route required");
    read_with_master_bound(state,path,output,execute,m,None)
}
fn read_with_master_bound(
    state: &Path,
    path: &str,
    output: &Path,
    execute: bool,
    m: &str,
    family:Option<Arc<ManagedFamilyLease>>,
) -> Result<serde_json::Value> {
    ensure!(
        execute && valid_batch_path(path),
        "explicit replacement read path/execute required"
    );
    let (public, key, p, base, prior_digest) = open_prior_bound(state,m,family)?;
    let wire = read_held(&base.state.join(PROFILE))?;
    let profile: ReplacementProfile = key.open(DOMAIN, "2", &wire)?;
    let a = AuthorityReplacement::new(base, profile, &prior_digest)?;
    a.set_pin(&wire)?;
    let session = FreshPackedCatalog::open(
        &a.base.repository,
        public.binding.clone(),
        &public.repo_id,
        &a,
        &key,
    )?;
    session.verify_replacement_scope(&a.profile.scope, &a.profile.sources)?;
    let id = a
        .base
        .selected
        .iter()
        .find(|(p, _)| p == path)
        .context("replacement read outside selection")?
        .1
        .clone();
    let selected = ReplacementSelected {
        session: &session,
        path: path.to_owned(),
        id: id.clone(),
    };
    let expected = selected
        .current_selected()?
        .context("replacement selected owner absent")?;
    let output = security::new_path(output)?;
    ensure!(
        [&a.base.workspace, &a.base.state, &a.base.repository]
            .iter()
            .all(|root| disjoint(root, &output)),
        "replacement output overlaps profile"
    );
    let parent = RootLease::open(output.parent().context("replacement output parent")?)?;
    let codec = DataPackKeySuite::new(m, &public.parameters, &public.binding, p.encrypted)?;
    let bytes = read_selected_packed_data(
        &selected,
        &session.base,
        &codec,
        &public.repo_id,
        &a.profile.scope.binding_id,
        2,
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
        "replacement output readback uncertain"
    );
    parent.verify()?;
    a.current()?;
    session.verify_replacement_scope(&a.profile.scope, &a.profile.sources)?;
    ensure!(
        selected.current_selected()?.as_ref() == Some(&expected),
        "replacement selected owner changed after output"
    );
    Ok(
        serde_json::json!({"schema":1,"mode":"managed_packed_data_replacement","status":"verified_readback","repository_id":public.repo_id,"catalog_generation":expected.catalog_generation,"catalog_seal_digest":expected.catalog_seal_digest,"baseline_seal_digest":expected.baseline_seal_digest,"pack_id":expected.anchor.pack.id,"pack_manifest_generation":expected.anchor.pack_manifest_generation,"sealed_manifest_digest":expected.anchor.sealed_manifest_digest,"path":path,"logical_id":id,"logical_revision":expected.anchor.entry.identity.logical_revision,"bytes":bytes.len(),"logical_digest":hash(&bytes),"output":output,"output_file_id":physical,"automatic_sync":false,"ordinary_catalog_activated":false}),
    )
}
pub(crate) fn cli_replace_registered(family:ManagedFamilyLease,changed:&str,sibling:&str,prior_catalog:&str,prior_baseline:&str,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let m=master()?;let opened=open_prior_bound(&state,&m,Some(Arc::new(family)))?;
    put_with_master_inner(&state,changed,sibling,prior_catalog,prior_baseline,execute,&m,false,None,Some(opened),#[cfg(test)] false)
}
pub(crate) fn cli_read_replaced_registered(family:ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{
    family.validate_detached_output(output)?;let state=family.existing_layout()?;let m=master()?;
    read_with_master_bound(&state,path,output,execute,&m,Some(Arc::new(family)))
}
pub(crate) fn cli_replace(
    state: &Path,
    changed: &str,
    sibling: &str,
    prior_catalog: &str,
    prior_baseline: &str,
    execute: bool,
) -> Result<serde_json::Value> {
    ensure!(execute, "replacement explicit execute required");
    let m = master()?;
    put_with_master(
        state,
        changed,
        sibling,
        prior_catalog,
        prior_baseline,
        execute,
        &m,
    )
}
pub(crate) fn cli_read_replaced(
    state: &Path,
    path: &str,
    output: &Path,
    execute: bool,
) -> Result<serde_json::Value> {
    ensure!(execute, "replacement explicit execute required");
    let m = master()?;
    read_with_master(state, path, output, execute, &m)
}

#[cfg(test)]
#[test]
fn explicit_replacement_profile_changes_one_record_and_relocates_exact_unchanged_sibling(
) -> Result<()> {
    let root = tempfile::Builder::new()
        .prefix("packed-replace-cli-")
        .tempdir()?
        .keep()
        .canonicalize()?;
    let w = root.join("w");
    let folder = w.join("Docs");
    let state = root.join("s");
    let out = root.join("o");
    let parent = root.join("p");
    for p in [&w, &folder, &state, &out, &parent] {
        security::create_private(p)?;
    }
    for n in 1u8..=3 {
        write_once(&folder.join(format!("{n}.bin")), &vec![n; 8192])?;
    }
    write_once(&folder.join("excluded.bin"), b"excluded")?;
    let repo = parent.join("r");
    let master = "synthetic explicit replacement";
    let first = put_batch_with_master(
        &state,
        &w,
        &repo,
        "Docs".into(),
        vec!["1.bin".into(), "2.bin".into(), "3.bin".into()],
        8 * 1024 * 1024,
        Format::Gzip,
        true,
        true,
        master,
    )?;
    ensure!(
        first["status"] == "committed_baseline_observed",
        "replacement fixture first"
    );
    let ch = first["verified"]["catalog_seal_digest"]
        .as_str()
        .context("first catalog")?;
    let bh = first["verified"]["baseline_seal_digest"]
        .as_str()
        .context("first baseline")?;
    let old_profile = read_held(&state.join(SEALED))?;
    assert!(put_with_master(&state, "1.bin", "2.bin", ch, bh, true, master).is_err());
    assert!(absent(&state.join(PROFILE)).is_ok());
    assert!(put_with_master(&state, "1.bin", "2.bin", &hash(b"wrong"), bh, true, master).is_err());
    let path = folder.join("1.bin");
    let physical = security::identity(&path, false)?;
    let mut f = fs::OpenOptions::new().write(true).open(&path)?;
    f.write_all(&vec![9u8; 8192])?;
    f.sync_all()?;
    drop(f);
    assert_eq!(security::identity(&path, false)?, physical);
    let peer_path = folder.join("2.bin");
    let mut f = fs::OpenOptions::new().write(true).open(&peer_path)?;
    f.write_all(&[7])?;
    f.sync_all()?;
    drop(f);
    assert!(put_with_master(&state, "1.bin", "2.bin", ch, bh, true, master).is_err());
    assert!(absent(&state.join(PROFILE)).is_ok());
    let mut f = fs::OpenOptions::new().write(true).open(&peer_path)?;
    f.write_all(&vec![2u8; 8192])?;
    f.sync_all()?;
    drop(f);
    assert!(put_with_master(&state, "1.bin", "excluded.bin", ch, bh, true, master).is_err());
    let result = put_with_master(&state, "1.bin", "2.bin", ch, bh, true, master)?;
    assert_eq!(result["status"], "committed_baseline_observed");
    assert_eq!(result["catalog_generation"], 2);
    assert_eq!(result["selected"][0]["logical_revision"], 2);
    assert_eq!(result["selected"][1]["logical_revision"], 1);
    assert_eq!(
        result["selected"][0]["pack_id"],
        result["selected"][1]["pack_id"]
    );
    assert_eq!(read_held(&state.join(SEALED))?, old_profile);
    assert!(put_with_master(&state, "1.bin", "2.bin", ch, bh, true, master).is_err());
    assert!(super::put_with_master(
        &state,
        vec!["new1.bin".into(), "new2.bin".into()],
        ch,
        bh,
        true,
        master
    )
    .is_err());
    assert!(super::run_scheduler_with_master(&state, true, master).is_err());
    for n in [1u8, 2] {
        let path = format!("Docs/{n}.bin");
        let expected = if n == 1 { 9 } else { 2 };
        let source_id = security::identity(&folder.join(format!("{n}.bin")), false)?;
        with_current_replacement_layout(&state, &path, master, |proof, recheck| {
            assert!(proof.actual_pack());
            assert_eq!(proof.pack_members(), 2);
            assert_eq!(proof.catalog_generation(), 2);
            assert_eq!(proof.pack_manifest_generation(), 2);
            assert_eq!(proof.source_digest(), hash(&vec![expected; 8192]));
            assert_eq!(proof.source_file_id(), source_id);
            recheck()
        })?;
    }
    assert!(with_current_replacement_layout(&state, "Docs/3.bin", master, |_, _| Ok(())).is_err()); // historical cohort no longer current
    for (n, byte, rev, pack_gen) in [(1u8, 9u8, 2, 2), (2, 2, 1, 2), (3, 3, 1, 1)] {
        let path = format!("Docs/{n}.bin");
        let dst = out.join(format!("{n}.bin"));
        let read = read_with_master(&state, &path, &dst, true, master)?;
        assert_eq!(read["logical_revision"], rev);
        assert_eq!(read["pack_manifest_generation"], pack_gen);
        assert_eq!(fs::read(dst)?, vec![byte; 8192]);
    }
    assert!(read_with_master(&state, "Docs/1.bin", &out.join("1.bin"), true, master).is_err());
    assert!(read_with_master(
        &state,
        "Docs/excluded.bin",
        &out.join("excluded.bin"),
        true,
        master
    )
    .is_err());
    assert_eq!(fs::read(folder.join("excluded.bin"))?, b"excluded");
    Ok(())
}

#[cfg(test)]
#[test]
fn replacement_scheduler_conflict_and_committed_receipt_loss_never_replay() -> Result<()> {
    for scheduler_conflict in [true, false] {
        let root = tempfile::Builder::new()
            .prefix("packed-replace-receipt-")
            .tempdir()?
            .keep()
            .canonicalize()?;
        let w = root.join("w");
        let folder = w.join("Docs");
        let state = root.join("s");
        let out = root.join("o");
        let parent = root.join("p");
        for p in [&w, &folder, &state, &out, &parent] {
            security::create_private(p)?;
        }
        write_once(&folder.join("a.bin"), &vec![1u8; 8192])?;
        write_once(&folder.join("b.bin"), &vec![2u8; 8192])?;
        let repo = parent.join("r");
        let master = "synthetic replacement receipt loss";
        let first = put_batch_with_master(
            &state,
            &w,
            &repo,
            "Docs".into(),
            vec!["a.bin".into(), "b.bin".into()],
            8 * 1024 * 1024,
            Format::Gzip,
            true,
            true,
            master,
        )?;
        ensure!(
            first["status"] == "committed_baseline_observed",
            "fixture first"
        );
        let ch = first["verified"]["catalog_seal_digest"]
            .as_str()
            .context("first catalog")?;
        let bh = first["verified"]["baseline_seal_digest"]
            .as_str()
            .context("first baseline")?;
        if scheduler_conflict {
            super::scheduler::configure_with_master(
                &state,
                vec!["new1.bin".into(), "new2.bin".into()],
                ch,
                bh,
                true,
                master,
            )?;
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(folder.join("a.bin"))?;
        f.write_all(&vec![9u8; 8192])?;
        f.sync_all()?;
        drop(f);
        if scheduler_conflict {
            assert!(put_with_master(&state, "a.bin", "b.bin", ch, bh, true, master).is_err());
            assert!(absent(&state.join(PROFILE)).is_ok());
            assert_eq!(repository::latest(&repo.join("catalog-generations"))?, 1);
        } else {
            let result = put_with_master_inner(
                &state, "a.bin", "b.bin", ch, bh, true, master, false, None, None, true,
            )?;
            assert_eq!(result["status"], "held_committed_receipt_unknown");
            assert_eq!(result["historical_commit_observed"], true);
            assert_eq!(result["files_verified_in_receipt"], 0);
            assert_eq!(repository::latest(&repo.join("catalog-generations"))?, 2);
            assert!(put_with_master(&state, "a.bin", "b.bin", ch, bh, true, master).is_err());
            let read = read_with_master(&state, "Docs/a.bin", &out.join("a.bin"), true, master)?;
            assert_eq!(read["status"], "verified_readback");
            assert_eq!(fs::read(out.join("a.bin"))?, vec![9u8; 8192]);
        }
    }
    Ok(())
}

// Detached current marker2 replacement-layout proof. A historical record or
// successful cold read is not enough: current replacement profile/catalog/
// baseline and resident original must still qualify, and the current same-
// pack cohort must contain at least two exact authenticated Data anchors.
// No scheduler/native registration or publication caller is attached.
#[doc(hidden)] pub fn with_current_replacement_layout<T>(
    state: &Path,
    path: &str,
    m: &str,
    use_proof: impl FnOnce(&layout::CurrentPackedLayoutProof<'_>, &dyn Fn() -> Result<()>) -> Result<T>,
) -> Result<T> {
    ensure!(valid_batch_path(path), "replacement layout path invalid");
    let (public, key, p, base, prior_digest) = open_prior(state, m)?;
    let wire = read_held(&base.state.join(PROFILE))?;
    let profile: ReplacementProfile = key.open(DOMAIN, "2", &wire)?;
    let a = AuthorityReplacement::new(base, profile, &prior_digest)?;
    a.set_pin(&wire)?;
    let session = FreshPackedCatalog::open(
        &a.base.repository,
        public.binding.clone(),
        &public.repo_id,
        &a,
        &key,
    )?;
    session.verify_replacement_scope(&a.profile.scope, &a.profile.sources)?;
    let source = a
        .profile
        .sources
        .iter()
        .find(|s| s.path == path)
        .context("replacement current layout path not selected")?;
    let owner = ReplacementSelected {
        session: &session,
        path: path.to_owned(),
        id: source.logical_id.clone(),
    };
    let anchors =
        session.current_replacement_layout_anchors(&a.profile.scope, &a.profile.sources)?;
    let codec = DataPackKeySuite::new(m, &public.parameters, &public.binding, p.encrypted)?;
    layout::with_proof(
        &session,
        &owner,
        &codec,
        &a.base.workspace,
        &p.workspace_id,
        &hash(&wire),
        source,
        &anchors,
        use_proof,
    )
}
fn ordinary_scope_digest(prior_profile: &str, scope: &ReplacementScope) -> Result<String> {
    Ok(hash(&serde_json::to_vec(&(
        "marker2-ordinary-replacement-v1",
        prior_profile,
        scope,
    ))?))
}
pub(super) fn queue_replacement(
    state: &Path,
    changed: &str,
    sibling: &str,
    ch: &str,
    bh: &str,
    execute: bool,
    m: &str,
) -> Result<serde_json::Value> {
    ensure!(cfg!(test),"registered CloudSync family route required");
    queue_replacement_bound(state,changed,sibling,ch,bh,execute,m,None)
}
pub(super) fn queue_replacement_bound(
    state: &Path,
    changed: &str,
    sibling: &str,
    ch: &str,
    bh: &str,
    execute: bool,
    m: &str,
    family:Option<Arc<ManagedFamilyLease>>,
) -> Result<serde_json::Value> {
    ensure!(
        execute && leaf_pair(changed, sibling) && digest(ch) && digest(bh),
        "ordinary replacement requires exact pair/prior scope"
    );
    let (public, key, _, base, prior_digest) = open_prior_bound(state,m,family)?;
    absent(&base.state.join(NEXT_PROFILE))?;
    absent(&base.state.join(PROFILE))?;
    absent(&base.state.join(scheduler::SCHEDULER_PROFILE))?;
    let id = |leaf: &str| -> Result<String> {
        let path = format!("{}/{}", base.folder, leaf);
        Ok(base
            .selected
            .iter()
            .find(|(p, _)| p == &path)
            .context("ordinary replacement exact selected leaf")?
            .1
            .clone())
    };
    let scope = ReplacementScope {
        repo_id: public.repo_id.clone(),
        binding_id: cloudsync_formats::repository_key_codec::pack_binding(&public.binding)?,
        prior_catalog: ch.into(),
        prior_baseline: bh.into(),
        changed_id: id(changed)?,
        sibling_id: id(sibling)?,
    };
    let session = FreshPackedCatalog::open(
        &base.repository,
        public.binding.clone(),
        &public.repo_id,
        &base,
        &key,
    )?;
    ensure!(
        session.inspect_replacement()? == FirstStatus::Empty,
        "ordinary replacement retained"
    );
    let (_, c, b) = session.prior_for_next()?;
    ensure!(c == ch && b == bh, "ordinary replacement prior changed");
    scheduler::queue_bound(
        &base,
        &key,
        &ordinary_scope_digest(&prior_digest, &scope)?,
        scheduler::WakeRoute::Replacement {
            changed: changed.into(),
            sibling: sibling.into(),
            prior_catalog: ch.into(),
            prior_baseline: bh.into(),
        },
    )
}
#[cfg(test)]
fn run_ordinary_replacement(
    state: &Path,
    changed: &str,
    sibling: &str,
    ch: &str,
    bh: &str,
    execute: bool,
    m: &str,
) -> Result<serde_json::Value> {
    run_ordinary_replacement_pinned(state, changed, sibling, ch, bh, execute, m, None, None)
}
pub(super) fn run_ordinary_replacement_pinned(
    state: &Path,
    changed: &str,
    sibling: &str,
    ch: &str,
    bh: &str,
    execute: bool,
    m: &str,
    expected_wake: Option<&(String, String)>,
    opened: Option<OpenedPrior>,
) -> Result<serde_json::Value> {
    #[cfg(test)]
    let mut out = put_with_master_inner(
        state,
        changed,
        sibling,
        ch,
        bh,
        execute,
        m,
        true,
        expected_wake,
        opened,
        false,
    )?;
    #[cfg(not(test))]
    let mut out = put_with_master_inner(
        state,
        changed,
        sibling,
        ch,
        bh,
        execute,
        m,
        true,
        expected_wake,
        opened,
    )?;
    out["marker2_ordinary_pass"] = serde_json::json!(true);
    out["ordinary_wake_acknowledged"] =
        serde_json::json!(out["status"] == "committed_baseline_observed");
    Ok(out)
}
#[cfg(test)]
#[test]
fn marker2_ordinary_replacement_wake_only_same_id_and_unchanged_sibling() -> Result<()> {
    let root = tempfile::tempdir()?.keep().canonicalize()?;
    let w = root.join("w");
    let folder = w.join("Docs");
    let state = root.join("s");
    let parent = root.join("p");
    for p in [&w, &folder, &state, &parent] {
        security::create_private(p)?;
    }
    for n in 1u8..=3 {
        write_once(&folder.join(format!("{n}.bin")), &vec![n; 8192])?;
    }
    let repo = parent.join("r");
    let m = "synthetic ordinary replacement wake";
    let first = put_batch_with_master(
        &state,
        &w,
        &repo,
        "Docs".into(),
        vec!["1.bin".into(), "2.bin".into(), "3.bin".into()],
        8 * 1024 * 1024,
        Format::Raw,
        false,
        true,
        m,
    )?;
    let ch = first["verified"]["catalog_seal_digest"]
        .as_str()
        .context("catalog")?;
    let bh = first["verified"]["baseline_seal_digest"]
        .as_str()
        .context("baseline")?;
    assert_eq!(
        super::queue_ordinary_with_master(
            &state,
            Some("1.bin"),
            Some("2.bin"),
            Some(ch),
            Some(bh),
            true,
            m
        )?["status"],
        "wake_queued"
    );
    assert!(super::put_with_master(
        &state,
        vec!["new1.bin".into(), "new2.bin".into()],
        ch,
        bh,
        true,
        m
    )
    .is_err());
    assert!(scheduler::configure_with_master(
        &state,
        vec!["new1.bin".into(), "new2.bin".into()],
        ch,
        bh,
        true,
        m
    )
    .is_err());
    let wake = read_held(&state.join(scheduler::WAKE))?;
    assert_eq!(
        run_ordinary_replacement(&state, "1.bin", "2.bin", ch, bh, true, m)?["status"],
        "waiting_no_change"
    );
    assert!(run_ordinary_replacement(&state, "1.bin", "3.bin", ch, bh, true, m).is_err());
    let path = folder.join("1.bin");
    let id = security::identity(&path, false)?;
    let mut f = fs::OpenOptions::new().write(true).open(&path)?;
    f.write_all(&[9])?;
    f.sync_all()?;
    drop(f);
    assert_eq!(security::identity(&path, false)?, id);
    for flag in ["pause.request", "stop.request"] {
        write_once(&state.join(flag), b"hold")?;
        assert_eq!(
            run_ordinary_replacement(&state, "1.bin", "2.bin", ch, bh, true, m)?["status"],
            "held_paused_or_stopped"
        );
        assert_eq!(read_held(&state.join(scheduler::WAKE))?, wake);
        assert!(absent(&state.join(PROFILE)).is_ok());
        fs::remove_file(state.join(flag))?;
    }
    assert!(put_with_master(&state, "1.bin", "2.bin", ch, bh, true, m).is_err());
    let peer = folder.join("2.bin");
    let mut f = fs::OpenOptions::new().write(true).open(&peer)?;
    f.write_all(&[7])?;
    f.sync_all()?;
    drop(f);
    assert_eq!(
        run_ordinary_replacement(&state, "1.bin", "2.bin", ch, bh, true, m)?["status"],
        "held_existing_source_changed"
    );
    assert!(absent(&state.join(PROFILE)).is_ok());
    let mut f = fs::OpenOptions::new().write(true).open(&peer)?;
    f.write_all(&[2])?;
    f.sync_all()?;
    drop(f);
    let wrong_pin = ("wrong".to_owned(), hash(b"wrong"));
    assert!(run_ordinary_replacement_pinned(
        &state,
        "1.bin",
        "2.bin",
        ch,
        bh,
        true,
        m,
        Some(&wrong_pin),
        None
    )
    .is_err());
    assert!(absent(&state.join(PROFILE)).is_ok());
    let done = super::ordinary_with_master(&state, true, m)?;
    assert_eq!(done["status"], "committed_baseline_observed");
    assert_eq!(done["ordinary_wake_acknowledged"], true);
    assert_eq!(done["selected"][0]["logical_revision"], 2);
    assert_eq!(done["selected"][1]["logical_revision"], 1);
    assert_eq!(read_held(&state.join(scheduler::WAKE))?, wake);
    assert!(super::ordinary_with_master(&state, true, m).is_err());
    Ok(())
}
// Bounded same-owner callback operation: independently authenticate each
// selected item, but derive the catalog and Data domains once. No global
// cache, no persisted key, no output write, and no reusable proof after return.
// Existing single-file/open-on-each-call behavior and CLI wire stay unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BatchReadKind {
    CurrentLayout,
    ColdRecord,
}
pub(crate) struct BatchReadRequest<'a> {
    pub(crate) path: &'a str,
    pub(crate) kind: BatchReadKind,
}
pub(crate) enum BatchReadObservation<'a> {
    CurrentLayout(&'a layout::CurrentPackedLayoutProof<'a>),
    ColdRecord {
        path: &'a str,
        bytes: &'a [u8],
        digest: &'a str,
    },
}
pub(crate) fn with_current_replacement_batch(
    state: &Path,
    requests: &[BatchReadRequest<'_>],
    m: &str,
    mut observe: impl for<'a> FnMut(BatchReadObservation<'a>, &dyn Fn() -> Result<()>) -> Result<()>,
) -> Result<usize> {
    ensure!(
        (1..=8).contains(&requests.len()),
        "packed batch observation bound"
    );
    let mut names = BTreeSet::new();
    ensure!(
        requests
            .iter()
            .all(|r| valid_batch_path(r.path) && names.insert(r.path.to_ascii_lowercase())),
        "packed batch path alias"
    );
    let (public, key, p, base, prior_digest) = open_prior(state, m)?;
    let wire = read_held(&base.state.join(PROFILE))?;
    let profile: ReplacementProfile = key.open(DOMAIN, "2", &wire)?;
    let a = AuthorityReplacement::new(base, profile, &prior_digest)?;
    a.set_pin(&wire)?;
    let session = FreshPackedCatalog::open(
        &a.base.repository,
        public.binding.clone(),
        &public.repo_id,
        &a,
        &key,
    )?;
    session.verify_replacement_scope(&a.profile.scope, &a.profile.sources)?;
    let anchors =
        session.current_replacement_layout_anchors(&a.profile.scope, &a.profile.sources)?;
    let mut planned = Vec::new();
    // A historical cold record may remain readable, but a retired one-member
    // cohort cannot claim current Pack display. Preflight rejects before KDF.
    for request in requests {
        let source = a
            .profile
            .sources
            .iter()
            .find(|s| s.path == request.path)
            .context("packed batch observation path not selected")?;
        let selected = ReplacementSelected {
            session: &session,
            path: request.path.into(),
            id: source.logical_id.clone(),
        };
        let expected = selected
            .current_selected()?
            .context("packed batch selected owner absent")?;
        if request.kind == BatchReadKind::CurrentLayout {
            let current = anchors
                .iter()
                .filter(|v| {
                    v.pack.id == expected.anchor.pack.id
                        && v.pack_manifest_generation == expected.anchor.pack_manifest_generation
                        && v.sealed_manifest_digest == expected.anchor.sealed_manifest_digest
                })
                .count();
            ensure!(
                current >= 2,
                "packed batch layout lacks current sibling cohort"
            );
        }
        planned.push((request, source, expected));
    }
    let profile_digest = hash(&wire);
    let mut codec = None;
    let mut count = 0usize;
    // The request list is preflighted as a whole, but callbacks run one at
    // a time. A later error does not reverse prior callback side effects;
    // only a successful return reports the completed count.
    for (request, source, expected) in planned {
        a.current()?;
        session.verify_replacement_scope(&a.profile.scope, &a.profile.sources)?;
        let selected = ReplacementSelected {
            session: &session,
            path: request.path.into(),
            id: source.logical_id.clone(),
        };
        ensure!(
            selected.current_selected()?.as_ref() == Some(&expected),
            "packed batch owner changed before item"
        );
        if codec.is_none() {
            codec = Some(DataPackKeySuite::new(
                m,
                &public.parameters,
                &public.binding,
                p.encrypted,
            )?);
        }
        let codec = codec.as_ref().context("packed batch codec unavailable")?;
        match request.kind {
            BatchReadKind::CurrentLayout => layout::with_proof(
                &session,
                &selected,
                codec,
                &a.base.workspace,
                &p.workspace_id,
                &profile_digest,
                source,
                &anchors,
                |proof, recheck| observe(BatchReadObservation::CurrentLayout(proof), recheck),
            )?,
            BatchReadKind::ColdRecord => {
                let read = || {
                    read_selected_packed_data(
                        &selected,
                        &session.base,
                        codec,
                        &public.repo_id,
                        &a.profile.scope.binding_id,
                        2,
                        request.path,
                        &source.logical_id,
                    )
                };
                let bytes = zeroize::Zeroizing::new(read()?);
                ensure!(
                    bytes.len() as u64 == source.bytes && hash(&bytes) == source.digest,
                    "packed batch cold record differs"
                );
                let recheck = || -> Result<()> {
                    a.current()?;
                    session.verify_replacement_scope(&a.profile.scope, &a.profile.sources)?;
                    ensure!(
                        selected.current_selected()?.as_ref() == Some(&expected)
                            && zeroize::Zeroizing::new(read()?).as_slice() == bytes.as_slice(),
                        "packed batch cold record drift"
                    );
                    Ok(())
                };
                recheck()?;
                observe(
                    BatchReadObservation::ColdRecord {
                        path: request.path,
                        bytes: bytes.as_slice(),
                        digest: &source.digest,
                    },
                    &recheck,
                )?;
                recheck()?;
            }
        }
        count += 1;
        a.current()?;
        session.verify_replacement_scope(&a.profile.scope, &a.profile.sources)?;
    }
    // Existing cipher values remain private local values, dropped on every success/error path; derived temporary key and our cold-read buffers use existing zeroization, no new cipher zeroization guarantee.
    Ok(count)
}
#[cfg(test)]
#[test]
fn marker2_same_owner_batch_layout_and_cold_record_equivalence_and_rejection() -> Result<()> {
    let root = tempfile::tempdir()?.keep().canonicalize()?;
    let w = root.join("w");
    let folder = w.join("Docs");
    let state = root.join("s");
    let parent = root.join("p");
    let output = root.join("o");
    for p in [&w, &folder, &state, &parent, &output] {
        security::create_private(p)?;
    }
    for n in 1u8..=3 {
        write_once(&folder.join(format!("{n}.bin")), &vec![n; 8192])?;
    }
    let repo = parent.join("r");
    let master = "synthetic packed same owner batch";
    let first = put_batch_with_master(
        &state,
        &w,
        &repo,
        "Docs".into(),
        vec!["1.bin".into(), "2.bin".into(), "3.bin".into()],
        8 * 1024 * 1024,
        Format::Gzip,
        true,
        true,
        master,
    )?;
    let ch = first["verified"]["catalog_seal_digest"]
        .as_str()
        .context("catalog")?;
    let bh = first["verified"]["baseline_seal_digest"]
        .as_str()
        .context("baseline")?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(folder.join("1.bin"))?;
    f.write_all(&[9])?;
    f.sync_all()?;
    drop(f);
    let changed = fs::read(folder.join("1.bin"))?;
    let committed = put_with_master(&state, "1.bin", "2.bin", ch, bh, true, master)?;
    ensure!(
        committed["status"] == "committed_baseline_observed",
        "fixture replacement"
    );
    let mut count = 0;
    let req = [
        BatchReadRequest {
            path: "Docs/1.bin",
            kind: BatchReadKind::CurrentLayout,
        },
        BatchReadRequest {
            path: "Docs/2.bin",
            kind: BatchReadKind::ColdRecord,
        },
        BatchReadRequest {
            path: "Docs/3.bin",
            kind: BatchReadKind::ColdRecord,
        },
    ];
    let began = std::time::Instant::now();
    let n = with_current_replacement_batch(&state, &req, master, |o, recheck| {
        match o {
            BatchReadObservation::CurrentLayout(p) => {
                assert_eq!(p.path(), "Docs/1.bin");
                assert_eq!(p.source_digest(), hash(&changed));
                assert_eq!(p.pack_members(), 2);
                assert_eq!(p.catalog_generation(), 2);
            }
            BatchReadObservation::ColdRecord {
                path,
                bytes,
                digest,
            } => {
                let expected = if path == "Docs/2.bin" { 2 } else { 3 };
                assert_eq!(bytes, &vec![expected; 8192]);
                assert_eq!(digest, hash(bytes));
            }
        }
        recheck()?;
        count += 1;
        Ok(())
    })?;
    assert_eq!(n, 3);
    assert_eq!(count, 3);
    let batch_ms = began.elapsed().as_millis();
    let begin = std::time::Instant::now();
    let mut separate = 0;
    with_current_replacement_layout(&state, "Docs/1.bin", master, |p, r| {
        assert_eq!(p.source_digest(), hash(&changed));
        separate += 1;
        r()
    })?;
    for n in [2u8, 3] {
        let path = format!("Docs/{n}.bin");
        let dst = output.join(format!("{n}.bin"));
        read_with_master(&state, &path, &dst, true, master)?;
        assert_eq!(fs::read(dst)?, vec![n; 8192]);
        separate += 1;
    }
    assert_eq!(separate, 3);
    println!("PACKED_BATCH_OWNER_TIMING batch_ms={batch_ms} independent_open_ms={} (cold read output I/O differs)",begin.elapsed().as_millis());
    let mut observed = 0;
    let missing = [
        BatchReadRequest {
            path: "Docs/1.bin",
            kind: BatchReadKind::ColdRecord,
        },
        BatchReadRequest {
            path: "Docs/outside.bin",
            kind: BatchReadKind::ColdRecord,
        },
    ];
    assert!(
        with_current_replacement_batch(&state, &missing, master, |_, _| {
            observed += 1;
            Ok(())
        })
        .is_err()
    );
    assert_eq!(observed, 0);
    let stale = [BatchReadRequest {
        path: "Docs/3.bin",
        kind: BatchReadKind::CurrentLayout,
    }];
    assert!(
        with_current_replacement_batch(&state, &stale, master, |_, _| {
            observed += 1;
            Ok(())
        })
        .is_err()
    );
    assert_eq!(observed, 0);
    let duplicate = [
        BatchReadRequest {
            path: "Docs/1.bin",
            kind: BatchReadKind::ColdRecord,
        },
        BatchReadRequest {
            path: "docs/1.bin",
            kind: BatchReadKind::ColdRecord,
        },
    ];
    assert!(
        with_current_replacement_batch(&state, &duplicate, master, |_, _| {
            observed += 1;
            Ok(())
        })
        .is_err()
    );
    assert_eq!(observed, 0);
    assert!(
        with_current_replacement_batch(&state, &req, "wrong synthetic master", |_, _| {
            observed += 1;
            Ok(())
        })
        .is_err()
    );
    assert_eq!(observed, 0);
    assert!(
        with_current_replacement_batch(&state, &req, master, |_, _| anyhow::bail!(
            "fixture abort callback"
        ))
        .is_err()
    );
    assert_eq!(repository::latest(&repo.join("catalog-generations"))?, 2);
    Ok(())
}
pub(super) fn verify_idle_wake_scope(
    base: &BatchAuthority,
    prior_digest: &str,
    changed: &str,
    sibling: &str,
    ch: &str,
    bh: &str,
    expected: &str,
) -> Result<()> {
    ensure!(
        leaf_pair(changed, sibling) && digest(ch) && digest(bh),
        "marker2 idle replacement scope"
    );
    let id = |leaf: &str| -> Result<String> {
        let path = format!("{}/{}", base.folder, leaf);
        Ok(base
            .selected
            .iter()
            .find(|(p, _)| p == &path)
            .context("marker2 idle exact selected leaf")?
            .1
            .clone())
    };
    let scope = ReplacementScope {
        repo_id: base.repo.clone(),
        binding_id: cloudsync_formats::repository_key_codec::pack_binding(&base.binding)?,
        prior_catalog: ch.into(),
        prior_baseline: bh.into(),
        changed_id: id(changed)?,
        sibling_id: id(sibling)?,
    };
    ensure!(
        ordinary_scope_digest(prior_digest, &scope)? == expected,
        "marker2 idle replacement grant digest drift"
    );
    Ok(())
}
