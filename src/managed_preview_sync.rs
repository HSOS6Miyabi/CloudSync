//! Explicit, one-pass managed preview publication. Reading only consumes
//! authenticated catalog metadata, a sealed stamp and immutable pack ranges.
use super::*;
use crate::desktop_preview::{Preview, ProfileBinding, Version};
use crate::local_managed_repository::{
    AuthenticatedManagedPreviewWitness, ManagedNativePreviewWorkerGrant, ManagedPreviewIndex,
    ManagedPreviewScope, ManagedPreviewWitness,
};
use crate::preview_pack::CurrentPreview;
use std::collections::BTreeMap;

#[cfg(test)]
thread_local!{static FIXTURE_SCOPE_PREVIEW:std::cell::RefCell<Option<(crate::managed_scope_gate::ManagedScopeGate,Vec<String>,&'static str,Vec<serde_json::Value>)>>=const{std::cell::RefCell::new(None)};}
#[cfg(test)]
pub(super) fn fixture_scope_preview_phase(phase:&'static str){FIXTURE_SCOPE_PREVIEW.with(|slot|{if let Some((_,_,current,_))=slot.borrow_mut().as_mut(){*current=phase;}});}
#[cfg(test)]
fn fixture_scope_preview_failure(err:&anyhow::Error){
    FIXTURE_SCOPE_PREVIEW.with(|slot|{if let Some((_,_,phase,failures))=slot.borrow_mut().as_mut(){
        assert!(failures.len()<16,"scoped preview diagnostic limit");
        let mut categories=Vec::new();let mut os_codes=Vec::new();
        for cause in err.chain().take(8){
            if let Some(io)=cause.downcast_ref::<std::io::Error>(){if let Some(code)=io.raw_os_error(){os_codes.push(code);}}
            let category=match cause.to_string().as_str(){
                "managed publication item unavailable"=>"publication_item_unavailable",
                "managed publication item scope mismatch"=>"publication_item_scope_mismatch",
                "managed publication grant unavailable"=>"publication_grant_unavailable",
                "managed publication grant/key/head mismatch"=>"publication_grant_key_head_mismatch",
                "preview source identity/residency changed"=>"source_identity_residency_changed",
                "preview ancestor changed"=>"source_ancestor_changed",
                "preview source not fully local"=>"source_not_local",
                "managed directory must be owned by current user"=>"private_directory_owner_mismatch",
                "managed file must be owned by current user"=>"private_file_owner_mismatch",
                "invalid or oversized encoded preview"=>"invalid_preview_image",
                "preview publication superseded"=>"publication_superseded",
                "preview source timestamp changed"=>"source_timestamp_changed",
                _=>"unclassified",
            };categories.push(category);
        }
        failures.push(serde_json::json!({"phase":*phase,"categories":categories,"os_codes":os_codes}));
    }});
}
const EDGE: u32 = 256;
const POLICY: &str = "CloudSync/managed-local/resident-only/preview-v1";

struct PassItem<'a> {
    lease: Option<resident_owner::ItemLease<'a>>,
    session: &'a ManagedSession,
    witness: ManagedPreviewWitness,
    policy: String,
    write: Option<ManagedPreviewPublicationGrant>,
}
impl AuthenticatedManagedPreviewWitness for PassItem<'_> {
    fn current_witness(
        &self,
        scope: &ManagedPreviewScope,
        path: &str,
    ) -> Option<ManagedPreviewWitness> {
        let w = &self.witness;
        // ManagedPreviewIndex separately reloads and validates the exact live
        // catalog and grants at every observation. The session is borrowed
        // immutably for this invocation only.
        (&w.scope == scope
            && w.current.relative_path == path
            && scope.owner_session == self.session.preview_session_id
            && self.session.preview_gate_active()
            && self.session.authority.work_ok().is_ok())
        .then(|| w.clone())
    }
    fn current_native_worker_grant(
        &self,
        w: &ManagedPreviewWitness,
    ) -> Option<ManagedNativePreviewWorkerGrant> {
        if w != &self.witness {
            return None;
        }
        self.lease.as_ref()?.witness(w, &self.policy)
    }
}
impl ManagedPreviewPublicationAuthority for PassItem<'_> {
    fn current_publication_grant(
        &self,
        w: &ManagedPreviewWitness,
    ) -> Option<ManagedPreviewPublicationGrant> {
        let g = self.write.as_ref()?;
        (g.witness == *w && g.active_policy_digest == self.policy).then(|| g.clone())
    }
}
pub fn supported_preview_media(path: &str) -> Option<bool> {
    media(path)
}
fn media(path: &str) -> Option<bool> {
    match Path::new(path)
        .extension()?
        .to_str()?
        .to_ascii_lowercase()
        .as_str()
    {
        "png" | "jpg" | "jpeg" => Some(false),
        "pdf" | "mp4" | "docx" | "xlsx" | "pptx" => Some(true),
        _ => None,
    }
}
fn policy_digest_for(native: bool, key_version: u32) -> Result<String> {
    Ok(
        blake3::hash(&serde_json::to_vec(&(POLICY, EDGE, native, key_version))?)
            .to_hex()
            .to_string(),
    )
}
fn stamp_context_for(
    policy: &str,
    logical_id: &str,
    content_version: &str,
    digest: &str,
    size: u64,
    path: &str,
    native_shared_ref: Option<[u8; 32]>,
) -> Result<String> {
    let ext = Path::new(path).extension().and_then(|e| e.to_str());
    if let Some(shared) = native_shared_ref {
        Ok(blake3::hash(&serde_json::to_vec(&(
            policy,
            logical_id,
            content_version,
            digest,
            size,
            ext,
            shared,
        ))?)
        .to_hex()
        .to_string())
    } else {
        Ok(blake3::hash(&serde_json::to_vec(&(
            policy,
            logical_id,
            content_version,
            digest,
            size,
            ext,
        ))?)
        .to_hex()
        .to_string())
    }
}
enum Outcome {
    Hit(Preview),
    Published,
}
#[derive(Clone)]
struct StampedHttpPreviewItem {
    current: CurrentPreview,
    native: bool,
    policy: String,
}
struct ResidentSessionHttpAuthority {
    scope: ManagedPreviewScope,
    repo_id: String,
    catalog_generation: u64,
    items: BTreeMap<String, StampedHttpPreviewItem>,
    host: Option<Box<dyn resident_owner::ResidentPreviewHost>>,
    gate: resident_owner::RevocationGate,
    fence: crate::immutable_pack::ObservedPreviewAuthority,
}
impl ResidentSessionHttpAuthority {
    fn acquire_read_lease(
        &self,
        entry: &StampedHttpPreviewItem,
    ) -> Option<resident_owner::ItemLease<'_>> {
        let host = self.host.as_deref()?;
        let c = &entry.current;
        let req = resident_owner::ItemRequest {
            session: self.scope.owner_session.clone(),
            epoch: self.scope.owner_epoch.clone(),
            repository: self.repo_id.clone(),
            workspace_identity: self.scope.profile.root_identity.clone(),
            catalog_generation: self.catalog_generation,
            key_version: c.key_version,
            policy_digest: entry.policy.clone(),
            path: c.relative_path.clone(),
            logical_id: c.logical_id.clone(),
            content_version: c.content_version.clone(),
            directory_id: c.directory_id.clone(),
            parent_id: c.parent_id.clone(),
            digest: c.source.hash.clone(),
            size: c.source.size,
            publish: false,
        };
        resident_owner::ItemLease::acquire(host, req).ok()
    }
}
impl AuthenticatedManagedPreviewWitness for ResidentSessionHttpAuthority {
    fn current_witness(
        &self,
        scope: &ManagedPreviewScope,
        path: &str,
    ) -> Option<ManagedPreviewWitness> {
        if scope != &self.scope || !self.fence.check(|| self.gate.is_active()) {
            return None;
        }
        let entry = self.items.get(path)?;
        if entry.native && self.acquire_read_lease(entry).is_none() {
            return None;
        }
        Some(ManagedPreviewWitness {
            scope: self.scope.clone(),
            repo_id: self.repo_id.clone(),
            catalog_generation: self.catalog_generation,
            current: entry.current.clone(),
        })
    }
    fn current_native_worker_grant(
        &self,
        w: &ManagedPreviewWitness,
    ) -> Option<ManagedNativePreviewWorkerGrant> {
        if w.scope != self.scope
            || w.repo_id != self.repo_id
            || w.catalog_generation != self.catalog_generation
            || !self.fence.check(|| self.gate.is_active())
        {
            return None;
        }
        let entry = self.items.get(&w.current.relative_path)?;
        if !entry.native || entry.current != w.current {
            return None;
        }
        let lease = self.acquire_read_lease(entry)?;
        lease.witness(w, &entry.policy)
    }
}
impl ManagedPreviewHttpSessionAuthority for ResidentSessionHttpAuthority {
    fn current_scope(
        &self,
        facts: &ManagedPreviewSessionFacts,
    ) -> Option<ManagedPreviewScope> {
        if !self.fence.check(|| self.gate.is_active()) {
            return None;
        }
        (facts.repo_id == self.repo_id
            && facts.catalog_generation == self.catalog_generation
            && matching_preview_scope(facts, &self.scope))
        .then(|| self.scope.clone())
    }
}
/// Holds the qualified local Worker deployment for exactly one authenticated
/// ManagedSession. Dropping it revokes the same gate observed by the host
/// before the deployment is torn down.
#[cfg(feature = "resident-preview-worker")]
pub struct ManagedNativePreviewActivation {
    session: ManagedSession,
    gate: resident_owner::RevocationGate,
    _deployment: resident_owner::QualifiedWorkerDeployment,
}
#[cfg(feature = "resident-preview-worker")]
impl ManagedNativePreviewActivation {
    pub fn session(&self) -> &ManagedSession { &self.session }
    pub fn revoke(&self) { self.gate.revoke(); }
}
#[cfg(feature = "resident-preview-worker")]
impl Drop for ManagedNativePreviewActivation {
    fn drop(&mut self) {
        self.gate.revoke();
        self.session.preview_worker.take();
    }
}
impl ManagedSession {
    /// Explicit product-host activation, with an independently issued grant
    /// and a live owner gate. Merely opening the user's repository does not
    /// activate it. No change to ordinary image or previously qualified host
    /// APIs; the owner is responsible for observing policy revocation.
    #[cfg(feature = "resident-preview-worker")]
    pub fn activate_signed_native_preview(
        mut self,
        grant: &resident_owner::SharedNativePublicationGrant,
        gate: resident_owner::RevocationGate,
        install_parent: &std::path::Path,
        profile_name: &str,
        package_generation: u64,
        budgets: resident_owner::WorkerResourceBudgets,
    ) -> Result<ManagedNativePreviewActivation> {
        let boundary = self.preview_session_boundary()?;
        ensure!(boundary.checked_facts()?.repo_id == grant.repository,
            "native preview owner grant belongs to a different repository");
        ensure!(self.preview_worker.is_none() && gate.is_active(),
            "native preview owner activation unavailable");
        let deployment = resident_owner::QualifiedWorkerDeployment::provision_signed_machine(
            install_parent, profile_name, grant, package_generation, budgets)?;
        boundary.checked_facts()?;
        let host = deployment.host(gate.clone())?;
        self.bind_gated_preview_host(Box::new(host), &gate)?;
        Ok(ManagedNativePreviewActivation { session: self, gate, _deployment: deployment })
    }
    pub fn open_with_preview_host(
        state: &Path,
        host: Box<dyn resident_owner::ResidentPreviewHost>,
    ) -> Result<Self> {
        let mut session = Self::open(state)?;
        session.preview_worker = Some(host);
        Ok(session)
    }
    pub fn open_with_preview_host_and_gate(
        state: &Path,
        host: Box<dyn resident_owner::ResidentPreviewHost>,
        gate: resident_owner::RevocationGate,
    ) -> Result<Self> {
        ensure!(gate.is_active(), "managed preview session gate already revoked");
        let mut session = Self::open(state)?;
        session.bind_gated_preview_host(host, &gate)?;
        Ok(session)
    }
    /// Both explicit host entrypoints must share the same observed gate for
    /// renderer publication and the session's preview read/status routes.
    /// Ordinary ungated content synchronization remains independent.
    fn bind_gated_preview_host(
        &mut self,
        host: Box<dyn resident_owner::ResidentPreviewHost>,
        gate: &resident_owner::RevocationGate,
    ) -> Result<()> {
        ensure!(self.preview_worker.is_none() && self.preview_gate.is_none() && gate.is_active(),
            "managed preview session gate or host unavailable");
        self.preview_worker = Some(host);
        self.preview_gate = Some((gate.clone(), crate::immutable_pack::ObservedPreviewAuthority::default()));
        Ok(())
    }
    fn preview_gate_active(&self) -> bool {
        self.preview_gate
            .as_ref()
            .is_none_or(|(gate, fence)| fence.check(|| gate.is_active()))
    }
    fn ensure_preview_gate_active(&self) -> Result<()> {
        ensure!(self.preview_gate_active(), "managed preview session authority revoked");
        Ok(())
    }
    /// Session-bound, side-effect-free inspection of the optional deployment.
    /// A signed executable alone never grants native preview publication.
    pub fn native_preview_deployment_status(&self) -> Result<serde_json::Value> {
        self.ensure_preview_gate_active()?;
        let boundary = self.preview_session_boundary()?;
        boundary.checked_facts()?;
        #[cfg(feature = "resident-preview-worker")]
        let status = resident_owner::machine_worker_status().as_str();
        #[cfg(not(feature = "resident-preview-worker"))]
        let status = "native_worker_not_compiled";
        boundary.checked_facts()?;
        Ok(serde_json::json!({
            "schema": 1,
            "image_previews_available": true,
            "native_worker_ready": false,
            "native_worker_status": status,
            "independent_owner_policy_required": true
        }))
    }
    pub fn preview_catalog_snapshot_entries(
        &self,
    ) -> Result<BTreeMap<String, crate::model::Entry>> {
        let (entries, _, _) = self.collect_stamped_http_items(None)?;
        Ok(entries)
    }
    /// Read-only inspection of the authenticated repository's current packed
    /// preview manifest, directory-grouped pack records, and `global_prune_plan`
    /// reclamation eligibility across historical vs active pack descriptors.
    pub fn inspect_preview_pack_summary(&self) -> Result<serde_json::Value> {
        self.ensure_preview_gate_active()?;
        let boundary = self.preview_session_boundary()?;
        let facts = boundary.checked_facts()?;
        let p = &self.profile;
        let repo = LocalManagedRepository::open(
            &p.repository,
            p.public.binding.clone(),
            &p.public.repo_id,
            &self.authority,
        )?;
        let binding_id = crate::repository_key_codec::pack_binding(&facts.binding)?;
        let mut live_paths = BTreeMap::new();
        repo.for_each_current_preview_catalog_metadata(
            &self.keys.catalog, facts.catalog_generation, |_| true, |meta| {
                live_paths.insert(meta.logical_id().to_owned(), meta.path().to_owned());
                Ok(())
            },
        )?;
        let pack_gen = repo.latest_pack()?;
        if pack_gen == 0 {
            return Ok(serde_json::json!({
                "catalog_generation": facts.catalog_generation,
                "pack_generation": 0,
                "entries": [],
                "packs": [],
                "prune_plan": { "whole_dead": [], "repack_count": 0, "remaining_dead": 0 }
            }));
        }
        let mut all_packs = BTreeMap::new();
        for g in 1..=pack_gen {
            let m = crate::immutable_pack::load_manifest(&repo, &binding_id, g, &self.keys.manifest)?;
            for (pid, info) in m.packs {
                all_packs.entry(pid).or_insert(info);
            }
        }
        let head = crate::immutable_pack::load_manifest(&repo, &binding_id, pack_gen, &self.keys.manifest)?;
        let plan = crate::immutable_pack::global_prune_plan(
            &all_packs,
            std::slice::from_ref(&head),
            true,
            0,
            64 * 1024 * 1024,
            64 * 1024 * 1024,
        )?;
        let entries: Vec<serde_json::Value> = head
            .entries
            .iter()
            .map(|(k, e)| {
                let logical_id = k.strip_prefix("preview:").unwrap_or(k);
                let pack_len = head.packs.get(&e.pack_id).map_or(0, |pi| pi.len);
                serde_json::json!({
                    "key": k,
                    "logical_id": logical_id,
                    "live_path": live_paths.get(logical_id),
                    "pack_id": e.pack_id,
                    "pack_len": pack_len,
                    "offset": e.offset,
                    "stored_len": e.stored_len,
                    "logical_revision": e.identity.logical_revision,
                    "directory_id": e.identity.directory_id,
                    "parent_id": e.placement.parent_id,
                    "source_version": e.identity.source_version,
                    "encrypted": e.identity.encrypted,
                })
            })
            .collect();
        let packs: Vec<serde_json::Value> = head
            .packs
            .values()
            .map(|pi| {
                serde_json::json!({
                    "pack_id": pi.id,
                    "len": pi.len,
                    "payload_len": pi.payload_len,
                    "directory_id": pi.class.directory_id,
                })
            })
            .collect();
        boundary.checked_facts()?;
        Ok(serde_json::json!({
            "repository_id": facts.repo_id,
            "catalog_generation": facts.catalog_generation,
            "pack_generation": pack_gen,
            "all_historical_pack_count": all_packs.len(),
            "entries": entries,
            "packs": packs,
            "prune_plan": {
                "whole_dead": plan.whole_dead,
                "repack_count": plan.repack.len(),
                "remaining_dead": plan.remaining_dead,
                "remaining_payload": plan.remaining_payload,
            }
        }))
    }
    pub fn into_resident_thumbnail_http_host(
        mut self,
        server: crate::server::Server,
        profile_name: Option<&str>,
        gate: resident_owner::RevocationGate,
    ) -> Result<ManagedPreviewHttpHost> {
        ensure!(gate.is_active(), "resident thumbnail HTTP gate already revoked");
        ensure!(
            server.w.root == self.profile.workspace,
            "resident thumbnail server workspace mismatch"
        );
        let (entries, scope, items) = self.collect_stamped_http_items(profile_name)?;
        server
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("server index lock unavailable"))?
            .observe_scan(entries)?;
        let host = self.preview_worker.take();
        let repo_id = self.profile.public.repo_id.clone();
        let catalog_generation = scope.owner_generation;
        let owner = ResidentSessionHttpAuthority {
            scope,
            repo_id,
            catalog_generation,
            items,
            host,
            gate,
            fence: crate::immutable_pack::ObservedPreviewAuthority::default(),
        };
        self.into_authorized_thumbnail_host(server, owner)
    }
    fn collect_stamped_http_items(
        &self,
        profile_name: Option<&str>,
    ) -> Result<(
        BTreeMap<String, crate::model::Entry>,
        ManagedPreviewScope,
        BTreeMap<String, StampedHttpPreviewItem>,
    )> {
        let boundary = self.preview_session_boundary()?;
        let facts = boundary.checked_facts()?;
        let p = &self.profile;
        let repo = LocalManagedRepository::open(
            &p.repository,
            p.public.binding.clone(),
            &p.public.repo_id,
            &self.authority,
        )?;
        ensure!(
            repo.catalog_latest(&self.keys.catalog)? == facts.catalog_generation,
            "preview catalog generation changed"
        );
        let epoch = random_id()?;
        let profile = ProfileBinding {
            profile: profile_name
                .filter(|s| !s.is_empty())
                .unwrap_or(&facts.repo_id)
                .to_owned(),
            root_identity: facts.workspace_id.clone(),
        };
        let scope = ManagedPreviewScope {
            profile: profile.clone(),
            owner_session: facts.session_id.clone(),
            owner_epoch: epoch.clone(),
            owner_generation: facts.catalog_generation,
            active_policy_generation: 1,
            active_policy_revision: 1,
            key_version: facts.key_version,
        };
        let binding_id = crate::repository_key_codec::pack_binding(&facts.binding)?;
        let mut snapshot_entries = BTreeMap::new();
        let mut stamped_items = BTreeMap::new();
        repo.for_each_current_preview_catalog_metadata(
            &self.keys.catalog,
            facts.catalog_generation,
            |path| media(path).is_some() && crate::desktop_preview::valid_path(path) && !reserved_index(path),
            |item| {
                let path = item.path();
                let native = media(path).context("preview snapshot media changed")?;
                let policy = policy_digest_for(native, facts.key_version)?;
                let shared_ref = if native {
                    let Some(host) = self.preview_worker.as_deref() else {
                        return Ok(());
                    };
                    let req = resident_owner::ItemRequest {
                        session: facts.session_id.clone(),
                        epoch: epoch.clone(),
                        repository: facts.repo_id.clone(),
                        workspace_identity: facts.workspace_id.clone(),
                        catalog_generation: facts.catalog_generation,
                        key_version: facts.key_version,
                        policy_digest: policy.clone(),
                        path: path.to_owned(),
                        logical_id: item.logical_id().into(),
                        content_version: item.content_version().into(),
                        directory_id: item.directory_id().into(),
                        parent_id: item.parent_id().into(),
                        digest: item.digest().into(),
                        size: item.size(),
                        publish: false,
                    };
                    let Ok(lease) = resident_owner::ItemLease::acquire(host, req) else {
                        return Ok(());
                    };
                    Some(lease.shared_reference())
                } else {
                    None
                };
                let context = stamp_context_for(
                    &policy,
                    item.logical_id(),
                    item.content_version(),
                    item.digest(),
                    item.size(),
                    path,
                    shared_ref,
                )?;
                let Some((modified_ns, stamp_policy)) =
                    repo.preview_stamp(&self.keys.catalog, &context)?
                else {
                    return Ok(());
                };
                if stamp_policy != policy {
                    return Ok(());
                }
                let current = CurrentPreview {
                    profile: profile.clone(),
                    relative_path: path.to_owned(),
                    binding_id: binding_id.clone(),
                    logical_id: item.logical_id().into(),
                    content_version: item.content_version().into(),
                    directory_id: item.directory_id().into(),
                    parent_id: item.parent_id().into(),
                    source: Version {
                        modified: modified_ns.to_string(),
                        size: item.size(),
                        hash: item.digest().into(),
                    },
                    policy_revision: 1,
                    key_version: facts.key_version,
                    renderer_version: 1,
                    max_edge: EDGE,
                    self_hosted: true,
                };
                snapshot_entries.insert(
                    path.to_owned(),
                    crate::model::Entry {
                        kind: "file".into(),
                        hash: item.digest().into(),
                        size: item.size(),
                        modified: modified_ns,
                        ..Default::default()
                    },
                );
                stamped_items.insert(
                    path.to_owned(),
                    StampedHttpPreviewItem {
                        current,
                        native,
                        policy,
                    },
                );
                Ok(())
            },
        )?;
        boundary.checked_facts()?;
        Ok((snapshot_entries, scope, stamped_items))
    }
    pub(super) fn sync_with_previews(&self) -> Result<serde_json::Value> {
        let report = self.sync_once()?;
        // Content may already be committed. Scope/lock uncertainty refuses
        // the preview phase without misreporting the completed content pass.
        let _scope = match self.ordinary_preview_fence(){
            Ok(lease)=>lease,
            Err(_)=>{let mut result=serde_json::to_value(&report)?;result["previews"]=serde_json::json!({"published":0,"hits":0,"deferred":0,"scan_complete":false});return Ok(result)}
        };
        #[cfg(test)] {self.preview_after_sync(report,None)}
        #[cfg(not(test))] {self.preview_after_sync(report)}
    }
    #[cfg(test)]
    pub(super) fn fixture_preview_under_sync_lock(&self,selection:crate::allow_roots::Selection,report:super::managed_sync::SyncReport,
        verify_admission:&dyn Fn(&str)->Result<bool>)->Result<serde_json::Value>{
        use crate::managed_scope_gate::ManagedScopeGate;
        let witness=ManagedScopeGate::checked(Some(selection))?;
        struct Reset;
        impl Drop for Reset{fn drop(&mut self){FIXTURE_SCOPE_PREVIEW.with(|slot|{slot.borrow_mut().take();});}}
        ensure!(FIXTURE_SCOPE_PREVIEW.with(|slot|slot.borrow().is_none()),"scoped preview fixture already armed");
        FIXTURE_SCOPE_PREVIEW.with(|slot|{slot.replace(Some((witness,Vec::new(),"armed",Vec::new())));});
        let _reset=Reset;
        let result=self.preview_after_sync(report,Some(verify_admission))?;
        let (calls,failures)=FIXTURE_SCOPE_PREVIEW.with(|slot|slot.borrow().as_ref().map(|(_,paths,_,failures)|(paths.clone(),failures.clone()))).context("scoped preview fixture missing observation")?;
        Ok(serde_json::json!({"report":result,"preview_calls":calls,"preview_failure_diagnostics":failures}))
    }
    fn preview_after_sync(&self,report:super::managed_sync::SyncReport,#[cfg(test)] verify_admission:Option<&dyn Fn(&str)->Result<bool>>)->Result<serde_json::Value>{
        let mut result = serde_json::to_value(&report)?;
        let (mut published, mut hits, mut deferred) = (0usize, 0usize, 0usize);
        // A preview failure must not roll back or falsely report failure of a
        // committed content sync. A separate pass can retry after interruption.
        let pass = (|| -> Result<()> {
            let p = &self.profile;
            let repo = LocalManagedRepository::open(
                &p.repository,
                p.public.binding.clone(),
                &p.public.repo_id,
                &self.authority,
            )?;
            let generation = repo.catalog_latest(&self.keys.catalog)?;
            for f in repo.read_catalog(generation, &self.keys.catalog)?.files() {
                // Controlled scope fixture only; owner/session and version
                // checks in preview_item remain unchanged once admitted.
                #[cfg(test)]
                if let Some(verify)=verify_admission{if !verify(&f.path)?{continue}}
                if media(&f.path).is_none() {
                    continue;
                }
                if report.conflicts.contains(&f.path) || report.deferred.contains(&f.path) {
                    deferred += 1;
                    continue;
                }
                match self.preview_item(&f.path, true) {
                    Ok(Outcome::Published) => published += 1,
                    Ok(Outcome::Hit(_)) => hits += 1,
                    Err(err) => {
                        #[cfg(test)] fixture_scope_preview_failure(&err);
                        #[cfg(not(test))] let _=err;
                        deferred += 1;
                    },
                }
                #[cfg(test)]
                if let Some(verify)=verify_admission{ensure!(verify(&f.path)?,"scoped preview item admission changed");}
            }
            Ok(())
        })();
        result["previews"] = serde_json::json!({"published":published,"hits":hits,"deferred":deferred,"scan_complete":pass.is_ok()});
        Ok(result)
    }
    /// Read-only, no sync, fallback, workspace file read or publication.
    pub fn read_packed_preview(&self, path: &str) -> Result<Preview> {
        match self.preview_item(path, false)? {
            Outcome::Hit(p) => Ok(p),
            Outcome::Published => anyhow::bail!("unexpected preview write"),
        }
    }
    /// Bounded, read-only wire result for the explicit product CLI endpoint.
    /// There is no fallback rendering, hydration, or raw source access.
    pub fn read_packed_preview_json(&self, path: &str) -> Result<serde_json::Value> {
        use base64::Engine;
        let preview = self.read_packed_preview(path)?;
        ensure!(
            preview.source == crate::desktop_preview::Source::Cloud
                && preview.bytes.len() <= crate::desktop_preview::MAX_PREVIEW_BYTES,
            "unexpected packed preview result"
        );
        Ok(serde_json::json!({
            "schema":1,
            "source":"cloud",
            "mime":preview.mime,
            "width":preview.width,
            "height":preview.height,
            "version":{"modified":preview.version.modified,"size":preview.version.size,"hash":preview.version.hash},
            "image_base64":base64::engine::general_purpose::STANDARD.encode(&preview.bytes)
        }))
    }
    /// Native qualification is per item, not inferred from the compiled
    /// feature or the existence of a local executable.
    pub fn packed_preview_capabilities(&self) -> Result<serde_json::Value> {
        self.ensure_preview_gate_active()?;
        self.preview_session_boundary()?.checked_facts()?;
        let has_host = self.preview_worker.is_some();
        Ok(serde_json::json!({
            "schema":1,
            "read_only":true,
            "image_extensions":["png","jpg","jpeg"],
            "native_extensions":["pdf","mp4","docx","xlsx","pptx"],
            "native_worker_compiled":cfg!(feature = "resident-preview-worker"),
            "native_worker_ready":false,
            "native_worker_status":if has_host {"item_authorization_required"} else {"authenticated_host_required"}
        }))
    }
    fn preview_item(&self, path: &str, publish: bool) -> Result<Outcome> {
        #[cfg(test)]
        FIXTURE_SCOPE_PREVIEW.with(|slot|{if let Some((gate,paths,phase,_))=slot.borrow_mut().as_mut(){assert!(publish&&gate.file(path,false).unwrap(),"scoped fixture attempted excluded preview_item");paths.push(path.to_owned());*phase="admission";}});
        self.ensure_preview_gate_active()?;
        let native = media(path).context("unsupported preview type")?;
        ensure!(
            crate::desktop_preview::valid_path(path) && !reserved_index(path),
            "invalid preview path"
        );
        #[cfg(not(all(windows, feature = "resident-preview-worker")))]
        ensure!(!(native && publish), "resident worker unavailable");
        ensure!(
            !native || self.preview_worker.is_some(),
            "resident worker owner unavailable"
        );
        #[cfg(test)] fixture_scope_preview_phase("session_boundary");
        let boundary = self.preview_session_boundary()?;
        let facts = boundary.checked_facts()?;
        let p = &self.profile;
        let repo = LocalManagedRepository::open(
            &p.repository,
            p.public.binding.clone(),
            &p.public.repo_id,
            &self.authority,
        )?;
        #[cfg(test)] fixture_scope_preview_phase("catalog_metadata");
        let item = repo
            .current_preview_catalog_metadata(&self.keys.catalog, facts.catalog_generation, path)?
            .context("explicit preview directory metadata unavailable")?;
        let policy = policy_digest_for(native, facts.key_version)?;
        let epoch = random_id()?;
        let lease = if native {
            let request = resident_owner::ItemRequest {
                session: facts.session_id.clone(),
                epoch: epoch.clone(),
                repository: facts.repo_id.clone(),
                workspace_identity: facts.workspace_id.clone(),
                catalog_generation: facts.catalog_generation,
                key_version: facts.key_version,
                policy_digest: policy.clone(),
                path: path.into(),
                logical_id: item.logical_id().into(),
                content_version: item.content_version().into(),
                directory_id: item.directory_id().into(),
                parent_id: item.parent_id().into(),
                digest: item.digest().into(),
                size: item.size(),
                publish,
            };
            Some(resident_owner::ItemLease::acquire(
                self.preview_worker
                    .as_deref()
                    .context("worker owner unavailable")?,
                request,
            )?)
        } else {
            None
        };
        let context = stamp_context_for(
            &policy,
            item.logical_id(),
            item.content_version(),
            item.digest(),
            item.size(),
            path,
            lease.as_ref().map(|l| l.shared_reference()),
        )?;
        #[cfg(test)] fixture_scope_preview_phase("stamp_read");
        let stamp = repo.preview_stamp(&self.keys.catalog, &context)?;
        let mut observed = None;
        let modified = match &stamp {
            Some((ns, digest)) => {
                ensure!(*digest == policy, "preview policy mismatch");
                *ns
            }
            None => {
                ensure!(publish, "no published preview stamp");
                #[cfg(all(windows, feature = "resident-preview-worker"))]
                if let Some(installation) = lease.as_ref() {
                    use crate::preview_pack::TrustedNativeWorkerProvision;
                    let reference = installation
                        .current_native_worker_reference()
                        .context("worker approval unavailable")?;
                    ensure!(
                        item.size() > 0
                            && item.size() <= reference.max_source_bytes.min(DATA_LIMIT),
                        "resident source exceeds approved limit"
                    );
                }
                // Metadata-only observation from a non-recall, pinned source.
                // render_verified independently hashes every byte before use.
                let mut file = p.workspace.clone();
                file.extend(path.split('/'));
                #[cfg(test)] fixture_scope_preview_phase("source_metadata");
                let mut lease = security::open_preview_metadata_read(&p.workspace, &file)?;
                let meta = lease.file().metadata()?;
                ensure!(meta.len() == item.size(), "preview size mismatch");
                let ns = u64::try_from(
                    meta.modified()?
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_nanos(),
                )?;
                lease.verify()?;
                observed = Some(lease);
                ns
            }
        };
        let profile = ProfileBinding {
            profile: facts.repo_id.clone(),
            root_identity: facts.workspace_id.clone(),
        };
        let scope = ManagedPreviewScope {
            profile: profile.clone(),
            owner_session: facts.session_id.clone(),
            owner_epoch: epoch,
            owner_generation: facts.catalog_generation,
            active_policy_generation: 1,
            active_policy_revision: 1,
            key_version: facts.key_version,
        };
        let current = CurrentPreview {
            profile,
            relative_path: path.into(),
            binding_id: crate::repository_key_codec::pack_binding(&facts.binding)?,
            logical_id: item.logical_id().into(),
            content_version: item.content_version().into(),
            directory_id: item.directory_id().into(),
            parent_id: item.parent_id().into(),
            source: Version {
                modified: modified.to_string(),
                size: item.size(),
                hash: item.digest().into(),
            },
            policy_revision: 1,
            key_version: facts.key_version,
            renderer_version: 1,
            max_edge: EDGE,
            self_hosted: true,
        };
        let witness = ManagedPreviewWitness {
            scope: scope.clone(),
            repo_id: facts.repo_id.clone(),
            catalog_generation: facts.catalog_generation,
            current,
        };
        let mut owner = PassItem {
            lease,
            session: self,
            witness,
            policy,
            write: None,
        };
        let expected = repo.latest_pack()?;
        if stamp.is_some() {
            let idx = ManagedPreviewIndex::new(&repo, &self.keys.catalog, scope.clone(), &owner)?;
            if let Ok(preview) = idx.read_current_preview(&scope.profile, path, &self.keys.manifest)
            {
                boundary.checked_facts()?;
                return Ok(Outcome::Hit(preview));
            }
        }
        ensure!(publish, "current packed preview unavailable");
        let local = if native {
            #[cfg(all(windows, feature = "resident-preview-worker"))]
            {
                use crate::preview_pack::TrustedNativeWorkerProvision;
                let installation = owner.lease.as_ref().context("worker unavailable")?;
                owner
                    .current_native_worker_grant(&owner.witness)
                    .context("shared worker grant unavailable")?;
                Some(
                    installation
                        .current_native_worker_reference()
                        .context("worker approval unavailable")?
                        .local_publication_reference()?,
                )
            }
            #[cfg(not(all(windows, feature = "resident-preview-worker")))]
            {
                anyhow::bail!("worker unavailable")
            }
        } else {
            None
        };
        owner.write = Some(ManagedPreviewPublicationGrant {
            witness: owner.witness.clone(),
            expected_pack_generation: expected,
            grant_id: random_id()?,
            active_policy_digest: owner.policy.clone(),
            native_local_reference: local,
        });
        #[cfg(test)] fixture_scope_preview_phase("authorized_publication");
        let result = if native {
            #[cfg(all(windows, feature = "resident-preview-worker"))]
            {
                self.publish_authorized_native_preview(
                    &scope,
                    path,
                    &owner,
                    owner.lease.as_ref().context("worker unavailable")?,
                    DATA_LIMIT,
                )?
            }
            #[cfg(not(all(windows, feature = "resident-preview-worker")))]
            {
                anyhow::bail!("worker unavailable")
            }
        } else {
            self.publish_authorized_preview(
                &scope,
                path,
                &owner,
                PREVIEW_METADATA_LOCAL_READ_LIMIT,
            )?
        };
        #[cfg(test)] fixture_scope_preview_phase("post_publication");
        boundary.checked_facts()?;
        ensure!(
            result.still_current && repo.latest_pack()? == result.manifest.generation,
            "preview publication superseded"
        );
        if let Some(mut lease) = observed {
            lease.verify()?;
            ensure!(
                lease
                    .file()
                    .metadata()?
                    .modified()?
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()
                    == u128::from(modified),
                "preview source timestamp changed"
            );
            #[cfg(all(windows, feature = "resident-preview-worker"))]
            if let Some(installation) = owner.lease.as_ref() {
                use crate::preview_pack::TrustedNativeWorkerProvision;
                ensure!(
                    installation.current_native_worker_reference().is_some(),
                    "resident authorization retired before stamp"
                );
            }
            #[cfg(test)] fixture_scope_preview_phase("stamp_publish");
            repo.publish_preview_stamp(
                &self.keys.catalog,
                &context,
                &(modified, owner.policy.clone()),
            )?
        }
        boundary.checked_facts()?;
        Ok(Outcome::Published)
    }
}
