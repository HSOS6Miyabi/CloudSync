//! Explicit detached cold logical readback from the one actual committed V3
//! generation. No upload, catalog generation, baseline ACK, workspace restore,
//! legacy reader fallback or overwrite. A missing local source is immaterial.
use super::*;
use std::cell::Cell;
use std::os::windows::ffi::OsStrExt;
#[derive(Debug, PartialEq, Eq)]
pub(in super::super::super::super::super) enum ColdReadV3 {
    Verified {
        path: PathBuf,
        bytes: u64,
        digest: String,
        file_id: String,
        generation: u64,
    },
    HeldAfterOutputAttempt,
}
fn exact_pending_name(dir: &Path) -> Result<String> {
    let mut proposal = None;
    let mut lock = false;
    for entry in fs::read_dir(dir)? {
        let e = entry?;
        let n = e.file_name();
        let n = n.to_str().context("V3 unknown sync-state entry")?;
        if n == "v3-sync.lock" {
            ensure!(!lock, "V3 duplicate lock");
            lock = true;
        } else {
            let p = n
                .strip_prefix("v3-pending-")
                .context("V3 unexpected sync-state entry")?;
            ensure!(
                opaque(p) && proposal.is_none(),
                "V3 exact one retained pending required"
            );
            proposal = Some(p.to_owned());
        }
    }
    ensure!(lock, "V3 existing sync lock required");
    proposal.context("V3 retained selected pending absent")
}
fn full_hash(file: &mut File, size: u64) -> Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut buf = [0u8; 64 * 1024];
    let mut n = 0u64;
    let mut h = blake3::Hasher::new();
    loop {
        let k = file.read(&mut buf)?;
        if k == 0 {
            break;
        }
        n = n
            .checked_add(k as u64)
            .context("V3 cold output extent overflow")?;
        ensure!(n <= size, "V3 cold output extent exceeded");
        h.update(&buf[..k]);
    }
    ensure!(n == size, "V3 cold output short");
    Ok(h.finalize().to_hex().to_string())
}
fn output_identity(f: &File, path: &Path, id: &str, size: u64, lease: &RootLease) -> Result<()> {
    lease.verify()?;
    security::private_file_locked(f)?;
    security::locked_path_matches(f, path)?;
    ensure!(
        security::locked_id(f)? == id && f.metadata()?.len() == size,
        "V3 held readback output identity differs"
    );
    Ok(())
}
impl<A: Authority> FirstV3Session<'_, A> {
    pub(in super::super::super::super::super) fn read_first(
        &self,
        path: &str,
        output: &Path,
        execute: bool,
    ) -> Result<ColdReadV3> {
        ensure!(
            execute
                && valid_path(path)
                && !path.contains('/')
                && path.is_ascii()
                && !reserved_v3_path(path),
            "V3 explicit cold read path/execute required"
        );
        let current = self.observe()?;
        ensure!(
            ManagedScopeGate::checked(Some(current.selection.clone()))?.file(path, false)?,
            "V3 cold read outside current authenticated selection"
        );
        let output = security::new_path(output)?;
        let output_parent = output.parent().context("V3 explicit readback parent")?;
        disjoint_paths(&[
            &self.profile.workspace,
            &self.profile.state,
            &self.profile.repository,
            output_parent,
        ])?;
        let output_lease = RootLease::open(output_parent)?;
        let leaf = output
            .file_name()
            .and_then(|v| v.to_str())
            .context("V3 readback filename")?;
        ensure!(
            valid_path(leaf) && !leaf.contains('/') && !reserved_v3_path(leaf),
            "V3 invalid readback filename"
        );
        absent(&output)?;
        let sync_dir = self.profile.state.join("v3-sync-state");
        let lock_path = sync_dir.join("v3-sync.lock");
        self.sync_lease.verify()?;
        // Existing lock only, never create or truncate in the cold route.
        security::ordinary(&lock_path, false)?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .custom_flags(0x00200000)
            .open(&lock_path)?;
        security::private_file_locked(&lock)?;
        security::locked_path_matches(&lock, &lock_path)?;
        let proposal = exact_pending_name(&sync_dir)?;
        let pending_path = sync_dir.join(format!("v3-pending-{proposal}"));
        let (pending_file, pending_wire) = HeldBlob::reopen(pending_path, &self.sync_lease)?;
        let pending: PendingV3 = self.key.open(PENDING_DOMAIN, &proposal, &pending_wire)?;
        let ctx = &pending.context;
        scope_exact(&current, ctx)?;
        ensure!(
            pending.version == 3
                && ctx.proposal_id == proposal
                && ctx.logical_path == path
                && pending.observation == current
                && pending.workspace_id == self.profile.workspace_id
                && pending.state_id == self.profile.sync_state_id
                && pending.lock_id == security::locked_id(&lock)?
                && pending.part_bytes == self.profile.raw_part_bytes
                && raw_split_extent(pending.part_bytes, pending.logical_size)
                && opaque(&pending.logical_digest),
            "V3 cold pending binding differs"
        );
        let baseline_name = format!("{}.baseline-v3", ctx.logical_id);
        let baseline_dir = self.profile.state.join("v3-baselines");
        exact_names(&baseline_dir, &[&baseline_name])?;
        let (baseline_file, baseline_wire) =
            HeldBlob::reopen(baseline_dir.join(&baseline_name), &self.baseline_lease)?;
        let baseline: BaselineObservationV3 =
            self.key.open(BASELINE_DOMAIN, &proposal, &baseline_wire)?;
        ensure!(
            baseline.version == 3
                && baseline.generation == 1
                && baseline.context == *ctx
                && baseline.profile_scope == current.profile_scope
                && baseline.selection_revision == current.selection_revision
                && baseline.policy_revision == current.policy_revision
                && baseline.source_id == pending.source_id
                && baseline.logical_size == pending.logical_size
                && baseline.logical_digest == pending.logical_digest
                && baseline.pending_digest == pending_file.digest
                && baseline.requires_current_requalification
                && opaque(&baseline.sealed_reference.id)
                && baseline.sealed_reference.wire_name == baseline.sealed_reference.id
                && (1..=SEALED_V2_MAX as u64).contains(&baseline.sealed_reference.size),
            "V3 exact retained baseline differs"
        );
        // The authenticated profile is small; read and authenticate once, then
        // retain exact exclusive handles for the entire cold transfer. Avoid
        // reopening/decrypting the same profile on every 64KiB of payload.
        let (public_file, public_bytes) =
            HeldBlob::reopen(self.profile.state.join(STATE_MARKER), &self.state_lease)?;
        let (profile_file, profile_wire) =
            HeldBlob::reopen(self.profile.state.join(STATE_PROFILE), &self.state_lease)?;
        ensure!(
            serde_json::from_slice::<PublicV3>(&public_bytes)? == self.profile.public
                && public_file.id == self.profile.public_file_id
                && self.key.open::<ProfileV3>(
                    PROFILE_DOMAIN,
                    &self.profile.public.repo_id,
                    &profile_wire
                )? == self.profile
                && profile_file.id == self.profile_file_id
                && profile_file.digest == self.profile_digest,
            "V3 cold held profile differs from current authenticated scope"
        );
        let verify = || -> Result<()> {
            self.workspace_lease.verify()?;
            self.state_lease.verify()?;
            self.sync_lease.verify()?;
            self.baseline_lease.verify()?;
            no_legacy_workspace(&self.profile.workspace)?;
            public_file.identity(&self.state_lease)?;
            profile_file.identity(&self.state_lease)?;
            security::private_file_locked(&lock)?;
            security::locked_path_matches(&lock, &lock_path)?;
            ensure!(
                security::locked_id(&lock)? == pending.lock_id,
                "V3 cold lock changed"
            );
            pending_file.identity(&self.sync_lease)?;
            baseline_file.identity(&self.baseline_lease)?;
            output_lease.verify()
        };
        let verify_census = || -> Result<()> {
            verify()?;
            ensure!(
                exact_pending_name(&sync_dir)? == proposal,
                "V3 retained pending census changed"
            );
            exact_names(&baseline_dir, &[&baseline_name])?;
            exact_names(
                &self.profile.state,
                &[
                    STATE_MARKER,
                    STATE_PROFILE,
                    "v3-sync-state",
                    "v3-baselines",
                    "stage",
                ],
            )
        };
        verify_census()?;
        let nonce = fresh_id()?;
        let decode = self
            .profile
            .state
            .join("stage")
            .join(format!("operation-read-{}", &nonce[..32]));
        let stage = output_parent.join(format!(".cloudsync-v3-readback-{}.tmp", &nonce[..32]));
        let projected = decode
            .join("operation-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .join("private")
            .join(".tmpaaaaaaaaaaaaaaaa");
        ensure!(
            [&output, &stage, &projected]
                .iter()
                .all(|p| p.as_os_str().encode_wide().count() <= 240),
            "V3 cold private path budget HOLD"
        );
        let quota = pending
            .logical_size
            .checked_mul(8)
            .and_then(|n| n.checked_add(1024 * 1024))
            .context("V3 cold quota overflow")?;
        let combined = pending
            .logical_size
            .checked_mul(10)
            .and_then(|n| n.checked_add(16 * 1024 * 1024))
            .context("V3 cold free space overflow")?;
        ensure!(
            quota <= PRIVATE_QUOTA_MAX
                && fs2::available_space(&self.profile.state)? >= combined
                && fs2::available_space(output_parent)? >= combined,
            "V3 cold conservative free-space snapshot HOLD"
        );
        self.stage_lease.verify()?;
        security::create_private(&decode)?;
        let decode_lease = RootLease::open(&decode)?;
        absent(&stage)?;
        absent(&output)?;
        let mut f = security::open_move_locked(&stage, true)?;
        let id = security::locked_id(&f)?;
        security::private_file_locked(&f)?;
        let attempted = Cell::new(false);
        let result = self.repository.with_committed_first_layout_gate(
            &proposal,
            &self.key,
            &self.codec,
            None,
            ManifestLimitsV2::current(),
            &decode,
            quota,
            Some((&ctx.logical_id, &pending_file.digest)),
            Some((
                &baseline.sealed_reference,
                baseline.logical_size,
                &baseline.logical_digest,
            )),
            |reader, repo_gate| {
                let mut buf = [0u8; 64 * 1024];
                let mut count = 0u64;
                let mut hash = blake3::Hasher::new();
                loop {
                    verify()?;
                    let n = reader.read(&mut buf)?;
                    verify()?;
                    if n == 0 {
                        break;
                    }
                    count = count
                        .checked_add(n as u64)
                        .context("V3 cold extent overflow")?;
                    ensure!(
                        count <= baseline.logical_size,
                        "V3 cold logical extent exceeded"
                    );
                    f.write_all(&buf[..n])?;
                    hash.update(&buf[..n]);
                }
                ensure!(
                    count == baseline.logical_size
                        && hash.finalize().to_hex().as_str() == baseline.logical_digest,
                    "V3 cold logical bytes differ"
                );
                f.sync_all()?;
                output_identity(&f, &stage, &id, count, &output_lease)?;
                ensure!(
                    full_hash(&mut f, count)? == baseline.logical_digest,
                    "V3 held cold output readback differs"
                );
                decode_lease.verify()?;
                repo_gate()?;
                verify_census()?;
                output_identity(&f, &stage, &id, count, &output_lease)?;
                absent(&output)?;
                attempted.set(true);
                security::rename_locked(&f, &output)?;
                output_identity(&f, &output, &id, count, &output_lease)?;
                repo_gate()?;
                verify_census()?;
                Ok(ColdReadV3::Verified {
                    path: output.clone(),
                    bytes: count,
                    digest: baseline.logical_digest.clone(),
                    file_id: id.clone(),
                    generation: 1,
                })
            },
        );
        match result {
            Ok((outcome, _)) => Ok(outcome),
            Err(_) if attempted.get() => Ok(ColdReadV3::HeldAfterOutputAttempt),
            Err(e) => {
                Err(e.context("V3 cold private stage retained; no output publication or replay"))
            }
        }
    }
}
pub(crate) fn cli_read_first(
    state: &Path,
    path: &str,
    output: &Path,
    execute: bool,
) -> Result<serde_json::Value> {
    anyhow::bail!("registered CloudSync family route required")
}
pub(crate) fn cli_read_registered(
    family: crate::managed_local_profile::ManagedFamilyLease,
    path: &str,
    output: &Path,
    execute: bool,
) -> Result<serde_json::Value> {
    ensure!(execute, "V3 explicit cold read execute required");
    family.validate_detached_output(output)?;
    let state = family.existing_layout()?;
    let family=std::sync::Arc::new(family);
    let master = cli_master()?;
    let p = read_authenticated_bootstrap(&state, &master)?;
    family.verify_layout_scope(&p.workspace,&p.state,&p.repository)?;
    let authority = ExplicitV3Authority::new(
        family,
        &p.workspace,
        &p.state,
        &p.repository,
        p.public.binding.clone(),
        p.public.repo_id.clone(),
        p.selection.clone(),
        false,
    )?;
    ensure!(
        authority.workspace_id == p.workspace_id && authority.state_id == p.state_id,
        "V3 cold bootstrap physical scope mismatch"
    );
    let session = FirstV3Session::open(
        &state,
        &master,
        &authority,
        SplitCatalogOptInV3::FreshInternalRepository,
    )?;
    ensure!(
        session.profile == p,
        "V3 cold authenticated bootstrap changed"
    );
    Ok(match session.read_first(path, output, true)? {
        ColdReadV3::Verified {
            path,
            bytes,
            digest,
            file_id,
            generation,
        } => {
            serde_json::json!({"mode":"managed_split_v3","status":"verified_readback","output":path,"bytes":bytes,"logical_digest":digest,"output_file_id":file_id,"generation":generation,"catalog_mutated":false,"baseline_mutated":false,"automatic_sync":false})
        }
        ColdReadV3::HeldAfterOutputAttempt => {
            serde_json::json!({"mode":"managed_split_v3","status":"held_output_attempt","state_requires_inspection":true,"catalog_mutated":false,"baseline_mutated":false,"automatic_sync":false,"do_not_replay":true})
        }
    })
}
