//! Only transport runs concurrently. The pass owner stages each snapshot and
//! revision, then confirms the result and publishes it on the same thread.
use super::*;

pub(super) struct Upload {
    path: String,
    le: Entry,
    source_path: PathBuf,
    was_wps_placeholder: bool,
    group_id: i64,
    parent_id: i64,
    remote_name: String,
    existing: Option<RemoteNode>,
    temp: tempfile::NamedTempFile,
    actual_hash: String,
    actual_sha1: String,
    actual_size: u64,
    upload_revision: UploadRevision,
}

impl Upload {
    fn send(
        &self,
        client: &WpsClient,
        progress: Option<&TransferProgress>,
    ) -> Result<(wps365_sdk::ObservedUploadOutcome, &'static str)> {
        let Self {
            path,
            group_id,
            parent_id,
            remote_name,
            existing,
            temp,
            actual_size,
            actual_hash,
            actual_sha1,
            ..
        } = self;
        let (group_id, parent_id, actual_size) = (*group_id, *parent_id, *actual_size);
        if existing.is_none()
            && pathless_ordinary_transfer_shortcut(
                client.transform_active(),
                client.transform_policy().is_some(),
            )
            && actual_size >= 20 * 1024 * 1024
            && progress.is_some()
        {
            client
                .upload_ordinary_new_block_with_transport_progress(
                    group_id,
                    parent_id,
                    remote_name,
                    temp.as_file(),
                    actual_size,
                    actual_hash,
                    actual_sha1,
                    progress,
                )
                .map(|outcome| (outcome, "plain"))
                .with_context(|| format!("upload {path} to WPS"))
        } else {
            client
                .upload_ordinary_held_stage_for_path_observed_with_codec(
                    group_id,
                    parent_id,
                    path,
                    remote_name,
                    temp.as_file(),
                    actual_size,
                    actual_hash,
                    actual_sha1,
                    existing.as_ref().map(|n| n.as_file()).as_ref(),
                    progress,
                )
                .with_context(|| format!("upload {path} to WPS"))
        }
    }
}

pub(crate) async fn range_part(
    session: &wps365_sdk::client::RangeSession, at: u64, len: usize,
    observe: impl FnMut(usize),
) -> Result<Vec<u8>> {
    session.read_observed(at,len,observe).await.map_err(|e| {
        if e.is::<wps365_sdk::client::RangePressure>() {
            crate::transfer::backoff::NetworkPressure.into()
        } else { e }
    })
}

fn fetch_verified_ranges(
    client: &WpsClient,
    node: &RemoteNode,
    work: &Path,
    workers: usize,
    progress: Option<&TransferProgress>,
) -> Result<wps365_sdk::Download> {
    use protocol_digest::Digest;
    use std::io::{Seek, Write};
    let mut file = tempfile::NamedTempFile::new_in(work)?;
    let mut output=cloudsync_transfer_io::file::Writer::new(file.as_file(),0)?;
    let mut sha = protocol_digest::Sha1::new();
    let mut blake = blake3::Hasher::new();
    let mut received = 0;
    let session = client.range_session(node.group_id,node.id,node.size)?;
    crate::transfer::ordered_async_ranges(
        0,
        node.size,
        workers,
        |offset, len| range_part(&session,offset,len,|_|{}),
        |bytes| {
            output.write_all(bytes)?;
            blake.update(bytes);
            sha.update(bytes);
            received += bytes.len() as u64;
            if let Some(cb) = progress {
                cb(received, node.size);
            }
            Ok(())
        },
    )?;
    let sha1 = ::hex::encode(sha.finalize());
    ensure!(
        received == node.size && sha1.eq_ignore_ascii_case(&node.fsha),
        "WPS range download does not match the listed revision"
    );
    drop(output);
    file.flush()?;
    file.as_file().sync_all()?;
    file.rewind()?;
    Ok(wps365_sdk::Download {
        file,
        size: received,
        stored_size: received,
        stored_sha1: sha1.clone(),
        sha1,
        hash: blake.finalize().to_hex().to_string(),
    })
}

pub(super) fn fetch(
    client: &WpsClient,
    node: &RemoteNode,
    path: &str,
    work: &Path,
    progress: Option<&TransferProgress>,
) -> Result<wps365_sdk::Download> {
    Ok(fetch_with_codec(client, node, path, None, work, progress)?.0)
}

pub(super) fn fetch_with_codec(
    client: &WpsClient,
    node: &RemoteNode,
    path: &str,
    recorded_codec: Option<&str>,
    work: &Path,
    progress: Option<&TransferProgress>,
) -> Result<(wps365_sdk::Download, &'static str)> {
    if pathless_ordinary_transfer_shortcut(
        client.transform_active(),
        client.transform_policy().is_some(),
    ) && WpsSync::placeholder_eligible(path)
        && recorded_codec.is_none_or(|c| c == "plain")
    {
        let workers = client.transfer_threads(node.size);
        if workers > 1 && node.fsha.len() == 40 && node.fsha.bytes().all(|b| b.is_ascii_hexdigit())
        {
            match fetch_verified_ranges(client, node, work, workers, progress) {
                Err(error) if error.is::<wps365_sdk::client::RangeIgnored>() => {}
                outcome => return outcome.map(|d| (d, "plain")),
            }
        }
        return client
            .download_ordinary_with_listing_progress(
                node.group_id,
                node.id,
                work,
                node.size,
                progress,
            )
            .map(|d| (d, "plain"));
    } else {
        client.download_to_for_path_with_codec_report(
            node.group_id,
            node.id,
            path,
            recorded_codec,
            work,
            progress,
        )
    }
}

impl WpsSync {
    pub fn set_transfer_limits(&mut self, limits: crate::transfer::Limits) -> Result<()> {
        limits.validate()?;
        self.file_parallelism = limits.files;
        self.client
            .set_transfer_schedule(move |size| crate::transfer::backoff::current(limits).threads_for(size));
        Ok(())
    }

    pub fn set_parallelism(&mut self, limit: usize) -> Result<()> {
        crate::transfer::check_file_parallelism(limit)?;
        self.file_parallelism = limit;
        Ok(())
    }

    fn prepare_upload(
        &mut self,
        path: String,
        is_update: bool,
        local: &Entries,
        remote: &BTreeMap<String, RemoteNode>,
        representation_pending: &mut bool,
        reviewed: bool,
    ) -> Result<Option<Upload>> {
        let le = local
            .get(&path)
            .cloned()
            .with_context(|| format!("missing local file {path}"))?;
        ensure!(
            le.kind == "file",
            "upload source is not a regular file: {path}"
        );
        let source_path = self.w.path(&path)?;
        // A WPS placeholder (clean or locally edited/dirty) may become a
        // clean placeholder again after its content is uploaded. An
        // ordinary local file uploaded in FOD mode must become one too:
        // otherwise Explorer keeps showing the grey pending-sync icon
        // for a file that is already fully synchronized.
        let was_wps_placeholder = self.provider.is_some()
            && cloud::is_placeholder(&source_path)
            && cloud::wps_identity_at(&source_path)?.is_some();
        let (group_id, parent_id, remote_name, existing) =
            match planned_upload_target(&path, is_update, remote.get(&path))? {
                Some(re) => (
                    re.group_id,
                    re.parent_id,
                    re.remote_name.clone(),
                    Some(re.clone()),
                ),
                None => {
                    let (group_id, parent_id) = self.remote_parent_for(&path, local, remote)?;
                    let (_, segment) = split_parent(&path);
                    let stored = self.stored_file_name(segment)?;
                    self.reserve_wire_name(group_id, parent_id, &stored, None)?;
                    (group_id, parent_id, stored, None)
                }
            };
        if self.seed_only_scope.is_some() {
            self.seed_only_diag_phase = SeedOnlyDiagnosticPhase::OriginalStaging;
        }
        let (mut temp, actual_hash, actual_sha1, actual_size, held_original) =
            self.snapshot_local(&path, &le)?;
        if let Some(node) = existing.as_ref() {
            if self.already_current_upload(
                &path,
                &le,
                node,
                &actual_hash,
                &actual_sha1,
                actual_size,
            )? {
                self.adopt_equal_file(&path, &le, node, representation_pending)?;
                // No upload took place. Report nothing to transfer history.
                return Ok(None);
            }
        }
        if self.seed_only_scope.is_some() {
            ensure!(
                self.seed_only_upload_original.is_none(),
                "saved-seed original already held"
            );
            self.seed_only_upload_original =
                Some(held_original.context("saved-seed original physical hold unavailable")?);
        }
        if reviewed {
            self.check_conflict_version(
                &path,
                &le,
                existing
                    .as_ref()
                    .context("WPS conflict remote unavailable")?,
            )?;
        }
        let upload_revision = if self.seed_only_scope.is_some() {
            self.stage_upload_revision(
                &path,
                &le.file_key,
                group_id,
                parent_id,
                &remote_name,
                existing.as_ref(),
                None,
                Some(temp.as_file_mut()),
                &actual_hash,
                actual_size,
            )?
        } else {
            self.stage_upload_revision(
                &path,
                &le.file_key,
                group_id,
                parent_id,
                &remote_name,
                existing.as_ref(),
                Some(temp.path()),
                None,
                &actual_hash,
                actual_size,
            )?
        };
        if let Some(original) = self.seed_only_upload_original.as_mut() {
            original.verify(&source_path, &actual_hash, actual_size)?;
        }
        Ok(Some(Upload {
            path,
            le,
            source_path,
            was_wps_placeholder,
            group_id,
            parent_id,
            remote_name,
            existing,
            temp,
            actual_hash,
            actual_sha1,
            actual_size,
            upload_revision,
        }))
    }

    pub(super) fn apply_upload(
        &mut self,
        path: String,
        is_update: bool,
        local: &Entries,
        remote: &BTreeMap<String, RemoteNode>,
        start: impl FnOnce() -> Option<TransferProgress>,
        representation_pending: &mut bool,
        reviewed: bool,
    ) -> Result<()> {
        let Some(mut stage) = self.prepare_upload(
            path,
            is_update,
            local,
            remote,
            representation_pending,
            reviewed,
        )?
        else {
            return Ok(());
        };
        let callback = start();
        let progress = callback.as_ref();
        let result = if self.seed_only_scope.is_some() {
            ensure!(
                stage.existing.is_none(),
                "saved-seed upload cannot replace an object"
            );
            self.verify_seed_only_upload_archive(&stage.upload_revision)?;
            self.seed_only_snapshot()?;
            self.seed_only_diag_phase = SeedOnlyDiagnosticPhase::UploadRequest;
            self.client.upload_seed_only_observed_exact(
                stage.group_id,
                stage.parent_id,
                &stage.remote_name,
                stage.temp.as_file_mut(),
                stage.actual_size,
                &stage.actual_hash,
                progress,
            ).map(|outcome| (outcome, "plain"))
        } else {
            stage.send(&self.client, progress)
        };
        let (res, actual_codec) = match result {
            Ok((o, c)) => (Ok(o), Some(c)),
            Err(e) => (Err(e), None),
        };
        self.finish_upload(stage, res, actual_codec, representation_pending)
    }

    fn finish_upload(
        &mut self,
        stage: Upload,
        upload_result: Result<wps365_sdk::ObservedUploadOutcome>,
        actual_codec: Option<&str>,
        representation_pending: &mut bool,
    ) -> Result<()> {
        let Upload {
            path,
            le,
            source_path,
            was_wps_placeholder,
            group_id,
            parent_id,
            remote_name,
            existing,
            temp: _temp,
            actual_hash,
            actual_sha1,
            actual_size,
            upload_revision,
        } = stage;
        let outcome = match upload_result {
            Ok(outcome) => outcome,
            Err(error) => {
                if let Some(fault) = error.downcast_ref::<wps365_sdk::client::UploadFault>() {
                    use crate::transfer::backoff::{pressure, Axis};
                    if matches!(fault.http, 408 | 429 | 502 | 503 | 504)
                        || matches!(fault.reason, "rate-limited" | "storage-timeout" | "connection-reset") {
                        if fault.stage.starts_with("part-") && !self.client.serial_block_uploads()
                            && self.client.transfer_threads(actual_size)>1 {
                            pressure(Axis::Parts,1);
                        } else if self.file_parallelism>1 {
                            pressure(Axis::Files,1);
                        }
                    }
                }
                if self.seed_only_scope.is_none()
                    && (wps365_sdk::client::is_unpublished_upload_error(&error)
                        || wps365_sdk::client::is_pre_upload_ticket_fault(&error))
                {
                    // The SDK has not sent a file commit. No visible
                    // revision can be confirmed, even after a part PUT.
                    self.discard_untransmitted_upload_revision(&upload_revision);
                }
                return Err(error);
            }
        };
        self.client.check_bound_sync_session()?;
        // WPS listings and the baseline describe the stored bytes
        // (compressed/encrypted when transforms are on). The local
        // entry stays plaintext: hash/size below are of the local file.
        let stored_size = outcome.stored_size;
        let stored_sha1 = if outcome.stored_sha1.is_empty()
            && !self.client.resolve_transform_for_path(&path)?.active()
        {
            actual_sha1.clone()
        } else {
            outcome.stored_sha1.clone()
        };
        let mut ordinary_commit_hold = None;
        let uploaded = if self.seed_only_scope.is_some() {
            self.seed_only_diag_phase = SeedOnlyDiagnosticPhase::UploadRemoteConfirm;
            ensure!(
                existing.is_none() && stored_size == actual_size,
                "saved-seed upload cannot replace or transform an object"
            );
            self.seed_only_confirm_uploaded(
                group_id,
                parent_id,
                &remote_name,
                outcome.commit_identity_hint.as_ref(),
                &actual_hash,
                actual_size,
                &stored_sha1,
            )?
        } else if self.client.ordinary_commit_metadata_supported() {
            // All documented direct/rapid/block SDK paths now preserve
            // the actual raw presence-aware response hint. No reconstruction
            // from request-filled compatibility DTO fields is permitted.
            let hint = outcome.commit_identity_hint.as_ref().context(
                "ordinary commit result identity unavailable; preserve pending revision",
            )?;
            let (file, hold) = self.confirm_ordinary_stable_upload(
                group_id,
                parent_id,
                &remote_name,
                existing.as_ref(),
                hint,
                stored_size,
                &stored_sha1,
                &source_path,
                &le,
                &upload_revision,
            )?;
            ordinary_commit_hold = hold;
            file
        } else {
            // Keep existing alternate/transform path only for an actual
            // positive response identity, never a name-only adoption.
            let hint = outcome.commit_identity_hint.as_ref().context(
                "ordinary commit result identity unavailable; preserve pending revision",
            )?;
            validate_observed_commit_hint(
                hint,
                group_id,
                parent_id,
                &remote_name,
                stored_size,
                &stored_sha1,
            )?;
            ensure!(
                outcome
                    .file
                    .as_ref()
                    .is_some_and(|f| f.id == hint.file_id && f.fver == hint.version),
                "ordinary compatibility DTO identity differs; preserve pending revision"
            );
            let uploaded = self.find_uploaded(
                group_id,
                parent_id,
                &remote_name,
                existing.as_ref(),
                outcome.file.as_ref(),
                stored_size,
                &stored_sha1,
            )?;
            // Fast path when WPS returns a matching 40-hex stored SHA-1;
            // otherwise verify the uploaded object via bounded path-aware readback
            // so plain files in workspaces with transforms enabled never strand
            // in wps_upload_revision when WPS omits fsha on the initial listing.
            let checksum_ok = stored_sha1.len() == 40
                && stored_sha1.bytes().all(|b| b.is_ascii_hexdigit())
                && uploaded.fsha.eq_ignore_ascii_case(&stored_sha1);
            if !checksum_ok {
                let dl = self
                    .client
                    .download_to_for_path(group_id, uploaded.id, &path, &self.w.work)
                    .context("ordinary alternate upload readback failed; preserve pending revision")?;
                ensure!(
                    dl.size == actual_size && dl.hash == actual_hash,
                    "ordinary alternate upload readback differs; preserve pending revision"
                );
            }
            uploaded
        };
        let actual = Entry {
            kind: "file".into(),
            hash: actual_hash,
            size: actual_size,
            modified: le.modified,
            file_key: le.file_key.clone(),
            ..Entry::default()
        };
        if let Some(original) = self.seed_only_upload_original.as_mut() {
            original.verify(&source_path, &actual.hash, actual.size)?;
        }
        if self.seed_only_scope.is_some() {
            self.seed_only_diag_phase = SeedOnlyDiagnosticPhase::UploadLocalConfirm;
            self.verify_seed_only_upload_archive(&upload_revision)?;
            self.seed_only_diag_revision = SeedOnlyRevisionObservation::Unknown;
        }
        if let Some(held) = ordinary_commit_hold.as_mut() {
            held.verify()?;
        } else if self.seed_only_scope.is_none() && self.provider.is_none() {
            self.ensure_local_unchanged(&path, Some(&le))?;
            self.read_upload_revision(&upload_revision, &mut std::io::sink())?;
        }
        self.confirm_upload_revision(&upload_revision, group_id, uploaded.id, uploaded.fver)?;
        if self.seed_only_scope.is_some() {
            self.seed_only_diag_revision = SeedOnlyRevisionObservation::Confirmed;
        }
        let mut base = Baseline::from_parts(&actual, &uploaded, parent_id);
        base.stored_codec = Some(match actual_codec {
            Some(c) => c.to_owned(),
            None => self.client.codec_tag_for_path(&path)?.to_owned(),
        });
        base.upload_revision = Some(upload_revision);
        base.group_id = group_id;
        if let Some(provider) = self.provider.as_ref() {
            // The identity describes the local file (plaintext length)
            // while the remote revision comes from the committed listing.
            // Do not gate marking on `uploaded.fsize == actual_size`:
            // that compares stored bytes with local plaintext length and
            // is not a validity condition for marking an uploaded file.
            // FOD is disabled while transparent transforms are active;
            // an ineligible/converted upload is left ordinary below.
            let next = WpsIdentity::new(
                &path,
                group_id,
                uploaded.id,
                uploaded.fver,
                actual_size,
                uploaded.mtime,
                &uploaded.fsha,
            );
            let eligible = WpsSync::placeholder_eligible(&path);
            let use_fod = eligible
                && base.stored_codec.as_deref() == Some("plain")
                && !self.path_effective_transformed(&path)
                && uploaded.fsize >= 0
                && uploaded.fsize as u64 == actual_size
                && next.validate().is_ok()
                && serde_json::to_vec(&next).is_ok_and(|bytes| bytes.len() <= 4096);
            if use_fod {
                match provider.mark(&source_path, &next, &actual) {
                    Ok(()) => {
                        #[cfg(windows)]
                        self.settle_explorer_file(&source_path, &next, &actual.file_key);
                        let synthetic = next.entry();
                        base.hash = synthetic.hash;
                        base.size = synthetic.size;
                        base.local_mtime = synthetic.modified;
                    }
                    Err(error) => {
                        *representation_pending = true;
                        eprintln!("WPS placeholder mark after upload failed for {path}: {error:#}");
                        if was_wps_placeholder || cloud::is_placeholder(&source_path) {
                            if let Err(revert_err) = provider.revert_local(&source_path) {
                                eprintln!("WPS placeholder could not be restored to an ordinary file after upload for {path}: {revert_err:#}");
                            }
                        }
                    }
                }
            } else if eligible {
                // Transformed, entropy-skipped, or oversized-identity files stay
                // fully resident locally, but still receive an in-sync pinned
                // `CloudSync.Resident.v1:<blake3>` placeholder so Explorer shows ✓
                // instead of perpetual blue sync arrows.
                if let Err(error) = cloud::mark_resident_synced(&source_path, &actual) {
                    *representation_pending = true;
                    eprintln!("WPS resident placeholder mark after upload failed for {path}: {error:#}");
                    if was_wps_placeholder {
                        if let Err(revert_err) = provider.revert_local(&source_path) {
                            eprintln!("WPS placeholder could not be restored to an ordinary file after upload for {path}: {revert_err:#}");
                        }
                    }
                }
            } else if was_wps_placeholder || cloud::is_placeholder(&source_path) {
                if let Err(error) = provider.revert_local(&source_path) {
                    *representation_pending = true;
                    eprintln!("WPS placeholder could not be restored to an ordinary file after upload for {path}: {error:#}");
                }
            }
        }
        if self.seed_only_scope.is_some() {
            self.seed_only_diag_phase = SeedOnlyDiagnosticPhase::UploadBaseline;
            let revision = base
                .upload_revision
                .as_ref()
                .context("saved-seed upload baseline revision unavailable")?;
            self.verify_seed_only_upload_archive(revision)?;
        }
        if let Some(held) = ordinary_commit_hold.as_mut() {
            held.verify()?;
        }
        replace_baseline_tree_atomic(&mut self.db, &mut self.baseline, &path, base)?;
        Self::activity(
            &path,
            "uploaded",
            crate::sync_protocol::ItemKind::File,
            actual_size,
        );
        Ok(())
    }
}

pub(super) enum Finished {
    AlreadyCurrent(ActionEffects),
    Uploaded(Box<Upload>, Result<(wps365_sdk::ObservedUploadOutcome, &'static str)>),
    Downloaded(wps365_sdk::Download, &'static str),
}

pub(super) type Window = crate::transfer::FileWindow<Action, Finished>;

pub(super) fn independent(
    a: &Action,
    b: &Action,
    local: &Entries,
    remote: &BTreeMap<String, RemoteNode>,
) -> bool {
    let (a, b) = (a.path(), b.path());
    if let (Some(x), Some(y)) = (local.get(a), local.get(b)) {
        if !x.file_key.is_empty() && x.file_key == y.file_key {
            return false;
        }
    }
    if let (Some(x), Some(y)) = (remote.get(a), remote.get(b)) {
        if (x.group_id, x.id) == (y.group_id, y.id) {
            return false;
        }
    }
    let (a, b) = (a.to_lowercase(), b.to_lowercase());
    a != b && !a.starts_with(&format!("{b}/")) && !b.starts_with(&format!("{a}/"))
}

impl WpsSync {
    pub(super) fn submit_file(
        &mut self,
        window: &mut Window,
        action: Action,
        local: &Entries,
        remote: &BTreeMap<String, RemoteNode>,
        start: impl FnOnce() -> Option<TransferProgress>,
    ) -> Result<()> {
        self.client.check_bound_sync_session()?;
        let path = action.path().to_owned();
        let client = self.client.clone();
        if matches!(action, Action::DownloadFile { .. }) {
            let node = self.resolve_remote_node(remote, &path, "file")?;
            ensure_pending_upload_action_clear(
                &self.db,
                &path,
                node.group_id,
                node.parent_id,
                &node.remote_name,
                node.id,
                None,
            )?;
            self.ensure_local_unchanged(&path, local.get(&path))?;
            if let Some(expected) = local.get(&path) {
                require_ordinary_download_destination(&self.w.path(&path)?, expected)?;
            }
            let work = self.w.work.clone();
            let progress = start();
            let recorded_codec = self.baseline.get(&path).and_then(|b| b.stored_codec.clone());
            return window.submit(action, move || {
                client.check_bound_sync_session()?;
                fetch_with_codec(&client, &node, &path, recorded_codec.as_deref(), &work, progress.as_ref())
                    .map(|(dl, codec)| Finished::Downloaded(dl, codec))
            });
        }
        let is_update = matches!(action, Action::UpdateFile { .. });
        ensure!(
            is_update || matches!(action, Action::UploadNew { .. }),
            "invalid WPS transfer"
        );
        let mut effects = ActionEffects::default();
        let stage = self.prepare_upload(
            path,
            is_update,
            local,
            remote,
            &mut effects.representation_pending,
            false,
        )?;
        let progress = stage.as_ref().and_then(|_| start());
        window.submit(action, move || {
            let Some(stage) = stage else {
                return Ok(Finished::AlreadyCurrent(effects));
            };
            let outcome = stage.send(&client, progress.as_ref());
            Ok(Finished::Uploaded(Box::new(stage), outcome))
        })
    }

    pub(super) fn complete_file(
        &mut self,
        ready: Finished,
        action: Action,
        local: &Entries,
        remote: &BTreeMap<String, RemoteNode>,
        effects: &mut ActionEffects,
    ) -> Result<()> {
        match ready {
            Finished::AlreadyCurrent(done) => {
                *effects = done;
                Ok(())
            }
            Finished::Uploaded(stage, outcome) => {
                let (res, codec) = match outcome {
                    Ok((o, c)) => (Ok(o), Some(c)),
                    Err(e) => (Err(e), None),
                };
                self.finish_upload(*stage, res, codec, &mut effects.representation_pending)
            }
            Finished::Downloaded(file, codec) => {
                self.client.check_bound_sync_session()?;
                let path = action.path();
                self.apply_download_with_progress(
                    path,
                    remote,
                    local.get(path),
                    None,
                    &mut effects.created_feedback_id,
                    false,
                    Some((file, codec)),
                )
            }
        }
    }
}
