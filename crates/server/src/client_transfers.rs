//! Index access and final publication stay on the pass owner. The parallel
//! section only moves already qualified, disjoint chunks or private stages.
use super::*;
use std::sync::Arc;
type Interrupt<'a> = Option<&'a (dyn Fn() -> bool + Sync)>;

/// Parallel protocol chunks may be cached or reused remotely, and their
/// independent per-chunk hashes are not a complete ordered logical BLAKE3
/// receipt. Verify actual current complete source before dispatching commit.
/// Known prior committed results bypass this helper in finish_push.
fn dispatch_verified_source<T>(source:Option<&cloudsync_base::upload_source::StableUploadSource>,
    expected:&Entry,dispatch:impl FnOnce()->Result<T>)->Result<T>{
    if let Some(source)=source{source.verify_expected_entry(expected)?;}
    dispatch()
}
enum Plan {
    Committed(Entry),
    Metadata(Mutation),
    Send {
        m: Mutation,
        source: PathBuf,
        projected: Option<Vec<u8>>,
        held: Option<cloudsync_base::upload_source::StableUploadSource>,
        mf: Manifest,
        missing: Vec<usize>,
        cloud_batch: Option<Arc<CloudTransferBatch>>,
    },
    Receive {
        stage: String,
        stage_path: PathBuf,
        out: File,
        mf: Manifest,
        missing: Vec<usize>,
        target_path: Option<PathBuf>,
        cloud_batch: Option<Arc<CloudTransferBatch>>,
    },
    #[cfg(windows)]
    ReceiveNativeReplace {
        prepared: cloudsync_base::model::native_client_replacement::PreparedClientStage,
        mf: Manifest,
        missing: Vec<usize>,
        target_path: Option<PathBuf>,
        cloud_batch: Option<Arc<CloudTransferBatch>>,
    },
}
struct FinishDisplay(Option<Arc<CloudTransferBatch>>, Option<PathBuf>);
impl Drop for FinishDisplay {
    fn drop(&mut self) {
        if let (Some(batch), Some(path)) = (&self.0, &self.1) {
            batch.finish_file(path);
        }
    }
}
struct Link<'a> {
    http: &'a Http,
    security: ConnectionSecurity,
    endpoint: &'a str,
    token: &'a str,
    parallelism: usize,
}
impl Link<'_> {
    fn transport(
        &self,
        p: &str,
        plan: &Plan,
        progress: Option<&client_native_progress::Attempt<'_>>,
        interrupt: Interrupt<'_>,
    ) -> Result<()> {
        match plan {
            Plan::Committed(_) | Plan::Metadata(_) => {}
            Plan::Send {
                m,
                source,
                projected,
                held,
                mf,
                missing,
                cloud_batch,
            } => {
                let _guard = FinishDisplay(cloud_batch.clone(), Some(source.clone()));
                if let Some(b) = cloud_batch {
                    let missing_bytes: u64 = missing
                        .iter()
                        .filter_map(|&idx| mf.chunks.get(idx))
                        .map(|c| c.len as u64)
                        .sum();
                    b.begin_file(source, mf.size.saturating_sub(missing_bytes), true);
                }
                let ledger = client_native_progress::begin(progress, mf, missing);
                let http = self.http;
                let url = format!("{}/v1/upload/chunk", self.endpoint);
                let token = self.token;
                let completed = transfer::parallel_until(
                    missing.len(),
                    self.parallelism.min(transfer::threads_for(mf.size)),
                    || interrupt.is_some_and(|f| f()),
                    |n| {
                        let i = missing[n];
                        let c = mf.chunks.get(i).context("invalid missing chunk")?;
                        let b = match projected {
                            Some(text) => text.clone(),
                            None => read_chunk(&mut held.as_ref().context("missing checked upload source")?.open_reader()?, c)?,
                        };
                        let compressed = zstd::bulk::compress(&b, 1)?;
                        let req = http
                            .put(&url)
                            .bearer_auth(token)
                            .query(&[("id", m.id.clone()), ("index", i.to_string())]);
                        let res = if compressed.len() + 64 < b.len() {
                            req.header("x-cloudsync-encoding", "zstd").body(compressed)
                        } else {
                            req.body(b)
                        };
                        native_http_once(res)?.error_for_status()?;
                        client_native_progress::acknowledge(progress, &ledger, i);
                        if let Some(cb) = cloud_batch {
                            cb.advance_file(source, c.len as u64, true);
                        }
                        Ok(())
                    },
                )?;
                if !completed {
                    return Err(WatchInterrupted.into());
                }
            }
            Plan::Receive {
                stage_path,
                out,
                mf,
                missing,
                target_path,
                cloud_batch,
                ..
            } => {
                let _guard = FinishDisplay(cloud_batch.clone(), target_path.clone());
                if let (Some(cb), Some(tp)) = (cloud_batch, target_path) {
                    let missing_bytes: u64 = missing
                        .iter()
                        .filter_map(|&idx| mf.chunks.get(idx))
                        .map(|c| c.len as u64)
                        .sum();
                    cb.begin_file(tp, mf.size.saturating_sub(missing_bytes), false);
                }
                let ledger = client_native_progress::begin(progress, mf, missing);
                let http = self.http;
                let url = format!("{}/v1/chunk", self.endpoint);
                let token = self.token;
                let security = self.security;
                let completed = transfer::parallel_until(
                    missing.len(),
                    self.parallelism.min(transfer::threads_for(mf.size)),
                    || interrupt.is_some_and(|f| f()),
                    |n| {
                        let c = &mf.chunks[missing[n]];
                        let request = http
                            .get(&url)
                            .bearer_auth(token)
                            .header("x-cloudsync-accept-encoding", "zstd")
                            .query(&[
                                ("path", p.to_string()),
                                ("hash", mf.hash.clone()),
                                ("offset", c.offset.to_string()),
                                ("len", c.len.to_string()),
                                ("chunk_hash", c.hash.clone()),
                            ]);
                        let response = native_http_read(http, request, security)?.error_for_status()?;
                        let b = bounded_chunk(response, c)?;
                        // Positional writes on the already checked object.
                        use std::io::Write;
                        cloudsync_transfer_io::file::Writer::new(out, c.offset)?.write_all(&b)?;
                        client_native_progress::acknowledge(progress, &ledger, missing[n]);
                        if let (Some(cb), Some(tp)) = (cloud_batch, target_path) {
                            cb.advance_file(tp, c.len as u64, false);
                        }
                        Ok(())
                    },
                )?;
                // Retain the checked Unix handle or Windows no-delete handle across all writes.
                cloudsync_transfer_io::file::sync(&out)?;
                if !completed || interrupt.is_some_and(|f| f()) {
                    return Err(WatchInterrupted.into());
                }
                verify_manifest(stage_path, mf)?;
            }
            #[cfg(windows)]
            Plan::ReceiveNativeReplace {
                prepared,
                mf,
                missing,
                target_path,
                cloud_batch,
            } => {
                let _guard = FinishDisplay(cloud_batch.clone(), target_path.clone());
                if let (Some(cb), Some(tp)) = (cloud_batch, target_path) {
                    let missing_bytes: u64 = missing
                        .iter()
                        .filter_map(|&idx| mf.chunks.get(idx))
                        .map(|c| c.len as u64)
                        .sum();
                    cb.begin_file(tp, mf.size.saturating_sub(missing_bytes), false);
                }
                let ledger = client_native_progress::begin(progress, mf, missing);
                let http = self.http;
                let url = format!("{}/v1/chunk", self.endpoint);
                let token = self.token;
                let security = self.security;
                let completed = transfer::parallel_until(
                    missing.len(),
                    self.parallelism.min(transfer::threads_for(mf.size)),
                    || interrupt.is_some_and(|f| f()),
                    |n| {
                        let c = &mf.chunks[missing[n]];
                        let request = http
                            .get(&url)
                            .bearer_auth(token)
                            .header("x-cloudsync-accept-encoding", "zstd")
                            .query(&[
                                ("path", p.to_string()),
                                ("hash", mf.hash.clone()),
                                ("offset", c.offset.to_string()),
                                ("len", c.len.to_string()),
                                ("chunk_hash", c.hash.clone()),
                            ]);
                        let response =
                            native_http_read(http, request, security)?.error_for_status()?;
                        let b = bounded_chunk(response, c)?;
                        use std::io::Write;
                        prepared.exclusive.writer_at(c.offset).write_all(&b)?;
                        client_native_progress::acknowledge(progress, &ledger, missing[n]);
                        if let (Some(cb), Some(tp)) = (cloud_batch, target_path) {
                            cb.advance_file(tp, c.len as u64, false);
                        }
                        Ok(())
                    },
                )?;
                prepared.exclusive.sync_all()?;
                if !completed || interrupt.is_some_and(|f| f()) {
                    return Err(WatchInterrupted.into());
                }
                // Full chunk + whole-file BLAKE3 verification executes on this
                // held exclusive handle inside `seal_candidate_manifest` in
                // `finish_download`, avoiding a second full-file hash pass.
            }
        }
        Ok(())
    }
}

impl Client {
    fn link(&self) -> Link<'_> {
        Link {
            http: &self.http,
            security: self.security,
            endpoint: &self.endpoint,
            token: &self.token,
            parallelism: self.parallelism,
        }
    }
    fn prepare_push(
        &self,
        s: &ClientState,
        p: &str,
        source: &str,
        e: &Entry,
        r: &Entry,
        interrupt: Interrupt<'_>,
    ) -> Result<Plan> {
        ensure!(
            !self.exclusions.excludes(p) && !self.exclusions.excludes(source),
            "excluded path"
        );
        check_watch_interrupt(interrupt)?;
        let m = self.db.operation(&s.epoch, p, r.revision, e)?;
        let cloud_batch = if p == source && self.cloud.is_some() && e.kind == "file" && e.size > 0 {
            self.cloud_progress.lock().ok().and_then(|g| g.clone())
        } else {
            None
        };
        if e.kind != "file" {
            return Ok(Plan::Metadata(m));
        }
        let physical = self.w.path(source)?;
        let link = cloudsync_base::links::read_symlink_strm_for_rel(&self.w.root, source)?;
        let source = physical;
        check_watch_interrupt(interrupt)?;
        let (mf, projected, held) = match link {
            Some((_, bytes, entry)) => (Manifest::for_link(&entry), Some(bytes), None),
            None => {
                let held=cloudsync_base::upload_source::StableUploadSource::open_workspace(&source,&self.w.root,
                    cloudsync_base::upload_source::WorkspaceSourcePolicy{resident_cloud:self.cloud.is_some(),approved_hardlinks:true})?;
                ensure!(held.len()==e.size,"local file changed");
                let mf = match cloudsync_engine::catalog::manifest_for(&self.db.db, &e.hash)? {
                    Some(m) => m,
                    None => manifest(cloudsync_transfer_io::file::input(&held.open_reader()?)?)?,
                };
                held.verify_unchanged()?;
                (mf, None, Some(held))
            }
        };
        ensure!(mf.entry().same(e), "local file changed");
        cloudsync_engine::catalog::store(&self.db.db, std::slice::from_ref(&mf))?;
        check_watch_interrupt(interrupt)?;
        let missing: Missing = self.post(
            "/v1/upload",
            &Upload {
                mutation: m.clone(),
                manifest: mf.clone(),
            },
        )?;
        // A server-qualified already committed result must still be
        // reconciled if STOP arrived during the admitted prepare RPC.
        if let Some(v) = missing.committed {
            ensure!(v.same(e), "commit mismatch");
            return Ok(Plan::Committed(v));
        }
        check_watch_interrupt(interrupt)?;
        transfer::validate_missing_plan(mf.chunks.len(), &missing.missing)?;
        Ok(Plan::Send {
            m,
            source,
            projected,
            held,
            mf,
            missing: missing.missing,
            cloud_batch,
        })
    }
    fn finish_push(
        &self,
        p: &str,
        e: &Entry,
        plan: Plan,
        interrupt: Interrupt<'_>,
    ) -> Result<Entry> {
        let (m, held) = match plan {
            Plan::Send { m, held, .. } => (m,held),
            Plan::Metadata(m) => (m,None),
            Plan::Committed(entry) => return Ok(entry),
            _ => anyhow::bail!("unexpected download plan"),
        };
        // Admission only; never turn a known successful commit into an error
        // when STOP arrives during the admitted RPC.
        check_watch_interrupt(interrupt)?;
        if self.review.active() && !e.exists() {
            ensure!(
                !self.w.inspect(p, None, true)?.exists(),
                "missing local name reappeared before commit"
            );
        }
        let out: Entry=dispatch_verified_source(held.as_ref(),e,||self.post("/v1/commit",&m))?;
        ensure!(out.same(e), "commit mismatch");
        Ok(out)
    }
    #[cfg(windows)]
    pub(super) fn reconcile_client_replacement_projections(&self) -> Result<usize> {
        let has_pending = self.db.pending()?.is_some();
        cloudsync_base::model::native_client_replacement::reconcile_committed_projections(
            &self.w,
            has_pending,
            |history_id, basis| match crate::storage::version(&self.db, history_id) {
                Ok(v) => Ok(v.path == basis.path
                    && v.entry.kind == "file"
                    && v.entry.hash == basis.old_hash
                    && v.entry.size == basis.old_size),
                Err(_) => Ok(false),
            },
        )
    }

    fn discard_unpublished_plan(&self, plan: Plan) -> Result<()> {
        #[cfg(windows)]
        if let Plan::ReceiveNativeReplace { prepared, .. } = plan {
            return cloudsync_base::model::native_client_replacement::discard_unpublished(&self.w, prepared);
        }
        #[cfg(not(windows))]
        let _ = plan;
        Ok(())
    }

    fn prepare_download(
        &self,
        p: &str,
        e: &Entry,
        l: &Entry,
        interrupt: Interrupt<'_>,
    ) -> Result<Plan> {
        self.prepare_download_with_history(p, e, l, true, interrupt)
    }

    fn prepare_download_with_history(
        &self,
        p: &str,
        e: &Entry,
        l: &Entry,
        keep_history: bool,
        interrupt: Interrupt<'_>,
    ) -> Result<Plan> {
        #[cfg(not(windows))]
        let _ = keep_history;
        check_watch_interrupt(interrupt)?;
        // No unqualified Unix full-file replacement downloads: ordinary shared-UID
        // namespaces cannot supply the atomic native target-identity authority.
        #[cfg(unix)]
        self.qualify_unix_client_replacement_hold(p, l, e)?;
        let mf = self.manifest(p, e)?;
        check_watch_interrupt(interrupt)?;
        #[cfg(windows)]
        {
            self.reconcile_client_replacement_projections()?;
            let replace_existing_ordinary = l.kind == "file"
                && e.kind == "file"
                && !l.same(e)
                && !(self.cloud.is_some()
                    && self
                        .w
                        .path(p)
                        .ok()
                        .is_some_and(|tp| cloudsync_engine::cloud::is_placeholder(&tp)));
            if replace_existing_ordinary {
                // Single-inode Windows fast path: reserve & bind the final
                // candidate directly in TargetParent under the shared state.db
                // ReplacementJournal. Qualification failures (cross-volume,
                // reparse, wrong ACL/owner, Busy/DELETE-denied, pending
                // overlap) HOLD explicitly without falling back to full copy.
                let prepared = cloudsync_base::model::native_client_replacement::prepare_candidate(
                    &self.w,
                    p,
                    l,
                    e,
                    keep_history,
                )?;
                let mut reuse = HashMap::new();
                let populate = (|| -> Result<Vec<usize>> {
                    check_watch_interrupt(interrupt)?;
                    let path = self.w.path(p)?;
                    let mut local = {
                        let m = match cloudsync_engine::catalog::manifest_for(&self.db.db, &l.hash)? {
                            Some(m) => m,
                            None => manifest(cloudsync_transfer_io::file::input(&File::open(
                                &path,
                            )?)?)?,
                        };
                        if m.hash == l.hash {
                            for c in m.chunks {
                                reuse.insert(c.hash.clone(), c);
                            }
                            Some(File::open(&path)?)
                        } else {
                            None
                        }
                    };
                    let mut missing = Vec::new();
                    use std::io::Write;
                    visit_download_chunks_until(&mf.chunks, interrupt, |i, c| {
                        if let (Some(f), Some(src)) = (&mut local, reuse.get(&c.hash)) {
                            if let Ok(b) = read_verified_chunk(f, src) {
                                prepared
                                    .exclusive
                                    .writer_at(c.offset)
                                    .write_all(b.as_bytes_for(c)?)?;
                                return Ok(());
                            }
                        }
                        let sources = cloudsync_engine::catalog::candidates(&self.db.db, c)?;
                        if let Some(data) = cloudsync_engine::catalog::reuse_verified(&self.w, c, sources) {
                            prepared
                                .exclusive
                                .writer_at(c.offset)
                                .write_all(data.as_bytes_for(c)?)?;
                            return Ok(());
                        }
                        missing.push(i);
                        Ok(())
                    })?;
                    prepared.exclusive.set_len(e.size)?;
                    drop(local);
                    check_watch_interrupt(interrupt)?;
                    Ok(missing)
                })();
                let missing = match populate {
                    Ok(m) => m,
                    Err(err) => {
                        let _ = cloudsync_base::model::native_client_replacement::discard_unpublished(
                            &self.w, prepared,
                        );
                        return Err(err);
                    }
                };
                let target_path = self.w.path(p).ok();
                let cloud_batch = if self.cloud.is_some()
                    && e.size > 0
                    && target_path.as_ref().is_some_and(|tp| tp.exists())
                {
                    self.cloud_progress.lock().ok().and_then(|g| g.clone())
                } else {
                    None
                };
                return Ok(Plan::ReceiveNativeReplace {
                    prepared,
                    mf,
                    missing,
                    target_path,
                    cloud_batch,
                });
            }
        }
        let stage = format!("download-{}", digest(format!("{p}\0{}", e.hash).as_bytes()));
        #[cfg(windows)]
        let mut out = cloudsync_base::managed_local_security::open_native_download_stage(
            &self.w,
            &self.w.work.join(&stage),
        )?;
        #[cfg(not(windows))]
        let mut out = open_download_stage(&self.w.work.join(&stage))?;
        let mut reuse = HashMap::new();
        check_watch_interrupt(interrupt)?;
        let mut local = if l.kind == "file" {
            let path = self.w.path(p)?;
            let m = match cloudsync_engine::catalog::manifest_for(&self.db.db, &l.hash)? {
                Some(m) => m,
                None => manifest(cloudsync_transfer_io::file::input(&File::open(&path)?)?)?,
            };
            if m.hash == l.hash {
                for c in m.chunks {
                    reuse.insert(c.hash.clone(), c);
                }
                Some(File::open(path)?)
            } else {
                None
            }
        } else {
            None
        };
        let mut missing = Vec::new();
        visit_download_chunks_until(&mf.chunks, interrupt, |i, c| {
            if read_chunk(&mut out, c).is_ok() {
                return Ok(());
            }
            if let (Some(f), Some(src)) = (&mut local, reuse.get(&c.hash)) {
                if let Ok(b) = read_verified_chunk(f, src) {
                    write_verified_chunk(&mut out, c, &b)?;
                    return Ok(());
                }
            }
            let sources = cloudsync_engine::catalog::candidates(&self.db.db, c)?;
            if let Some(data) = cloudsync_engine::catalog::reuse_verified(&self.w, c, sources) {
                write_verified_chunk(&mut out, c, &data)?;
                return Ok(());
            }
            missing.push(i);
            Ok(())
        })?;
        out.set_len(e.size)?;
        drop(local);
        check_watch_interrupt(interrupt)?;
        let target_path = self.w.path(p).ok();
        let cloud_batch = if self.cloud.is_some()
            && e.size > 0
            && target_path.as_ref().is_some_and(|tp| tp.exists())
        {
            self.cloud_progress.lock().ok().and_then(|g| g.clone())
        } else {
            None
        };
        let stage_path = self.w.work.join(&stage);
        Ok(Plan::Receive {
            stage,
            stage_path,
            out,
            mf,
            missing,
            target_path,
            cloud_batch,
        })
    }

    fn finish_download(&self, plan: Plan, interrupt: Interrupt<'_>) -> Result<String> {
        match plan {
            Plan::Receive { stage, mf, out, .. } => {
                drop(out);
                cloudsync_engine::catalog::store(&self.db.db, std::slice::from_ref(&mf))?;
                sync_dir(&self.w.work)?;
                check_watch_interrupt(interrupt)?;
                Ok(stage)
            }
            #[cfg(windows)]
            Plan::ReceiveNativeReplace { prepared, mf, .. } => {
                if interrupt.is_some_and(|f| f()) {
                    let _ = cloudsync_base::model::native_client_replacement::discard_unpublished(
                        &self.w, prepared,
                    );
                    return Err(WatchInterrupted.into());
                }
                let (stage_token, _intent) =
                    cloudsync_base::model::native_client_replacement::seal_candidate(
                        &self.w, prepared, &mf,
                    )?;
                cloudsync_engine::catalog::store(&self.db.db, std::slice::from_ref(&mf))?;
                sync_dir(&self.w.work)?;
                check_watch_interrupt(interrupt)?;
                Ok(stage_token)
            }
            _ => anyhow::bail!("unexpected upload plan"),
        }
    }

    pub(super) fn push(
        &self,
        s: &ClientState,
        p: &str,
        source: &str,
        e: &Entry,
        r: &Entry,
        progress: Option<&client_native_progress::Attempt<'_>>,
        interrupt: Option<&(dyn Fn() -> bool + Sync)>,
    ) -> Result<Entry> {
        let plan = self.prepare_push(s, p, source, e, r, interrupt)?;
        self.link()
            .transport(p, &plan, progress.filter(|_| p == source), interrupt)?;
        self.finish_push(p, e, plan, interrupt)
    }

    pub(super) fn download(
        &self,
        p: &str,
        e: &Entry,
        l: &Entry,
        progress: Option<&client_native_progress::Attempt<'_>>,
        interrupt: Option<&(dyn Fn() -> bool + Sync)>,
    ) -> Result<String> {
        self.download_with_history(p, e, l, true, progress, interrupt)
    }

    fn download_with_history(
        &self,
        p: &str,
        e: &Entry,
        l: &Entry,
        keep_history: bool,
        progress: Option<&client_native_progress::Attempt<'_>>,
        interrupt: Option<&(dyn Fn() -> bool + Sync)>,
    ) -> Result<String> {
        let plan = self.prepare_download_with_history(p, e, l, keep_history, interrupt)?;
        if let Err(err) = self.link().transport(p, &plan, progress, interrupt) {
            let _ = self.discard_unpublished_plan(plan);
            return Err(err);
        }
        self.finish_download(plan, interrupt)
    }

    #[cfg(windows)]
    pub(super) fn download_pinned_with_proof(
        &self, p:&str, e:&Entry, l:&Entry, interrupt:Interrupt<'_>,
    )->Result<(String,crate::client_replacement::ReceivingProof)>{
        let plan=self.prepare_download_with_history(p,e,l,true,interrupt)?;
        // CF old generation must still be the qualified pinned object. Do
        // not populate an ordinary reservation if its placeholder changed.
        if !matches!(&plan,Plan::Receive{..}){
            self.discard_unpublished_plan(plan)?;
            anyhow::bail!("pinned CF target changed before receiving stage; HOLD")
        }
        self.link().transport(p,&plan,None,interrupt)?;
        let proof=match &plan{
            Plan::Receive{stage,out,..}=>crate::client_replacement::ReceivingProof::capture(&self.w,stage,out)?,
            _=>unreachable!("pinned receiving plan already checked"),
        };
        Ok((self.finish_download(plan,interrupt)?,proof))
    }

    #[cfg(unix)]
    fn qualify_unix_client_replacement_hold(
        &self,
        p: &str,
        l: &Entry,
        e: &Entry,
    ) -> Result<()> {
        if l.kind == "file" && e.kind == "file" && !l.same(e) {
            // Unix native single-inode client retirement shares the OUT-01B
            // `unix_native_retirement` qualification gate. Ordinary shared-UID
            // Unix user directories cannot prove OS-enforced atomic target CAS
            // or writer/mmap isolation and remain PARTIAL/HOLD until validated
            // on real Linux/macOS runtimes.
            use cloudsync_base::model::unix_native_retirement::{
                qualify_unix_in_place_retirement, UnixOverwriteHoldError,
                UnixOverwriteQualification, UnixTargetIsolation,
            };
            match qualify_unix_in_place_retirement(
                &self.w, p, l, UnixTargetIsolation::OrdinarySharedUid,
            )? {
                UnixOverwriteQualification::Hold(reason) => {
                    return Err(UnixOverwriteHoldError(reason).into());
                }
                UnixOverwriteQualification::Qualified { .. } => {
                    anyhow::bail!("Unix client single-inode publication adapter not qualified; HOLD")
                }
            }
        }
        Ok(())
    }

    pub(super) fn apply_download(
        &mut self,
        p: &str,
        e: &Entry,
        l: &Entry,
        stage: String,
        interrupt: Interrupt<'_>,
    ) -> Result<()> {
        check_watch_interrupt(interrupt)?;
        #[cfg(windows)]
        if let Some(op_id) = cloudsync_base::history_id::native_client_replacement_op(&stage) {
            let op_id = op_id.to_owned();
            let (basis, _intent, _phase) =
                cloudsync_base::model::native_client_replacement::load_prepared_basis_and_intent(
                    &self.w, &op_id, p,
                )?;
            ensure!(
                basis.path == p
                    && basis.old_hash == l.hash
                    && basis.old_size == l.size
                    && basis.old_file_key == l.file_key
                    && basis.new_hash == e.hash
                    && basis.new_size == e.size,
                "native client replacement journal basis differs"
            );
            let op = Pending {
                apply: Apply {
                    path: p.into(),
                    old: l.clone(),
                    new: e.clone(),
                    stage: stage.clone(),
                    backup: basis.backup.clone(),
                },
                mutation: None,
            };
            self.db.prepare(&op)?;
            let (intent, receipt, basis) = self
                .w
                .apply_native_client_replacement(&op.apply, &mut |_| Ok(()))?;
            let owner = || -> Result<()> {
                self.w.require_exclusive_owner()?;
                self.w.verify()
            };
            // Independent readback of both final visible new inode and retired
            // original old inode, holding read-deny-write/delete leases across
            // the durable SQLite index/history acknowledgement transaction.
            let hold = intent.hold_projection_current(&receipt, &self.w, l, e, &owner)?;
            ensure!(
                hold.current().same(e),
                "downloaded content differs before acknowledgement"
            );
            self.db.finish(&op, e.clone(), &self.w)?;
            let projection_digest = digest(&serde_json::to_vec(&(
                "native-client-projection-v1",
                &op_id,
                p,
                hold.current(),
                hold.previous(),
            ))?);
            drop(hold);
            cloudsync_base::model::native_client_replacement::mark_projected_and_finalize(
                &self.w,
                &op_id,
                p,
                &receipt,
                &projection_digest,
                basis.keep_history,
            )?;
            if let Some(c) = &self.cloud {
                if e.kind == "file" {
                    c.mark(&self.w.root, p, e)?;
                }
            }
            return Ok(());
        }
        #[cfg(unix)]
        self.qualify_unix_client_replacement_hold(p, l, e)?;
        // The only qualified Windows file-to-file replacement is the typed
        // native token handled above. A legacy stage (including a CF fallback)
        // is not authority to reintroduce independent full-history copies.
        #[cfg(windows)]
        ensure!(l.kind != "file" || e.kind != "file" || l.same(e),
            "unqualified legacy client file replacement; HOLD without full-copy fallback");
        let op = Pending {
            apply: Apply {
                path: p.into(),
                old: l.clone(),
                new: e.clone(),
                stage: stage.clone(),
                backup: format!("retired-{}", new_id()),
            },
            mutation: None,
        };
        // A file moved away during download would leave recovery waiting for the missing original.
        ensure!(
            self.w.inspect(p, Some(l), false)?.same(l),
            "local file changed"
        );
        self.db.prepare(&op)?;
        self.w.apply(&op.apply)?;
        // Apply has a live durable journal. The visible file may still
        // share exactly two names with the verified private stage until
        // settlement; this is not an approval for ordinary user hardlinks.
        // Validate actual content without replacing the remote revision
        // or other existing acknowledgement fields with a local Entry.
        let observed = self.w.inspect_apply_destination(&op.apply)?;
        ensure!(
            observed.same(e),
            "downloaded content differs before acknowledgement"
        );
        self.db.finish(&op, e.clone(), &self.w)?;
        if !stage.is_empty() {
            let _ = fs::remove_file(self.w.work.join(stage));
        }
        if let Some(c) = &self.cloud {
            if e.kind == "file" {
                c.mark(&self.w.root, p, e)?;
            }
        }
        Ok(())
    }

    // A pass never spans a directory/rename/delete/decision barrier. Each
    // row's old index and preconditions are captured on the pass thread.
    pub(super) fn transfer_window(
        &mut self,
        rows: &[(String, Option<cloudsync_base::reconcile::Side>)],
        epoch: &str,
        seq: u64,
        advisory: Option<&client_native_progress::PassGuard>,
        interrupt: Interrupt<'_>,
        workers: &mut transfer::FileBatches,
    ) -> Result<std::collections::VecDeque<(String, String, Result<bool>)>> {
        use client_native_progress::Direction;
        let mut batch = Vec::new();
        let mut keys = BTreeSet::new();
        let limit = transfer::limits().files;
        if limit < 2 {
            return Ok(Default::default());
        }
        for (p, side) in rows.iter().take(limit) {
            if side.is_some() || self.exclusions.excludes(p) || interrupt.is_some_and(|f| f()) {
                break;
            }
            let (state, local) = cloudsync_engine::clientdb::path_state(&self.db, epoch, seq, p)?;
            let base = state.base.get(p).cloned().unwrap_or_default();
            let remote = state.remote.get(p).cloned().unwrap_or_default();
            if local.same(&remote)
                || local.kind == "dir"
                || base.kind == "dir"
                || remote.kind == "dir"
            {
                break;
            }
            let upload = if local.kind == "file" && remote.same(&base) {
                true
            } else if remote.kind == "file" && local.same(&base) && self.cloud.is_none() {
                false
            } else {
                break;
            };
            if !local.file_key.is_empty() && !keys.insert(local.file_key.clone()) {
                break;
            }
            batch.push((p, state, local, base, remote, upload));
        }
        if batch.len() < 2 {
            return Ok(Default::default());
        }
        let plans = batch
            .into_iter()
            .map(|(p, s, l, b, r, send)| {
                let progress = self.ordinary_progress(
                    p,
                    &l,
                    if send {
                        Direction::Upload
                    } else {
                        Direction::Download
                    },
                    advisory,
                );
                let plan = if send {
                    self.prepare_push(&s, p, p, &l, &r, interrupt)
                } else {
                    (|| {
                        ensure!(
                            self.w.inspect(p, None, true)?.same(&l),
                            "local file changed"
                        );
                        self.prepare_download(p, &r, &l, interrupt)
                    })()
                };
                (p, s, l, b, r, send, progress, plan)
            })
            .collect();
        let link = self.link();
        let results = workers.run(plans, |(p, s, l, b, r, send, progress, plan)| {
            let result = match plan {
                Ok(plan) => match link.transport(p, &plan, progress.as_ref(), interrupt) {
                    Ok(()) => Ok(plan),
                    Err(err) => Err((Some(plan), err)),
                },
                Err(err) => Err((None, err)),
            };
            Ok((p, s, l, b, r, send, progress, result))
        })?;
        let mut outcomes = std::collections::VecDeque::new();
        for job in results {
            let (p, mut state, local, base, remote, send, progress, result) = job?;
            let result = match result {
                Ok(plan) => Ok(plan),
                Err((Some(plan), err)) => {
                    let _ = self.discard_unpublished_plan(plan);
                    Err(err)
                }
                Err((None, err)) => Err(err),
            };
            let outcome = result.and_then(|plan| {
                let (entry, action) = if send {
                    let entry = self.finish_push(p, &local, plan, interrupt)?;
                    if let Some(c) = &self.cloud {
                        c.mark(&self.w.root, p, &entry)?;
                    }
                    (entry, "uploaded")
                } else {
                    let stage = self.finish_download(plan, interrupt)?;
                    self.apply_download(p, &remote, &local, stage, interrupt)?;
                    (remote, "downloaded")
                };
                self.finish_reconcile(&mut state, p, &local, &base, entry, action)?;
                if let Some(attempt) = &progress {
                    attempt.finish(
                        state
                            .base
                            .get(p)
                            .zip(state.observed.get(p))
                            .is_some_and(|(a, b)| a.same(b)),
                    );
                }
                Ok(send)
            });
            outcomes.push_back((p.clone(), local.file_key, outcome));
        }
        Ok(outcomes)
    }
}

#[cfg(all(test,windows))]
#[test]
fn actual_same_native_stamp_mmap_no_body_commit_never_dispatches()->Result<()>{
 use std::{io::Write,net::{TcpListener,TcpStream},os::windows::{fs::OpenOptionsExt,io::AsRawHandle}};
 use windows_sys::Win32::{Foundation::CloseHandle,System::Memory::{CreateFileMappingW,MapViewOfFile,FlushViewOfFile,UnmapViewOfFile,PAGE_READWRITE,FILE_MAP_WRITE}};
 const M:usize=1024*1024;const LEN:usize=64*M;
 let d=tempfile::tempdir()?;let path=d.path().join("source.bin");
 let mut writer=fs::OpenOptions::new().create_new(true).read(true).write(true).share_mode(7).open(&path)?;
 let mut b=vec![b'A';M];for _ in 0..64{writer.write_all(&b)?;}writer.sync_all()?;
 let mapping=unsafe{CreateFileMappingW(writer.as_raw_handle() as _,std::ptr::null(),PAGE_READWRITE,0,0,std::ptr::null())};
 ensure!(!mapping.is_null(),"fixture map failed");let view=unsafe{MapViewOfFile(mapping,FILE_MAP_WRITE,0,0,LEN)};
 ensure!(!view.Value.is_null(),"fixture view failed");
 struct MapGuard(windows_sys::Win32::Foundation::HANDLE,windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS);
 impl Drop for MapGuard{fn drop(&mut self){unsafe{UnmapViewOfFile(self.1);CloseHandle(self.0);}}}
 let _map=MapGuard(mapping,view);
 unsafe{std::ptr::write_bytes(view.Value.cast::<u8>(),b'B',LEN);ensure!(FlushViewOfFile(view.Value,LEN)!=0,"fixture initial flush");}
 b.fill(b'B');let mut h=blake3::Hasher::new();for _ in 0..64{h.update(&b);}
 let expected=Entry{kind:"file".into(),size:LEN as u64,hash:h.finalize().to_hex().to_string(),..Default::default()};
 let source=cloudsync_base::upload_source::StableUploadSource::open_workspace(&path,d.path(),cloudsync_base::upload_source::WorkspaceSourcePolicy{resident_cloud:true,approved_hardlinks:true})?;
 let before=fs::metadata(&path)?.modified()?;
 let listener=TcpListener::bind("127.0.0.1:0")?;listener.set_nonblocking(true)?;let addr=listener.local_addr()?;
 let mut sent=0u32;
 // Positive actual loopback dispatch represents the same closure used for the
 // real request; no special receipt fabricated by this fixture.
 dispatch_verified_source(Some(&source),&expected,||{let mut c=TcpStream::connect(addr)?;c.write_all(b"COMMIT")?;sent+=1;Ok(())})?;
 let (conn,_)=listener.accept()?;drop(conn);assert_eq!(sent,1);
 unsafe{std::ptr::write_bytes(view.Value.cast::<u8>(),b'C',LEN);ensure!(FlushViewOfFile(view.Value,LEN)!=0,"fixture second flush");}
 assert_eq!(before,fs::metadata(&path)?.modified()?,"same mtime fixture required");
 source.verify_unchanged().expect("same native stamp and identity fixture required");
 let error=dispatch_verified_source(Some(&source),&expected,||{let mut c=TcpStream::connect(addr)?;c.write_all(b"COMMIT")?;sent+=1;Ok(())}).unwrap_err();
 assert!(cloudsync_transfer_io::source::is_deferred(error.as_ref()));assert_eq!(sent,1);
 assert_eq!(listener.accept().unwrap_err().kind(),std::io::ErrorKind::WouldBlock);
 assert_eq!(d.path().read_dir()?.count(),1);
 println!("CS no-body 64MiB exact same metadata/native guard passes, current independent B3 rejects changed source; actual loopback commit never dispatched");
 Ok(())
}

#[cfg(all(windows, test))]
mod out20_single_inode_tests {
    use super::*;
    use cloudsync_base::managed_local_security as security;
    use cloudsync_base::model::native_client_replacement::{
        self, ClientReplacementHoldError, ClientReplacementHoldReason,
    };
    use cloudsync_base::native_replacement::{NativeReplacementIntent, NativeReplacementReceipt};
    use cloudsync_base::native_replacement_journal::Phase;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    const MIB: usize = 1024 * 1024;

    struct LoopbackServer {
        endpoint: String,
        shutdown: Option<tokio::sync::oneshot::Sender<()>>,
        thread: Option<std::thread::JoinHandle<Result<()>>>,
    }
    impl LoopbackServer {
        fn start(server: &crate::server::Server) -> Result<Self> {
            let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
            let endpoint = format!("http://{}", listener.local_addr()?);
            listener.set_nonblocking(true)?;
            let app = server.router();
            let (send, recv) = tokio::sync::oneshot::channel();
            let thread = std::thread::spawn(move || -> Result<()> {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(4)
                    .enable_all()
                    .build()?
                    .block_on(async move {
                        let listener = tokio::net::TcpListener::from_std(listener)?;
                        axum::serve(listener, app)
                            .with_graceful_shutdown(async move {
                                let _ = recv.await;
                            })
                            .await?;
                        Ok(())
                    })
            });
            Ok(Self {
                endpoint,
                shutdown: Some(send),
                thread: Some(thread),
            })
        }
        fn close(&mut self) -> Result<()> {
            if let Some(s) = self.shutdown.take() {
                let _ = s.send(());
            }
            if let Some(t) = self.thread.take() {
                t.join()
                    .map_err(|_| anyhow::anyhow!("loopback server thread panicked"))??;
            }
            Ok(())
        }
    }
    impl Drop for LoopbackServer {
        fn drop(&mut self) {
            let _ = self.close();
        }
    }

    fn write_incompressible_file(path: &Path, total_bytes: usize, mut seed: u32) -> Result<String> {
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        let mut block = vec![0u8; MIB];
        let mut hasher = blake3::Hasher::new();
        let mut remaining = total_bytes;
        while remaining > 0 {
            let n = remaining.min(MIB);
            for chunk in block[..n].chunks_exact_mut(4) {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                chunk.copy_from_slice(&seed.to_le_bytes());
            }
            for b in &mut block[n - (n % 4)..n] {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                *b = seed as u8;
            }
            f.write_all(&block[..n])?;
            hasher.update(&block[..n]);
            remaining -= n;
        }
        f.sync_all()?;
        Ok(hasher.finalize().to_hex().to_string())
    }

    fn hash_file_streaming(path: &Path) -> Result<(u64, String)> {
        let mut f = File::open(path)?;
        let mut h = blake3::Hasher::new();
        let mut buf = vec![0u8; MIB];
        let mut total = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            total += n as u64;
        }
        Ok((total, h.finalize().to_hex().to_string()))
    }

    fn native_id_of(path: &Path) -> Result<String> {
        let f = File::open(path)?;
        security::full_file_identity_handle(&f)
    }

    fn acl_of(path: &Path) -> Result<String> {
        let f = File::open(path)?;
        security::acl_fingerprint_handle(&f)
    }

    #[derive(Debug)]
    struct DiskCensusRow {
        rel: String,
        size: u64,
        full_id: String,
        b3: String,
    }

    fn census_workspace_files(w: &Workspace) -> Result<Vec<DiskCensusRow>> {
        let mut rows = Vec::new();
        for entry in walkdir::WalkDir::new(&w.root).min_depth(1) {
            let entry = entry?;
            if entry.file_type().is_dir() {
                continue;
            }
            let p = entry.path();
            let rel = p
                .strip_prefix(&w.root)?
                .to_string_lossy()
                .replace('\\', "/");
            if rel.eq_ignore_ascii_case(".cloudsync-work/instance.lock")
                || rel.eq_ignore_ascii_case(".cloudsync-work/desktop.ini")
            {
                continue;
            }
            let (size, b3) = hash_file_streaming(p)?;
            let full_id = native_id_of(p)?;
            rows.push(DiskCensusRow {
                rel,
                size,
                full_id,
                b3,
            });
        }
        rows.sort_by(|a, b| a.rel.cmp(&b.rel));
        Ok(rows)
    }

    fn query_projected_receipts(
        w: &Workspace,
        target: &str,
    ) -> Result<Vec<(String, Phase, NativeReplacementReceipt)>> {
        let scope = native_client_replacement::scope(w)?;
        let conn = cloudsync_engine::workspace_policy_state::open_owned_workspace_state(w, false)?
            .context("shared state.db missing")?;
        let mut stmt = conn.prepare(
            "SELECT op FROM native_replacement_intent WHERE scope=?1 AND target=?2 ORDER BY op",
        )?;
        let ops: Vec<String> = stmt
            .query_map(rusqlite::params![scope, target], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        drop(stmt);
        let journal = cloudsync_base::native_replacement_journal::ReplacementJournal::open_existing_module(
            conn, &scope,
        )?
        .context("replacement journal module missing")?;
        let mut out = Vec::new();
        for op in ops {
            let rec = journal.load::<NativeReplacementIntent, NativeReplacementReceipt>(&op, target)?;
            if let Some(receipt) = rec.receipt {
                out.push((op, rec.phase, receipt));
            }
        }
        Ok(out)
    }

    // Transfer buffers are at most 8 MiB, so 64 MiB already shows a hidden whole copy.
    #[test]
    fn out20_ordinary_update_64mib_single_inode_zero_copy_and_full_census() -> Result<()> {
        ordinary_update_at_size(64 * MIB)
    }
    #[test]
    #[ignore = "explicit production-scale 512 MiB acceptance; excluded from routine unit tests"]
    fn out20_ordinary_update_512mib_single_inode_zero_copy_and_full_census() -> Result<()> {
        ordinary_update_at_size(512 * MIB)
    }
    fn ordinary_update_at_size(size_big: usize) -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let base = tmp.path().canonicalize()?;
        let server_root = base.join("server-root");
        let server_state = base.join("server-state");
        let client_root = base.join("client-root");
        let client_state = base.join("client-state");
        for d in [&server_root, &server_state, &client_root, &client_state] {
            fs::create_dir(d)?;
        }
        let token = format!("out20-ordinary-{}", new_id());
        let old_b3 = write_incompressible_file(&server_root.join("big.bin"), size_big, 0x1357_9bdf)?;
        let server = crate::server::Server::open(&server_root, &server_state, token.clone())?;
        let mut loopback = LoopbackServer::start(&server)?;
        let mut client = Client::open(
            &client_root,
            &client_state,
            loopback.endpoint.clone(),
            token.clone(),
            false,
        )?;
        client.sync_once(true)?;
        let active_path = client.w.root.join("big.bin");
        let (init_size, init_b3) = hash_file_streaming(&active_path)?;
        ensure!(init_size == size_big as u64 && init_b3 == old_b3);
        let old_active_inode = native_id_of(&active_path)?;
        let old_acl = acl_of(&active_path)?;

        // Update server copy to a completely distinct incompressible file.
        let new_b3 = write_incompressible_file(&server_root.join("big.bin"), size_big, 0x2468_ace1)?;
        ensure!(new_b3 != old_b3);
        {
            let mut sdb = server.db.lock().unwrap();
            sdb.observe_filesystem(&server.w, true)?;
        }

        // Verify ordinary concurrent external read access is NEVER blocked
        // during prepare + download transport, and verify an external
        // shared reader survives the physical move (Phase 0 -> 7) in the
        // dedicated concurrent-reader test below.
        {
            let mut probe_reader = fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .open(&active_path)?;
            let mut first_kb = [0u8; 1024];
            probe_reader.read_exact(&mut first_kb)?;
            drop(probe_reader);
        }

        // Run real production ordinary download replacement.
        client.sync_once(true)?;

        // Inspect shared state.db receipt, active inode, archived history inode, and ACLs.
        let receipts = query_projected_receipts(&client.w, "big.bin")?;
        ensure!(receipts.len() == 1, "expected 1 committed replacement receipt");
        let (op_id, phase, receipt) = &receipts[0];
        ensure!(*phase == Phase::Projected, "expected Phase::Projected, got {phase:?}");
        let (receipt_old_inode, received_stage_inode, history_leaf) =
            native_client_replacement::receipt_native_identities(receipt)?;

        let new_active_inode = native_id_of(&active_path)?;
        let new_acl = acl_of(&active_path)?;
        let archive_path = client.w.work.join(&history_leaf);
        let archived_history_inode = native_id_of(&archive_path)?;
        security::private_file(&archive_path)?;

        // Core OUT-20 P0 single-inode assertions:
        assert_eq!(old_active_inode, archived_history_inode, "old_active_inode MUST equal archived_history_inode");
        assert_eq!(old_active_inode, receipt_old_inode, "receipt old inode mismatch");
        assert_eq!(received_stage_inode, new_active_inode, "received_stage_inode MUST equal new_active_inode");
        assert_ne!(old_active_inode, new_active_inode, "old and new inodes must be distinct");
        assert_eq!(new_acl, old_acl, "active file ACL must be preserved");

        // Verify SQLite history table + usage + download_file readback.
        let versions = crate::storage::list(&client.db, Some("big.bin"), None, 16)?;
        assert_eq!(versions.len(), 1);
        assert_eq!(format!("retired-{}", versions[0].id), history_leaf);
        assert_eq!(versions[0].entry.size, size_big as u64);
        assert_eq!(versions[0].entry.hash, old_b3);
        let usage = crate::storage::usage(&client.w, &client.db)?;
        assert_eq!(usage.history_bytes, size_big as u64);
        assert_eq!(usage.unmanaged_bytes, 0, "zero duplicate rollback copy permitted");
        assert_eq!(usage.staging_bytes, 0, "zero leftover stage permitted");
        let hist_reader = crate::storage::download_file(&client.w, &versions[0])?;
        assert_eq!(security::full_file_identity_handle(&hist_reader)?, old_active_inode);
        drop(hist_reader);

        // Full disk census: enumerate every file in workspace + .cloudsync-work.
        let census = census_workspace_files(&client.w)?;
        for row in &census {
            println!(
                "OUT20_ORDINARY_CENSUS rel={} size={} inode={} b3={}",
                row.rel, row.size, row.full_id, row.b3
            );
        }
        assert_eq!(census.len(), 2, "expected exact 2 files (1 active + 1 archived history), got {census:?}");
        assert_eq!(census[0].rel, format!(".cloudsync-work/{history_leaf}"));
        assert_eq!(census[0].size, size_big as u64);
        assert_eq!(census[0].full_id, old_active_inode);
        assert_eq!(census[0].b3, old_b3);
        assert_eq!(census[1].rel, "big.bin");
        assert_eq!(census[1].size, size_big as u64);
        assert_eq!(census[1].full_id, new_active_inode);
        assert_eq!(census[1].b3, new_b3);
        assert!(client.db.pending()?.is_none());

        println!(
            "OUT20_ORDINARY_PASS op={} old_active_inode={} archived_history_inode={} received_stage_inode={} new_active_inode={} old_b3={} new_b3={} unmanaged_bytes=0 staging_bytes=0",
            op_id, old_active_inode, archived_history_inode, received_stage_inode, new_active_inode, old_b3, new_b3
        );
        drop(client);
        loopback.close()?;
        Ok(())
    }

    // Transfer buffers are at most 8 MiB, so 64 MiB already shows a hidden whole copy.
    #[test]
    fn out20_batch_transfer_window_64mib_single_inode_zero_copy_census() -> Result<()> {
        batch_transfer_window_at_size(64 * MIB)
    }
    #[test]
    #[ignore = "explicit production-scale 512 MiB acceptance; excluded from routine unit tests"]
    fn out20_batch_transfer_window_512mib_single_inode_zero_copy_census() -> Result<()> {
        batch_transfer_window_at_size(512 * MIB)
    }
    fn batch_transfer_window_at_size(size_big: usize) -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let base = tmp.path().canonicalize()?;
        let server_root = base.join("server-root");
        let server_state = base.join("server-state");
        let client_root = base.join("client-root");
        let client_state = base.join("client-state");
        for d in [&server_root, &server_state, &client_root, &client_state] {
            fs::create_dir(d)?;
        }
        let token = format!("out20-batch-{}", new_id());
        let old_big_b3 =
            write_incompressible_file(&server_root.join("batch_a_big.bin"), size_big, 0x3141_5926)?;
        let old_sib_b3 =
            write_incompressible_file(&server_root.join("batch_b_4m.bin"), 4 * MIB, 0x2718_2818)?;
        let server = crate::server::Server::open(&server_root, &server_state, token.clone())?;
        let mut loopback = LoopbackServer::start(&server)?;
        let mut client = Client::open(
            &client_root,
            &client_state,
            loopback.endpoint.clone(),
            token.clone(),
            false,
        )?;
        client.sync_once(true)?;
        let old_big_inode = native_id_of(&client.w.root.join("batch_a_big.bin"))?;
        let old_sib_inode = native_id_of(&client.w.root.join("batch_b_4m.bin"))?;

        // Update both files so sync_once enters Client::transfer_window (batch len == 2).
        let new_big_b3 =
            write_incompressible_file(&server_root.join("batch_a_big.bin"), size_big, 0x5152_5354)?;
        let new_sib_b3 =
            write_incompressible_file(&server_root.join("batch_b_4m.bin"), 4 * MIB, 0x6162_6364)?;
        {
            let mut sdb = server.db.lock().unwrap();
            sdb.observe_filesystem(&server.w, true)?;
        }
        client.sync_once(true)?;

        let mut expected_leaves = Vec::new();
        for (rel, old_inode, old_b3, new_b3, size) in [
            ("batch_a_big.bin", &old_big_inode, &old_big_b3, &new_big_b3, size_big as u64),
            ("batch_b_4m.bin", &old_sib_inode, &old_sib_b3, &new_sib_b3, (4 * MIB) as u64),
        ] {
            let receipts = query_projected_receipts(&client.w, rel)?;
            assert_eq!(receipts.len(), 1, "expected 1 receipt for {rel}");
            assert_eq!(receipts[0].1, Phase::Projected);
            let (r_old, received_stage_inode, leaf) =
                native_client_replacement::receipt_native_identities(&receipts[0].2)?;
            let new_active_inode = native_id_of(&client.w.root.join(rel))?;
            let archived_inode = native_id_of(&client.w.work.join(&leaf))?;
            assert_eq!(old_inode, &archived_inode, "{rel}: old_active_inode == archived_history_inode");
            assert_eq!(old_inode, &r_old);
            assert_eq!(received_stage_inode, new_active_inode, "{rel}: received_stage_inode == new_active_inode");
            assert_ne!(old_inode, &new_active_inode);
            let (a_sz, a_b3) = hash_file_streaming(&client.w.root.join(rel))?;
            let (h_sz, h_b3) = hash_file_streaming(&client.w.work.join(&leaf))?;
            assert_eq!((a_sz, &a_b3), (size, new_b3));
            assert_eq!((h_sz, &h_b3), (size, old_b3));
            expected_leaves.push(format!(".cloudsync-work/{leaf}"));
            println!(
                "OUT20_BATCH_PASS rel={} old_inode={} archived_inode={} stage_inode={} new_inode={} size={}",
                rel, old_inode, archived_inode, received_stage_inode, new_active_inode, size
            );
        }
        let usage = crate::storage::usage(&client.w, &client.db)?;
        assert_eq!(usage.history_bytes, (size_big + 4 * MIB) as u64);
        assert_eq!(usage.unmanaged_bytes, 0);
        assert_eq!(usage.staging_bytes, 0);

        let census = census_workspace_files(&client.w)?;
        assert_eq!(census.len(), 4, "expected exact 4 files (2 active + 2 retired), got {census:?}");
        for row in &census {
            assert!(
                !row.rel.contains("download-")
                    && !row.rel.contains("history-copy-")
                    && !row.rel.contains(".cloudsync-localapply-"),
                "unexpected extra artifact in census: {}",
                row.rel
            );
        }
        drop(client);
        loopback.close()?;
        Ok(())
    }

    #[test]
    fn out20_same_content_and_history_on_off_single_inode_semantics() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let base = tmp.path().canonicalize()?;
        let server_root = base.join("server-root");
        let server_state = base.join("server-state");
        let client_root = base.join("client-root");
        let client_state = base.join("client-state");
        for d in [&server_root, &server_state, &client_root, &client_state] {
            fs::create_dir(d)?;
        }
        let token = format!("out20-same-hist-{}", new_id());
        let v1 = b"out20 version one payload";
        let v2 = b"out20 version two payload (no history)";
        let v3 = b"out20 version three payload (history on)";
        fs::write(server_root.join("doc.bin"), v1)?;
        let server = crate::server::Server::open(&server_root, &server_state, token.clone())?;
        let mut loopback = LoopbackServer::start(&server)?;
        let mut client = Client::open(
            &client_root,
            &client_state,
            loopback.endpoint.clone(),
            token.clone(),
            false,
        )?;
        client.sync_once(true)?;
        let active = client.w.root.join("doc.bin");
        let inode_v1 = native_id_of(&active)?;
        let local_v1 = client.w.inspect("doc.bin", None, true)?;

        // 1. Same content: zero copy, zero history, original inode preserved.
        client.sync_once(true)?;
        assert_eq!(native_id_of(&active)?, inode_v1);
        assert!(crate::storage::list(&client.db, Some("doc.bin"), None, 16)?.is_empty());

        // Same content via direct apply_download with foreign replacement rejected.
        let mut foreign_same = local_v1.clone();
        foreign_same.file_key = "deadbeef:0000000000000001".into();
        let same_apply = Apply {
            path: "doc.bin".into(),
            old: foreign_same,
            new: local_v1.wire(),
            stage: String::new(),
            backup: format!("retired-{}", new_id()),
        };
        assert!(client.w.apply(&same_apply).is_err());
        assert_eq!(native_id_of(&active)?, inode_v1);

        // 2. History OFF: safe single-inode swap -> commit -> project -> dispose retired old inode.
        fs::write(server_root.join("doc.bin"), v2)?;
        let remote_v2 = {
            let mut sdb = server.db.lock().unwrap();
            sdb.observe_filesystem(&server.w, true)?;
            sdb.entry("doc.bin")?.wire()
        };
        let stage_off = client.download_with_history("doc.bin", &remote_v2, &local_v1, false, None, None)?;
        client.apply_download("doc.bin", &remote_v2, &local_v1, stage_off, None)?;
        let inode_v2 = native_id_of(&active)?;
        assert_ne!(inode_v2, inode_v1);
        assert_eq!(fs::read(&active)?, v2);
        assert!(crate::storage::list(&client.db, Some("doc.bin"), None, 16)?.is_empty());
        let census_off = census_workspace_files(&client.w)?;
        assert_eq!(census_off.len(), 1, "history OFF must leave only 1 active file: {census_off:?}");
        assert_eq!(census_off[0].rel, "doc.bin");
        assert_eq!(census_off[0].full_id, inode_v2);
        let receipts_off = query_projected_receipts(&client.w, "doc.bin")?;
        assert_eq!(receipts_off.len(), 1);
        assert_eq!(receipts_off[0].1, Phase::Projected);
        let (_, stage_inode_v2, _) = native_client_replacement::receipt_native_identities(&receipts_off[0].2)?;
        assert_eq!(stage_inode_v2, inode_v2);

        // 3. History ON: retains exact inode_v2 as archived history, promotes inode_v3.
        let local_v2 = client.w.inspect("doc.bin", None, true)?;
        fs::write(server_root.join("doc.bin"), v3)?;
        let remote_v3 = {
            let mut sdb = server.db.lock().unwrap();
            sdb.observe_filesystem(&server.w, true)?;
            sdb.entry("doc.bin")?.wire()
        };
        let stage_on = client.download_with_history("doc.bin", &remote_v3, &local_v2, true, None, None)?;
        client.apply_download("doc.bin", &remote_v3, &local_v2, stage_on, None)?;
        let inode_v3 = native_id_of(&active)?;
        assert_ne!(inode_v3, inode_v2);
        let versions = crate::storage::list(&client.db, Some("doc.bin"), None, 16)?;
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].entry.hash, digest(v2));
        let archive_v2 = client.w.work.join(format!("retired-{}", versions[0].id));
        assert_eq!(native_id_of(&archive_v2)?, inode_v2, "history ON must archive exact old inode");
        assert_eq!(fs::read(&archive_v2)?, v2);
        assert_eq!(fs::read(&active)?, v3);
        let census_on = census_workspace_files(&client.w)?;
        assert_eq!(census_on.len(), 2, "history ON must leave exact 2 files: {census_on:?}");
        drop(client);
        loopback.close()?;
        Ok(())
    }

    #[test]
    fn out20_external_mutation_replacement_busy_wrong_acl_and_cross_volume_hold() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let base = tmp.path().canonicalize()?;
        let server_root = base.join("server-root");
        let server_state = base.join("server-state");
        let client_root = base.join("client-root");
        let client_state = base.join("client-state");
        for d in [&server_root, &server_state, &client_root, &client_state] {
            fs::create_dir(d)?;
        }
        let token = format!("out20-hold-{}", new_id());
        fs::write(server_root.join("item.bin"), b"old1")?;
        let server = crate::server::Server::open(&server_root, &server_state, token.clone())?;
        let mut loopback = LoopbackServer::start(&server)?;
        let client = Client::open(
            &client_root,
            &client_state,
            loopback.endpoint.clone(),
            token.clone(),
            false,
        )?;
        // Seed initial local copy matching server.
        fs::write(client.w.root.join("item.bin"), b"old1")?;
        let active = client.w.root.join("item.bin");
        let old = client.w.inspect("item.bin", None, true)?;
        let old_inode = native_id_of(&active)?;

        fs::write(server_root.join("item.bin"), b"new2")?;
        let remote = {
            let mut sdb = server.db.lock().unwrap();
            sdb.observe_filesystem(&server.w, true)?;
            sdb.entry("item.bin")?.wire()
        };

        // Case 0: Concurrent external reader (`FILE_SHARE_READ|WRITE|DELETE`)
        // is NEVER blocked during prepare + download transport, AND can keep
        // reading the original inode seamlessly across the Phase 0 -> 7 move!
        {
            let plan = client.prepare_download("item.bin", &remote, &old, None)?;
            let mut reader_during_dl = fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .open(&active)?;
            client.link().transport("item.bin", &plan, None, None)?;
            let mut buf = Vec::new();
            reader_during_dl.read_to_end(&mut buf)?;
            assert_eq!(buf, b"old1");
            drop(reader_during_dl);
            let stage_token = client.finish_download(plan, None)?;
            let (basis, _, _) = native_client_replacement::load_prepared_basis_and_intent(
                &client.w,
                cloudsync_base::history_id::native_client_replacement_op(&stage_token).unwrap(),
                "item.bin",
            )?;
            let op_apply = Apply {
                path: "item.bin".into(),
                old: old.clone(),
                new: remote.clone(),
                stage: stage_token,
                backup: basis.backup.clone(),
            };
            let mut reader_across_move = fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .open(&active)?;
            let (_intent, receipt, _) = client
                .w
                .apply_native_client_replacement(&op_apply, &mut |_| Ok(()))?;
            reader_across_move.seek(SeekFrom::Start(0))?;
            let mut moved_buf = Vec::new();
            reader_across_move.read_to_end(&mut moved_buf)?;
            assert_eq!(moved_buf, b"old1", "concurrent reader lost bytes across single-inode move");
            drop(reader_across_move);
            let op_id = cloudsync_base::history_id::native_client_replacement_op(&op_apply.stage).unwrap();
            let proj = digest(b"out20-concurrent-reader-proj");
            native_client_replacement::mark_projected_and_finalize(
                &client.w, op_id, "item.bin", &receipt, &proj, false,
            )?;
            assert_eq!(fs::read(&active)?, b"new2");
            // Restore original fixture for remaining negative cases.
            fs::write(&active, b"old1")?;
        }
        let old = client.w.inspect("item.bin", None, true)?;
        let old_inode = native_id_of(&active)?;

        // Case 1: DELETE-denied handle (FILE_SHARE_READ|WRITE) -> deferred Busy HOLD, 0 stage/copies.
        {
            let lock = fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .open(&active)?;
            let err = client
                .download("item.bin", &remote, &old, None, None)
                .expect_err("DELETE-denied file must HOLD");
            assert!(cloudsync_transfer_io::source::is_deferred(err.as_ref()), "{err:#}");
            assert_eq!(census_workspace_files(&client.w)?.len(), 1);
            drop(lock);
        }

        // Case 2: External same-size + same-mtime mutation during download -> rejected before seal,
        // unpublished stage cleanly disposed (-1 -> -3), user's edit preserved.
        {
            let plan = client.prepare_download("item.bin", &remote, &old, None)?;
            client.link().transport("item.bin", &plan, None, None)?;
            let stamp = fs::metadata(&active)?.modified()?;
            let mut ext = fs::OpenOptions::new().write(true).open(&active)?;
            ext.write_all(b"MUT!")?;
            ext.sync_all()?;
            ext.set_modified(stamp)?;
            drop(ext);
            assert!(
                client.finish_download(plan, None).is_err(),
                "same-size/same-mtime external mutation must be rejected at seal"
            );
            assert_eq!(fs::read(&active)?, b"MUT!");
            assert_eq!(native_id_of(&active)?, old_inode);
            assert_eq!(
                census_workspace_files(&client.w)?.len(),
                1,
                "failed pre-seal must leave zero stage or history copies"
            );
            // Restore fixture for next case.
            fs::write(&active, b"old1")?;
        }

        // Case 3: External inode replacement (same bytes, new inode!) during download -> rejected.
        {
            let old_now = client.w.inspect("item.bin", None, true)?;
            let plan = client.prepare_download("item.bin", &remote, &old_now, None)?;
            client.link().transport("item.bin", &plan, None, None)?;
            let temp_replace = client.w.root.join("swap.tmp");
            fs::write(&temp_replace, b"old1")?;
            fs::remove_file(&active)?;
            fs::rename(&temp_replace, &active)?;
            let replaced_inode = native_id_of(&active)?;
            assert_ne!(replaced_inode, old_inode);
            assert!(
                client.finish_download(plan, None).is_err(),
                "external same-byte inode replacement must be rejected at seal"
            );
            assert_eq!(native_id_of(&active)?, replaced_inode);
            assert_eq!(census_workspace_files(&client.w)?.len(), 1);
        }

        // Case 4: Cross-volume qualification MUST HOLD explicitly (no silent copy fallback).
        {
            let err = native_client_replacement::verify_same_volume_ids(
                "0000000050a529f8:00000000000000010000000000000002",
                "0000000099999999:00000000000000010000000000000003",
                "0000000099999999:00000000000000010000000000000004",
            )
            .expect_err("distinct volume serials must HOLD");
            assert!(matches!(
                err.downcast_ref::<ClientReplacementHoldError>(),
                Some(ClientReplacementHoldError(
                    ClientReplacementHoldReason::CrossVolume { .. }
                ))
            ));
        }

        // Case 5: Real NTFS directory junction (reparse ancestor, potential cross-volume mount) -> HOLD, 0 copy.
        {
            let external_target_dir = base.join("junction-target");
            fs::create_dir(&external_target_dir)?;
            fs::write(external_target_dir.join("j.bin"), b"old-j")?;
            let junction_path = client.w.root.join("jdir");
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junction_path.to_string_lossy(),
                    &external_target_dir.to_string_lossy(),
                ])
                .status()?;
            ensure!(status.success(), "mklink /J fixture creation failed");
            let j_old = Entry {
                kind: "file".into(),
                size: 5,
                hash: digest(b"old-j"),
                file_key: file_key(
                    &external_target_dir.join("j.bin"),
                    &fs::metadata(external_target_dir.join("j.bin"))?,
                ),
                ..Default::default()
            };
            let j_new = Entry {
                kind: "file".into(),
                size: 5,
                hash: digest(b"new-j"),
                ..Default::default()
            };
            let err = native_client_replacement::prepare_candidate(
                &client.w, "jdir/j.bin", &j_old, &j_new, true,
            )
            .err()
            .context("junction ancestor must HOLD")?;
            assert!(
                matches!(
                    err.downcast_ref::<ClientReplacementHoldError>(),
                    Some(ClientReplacementHoldError(
                        ClientReplacementHoldReason::UnqualifiedPath { .. }
                    ))
                ),
                "unexpected junction error: {err:#}"
            );
            assert_eq!(fs::read(external_target_dir.join("j.bin"))?, b"old-j");
            let _ = fs::remove_dir(&junction_path);
        }

        // Case 6: Wrong ACL / foreign owner -> HOLD, 0 copy fallback.
        {
            let foreign_file = client.w.root.join("wrong_acl.bin");
            fs::write(&foreign_file, b"old-acl")?;
            let fk = file_key(&foreign_file, &fs::metadata(&foreign_file)?);
            ensure!(!fk.is_empty(), "fixture file_key unavailable");
            let sys_ini = PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot")?)
                .join("win.ini");
            ensure!(
                security::acl_fingerprint(&sys_ini).is_err(),
                "SystemRoot\\win.ini must not belong to current user"
            );
            let icacls = std::process::Command::new("icacls")
                .arg(&foreign_file)
                .args(["/inheritance:r", "/grant:r", "BUILTIN\\Administrators:F"])
                .output()?;
            if icacls.status.success() && security::acl_fingerprint(&foreign_file).is_err() {
                let w_old = Entry {
                    kind: "file".into(),
                    size: 7,
                    hash: digest(b"old-acl"),
                    file_key: fk,
                    ..Default::default()
                };
                let w_new = Entry {
                    kind: "file".into(),
                    size: 7,
                    hash: digest(b"new-acl"),
                    ..Default::default()
                };
                let err = native_client_replacement::prepare_candidate(
                    &client.w,
                    "wrong_acl.bin",
                    &w_old,
                    &w_new,
                    true,
                )
                .err()
                .context("wrong ACL file must HOLD")?;
                assert!(
                    err.downcast_ref::<ClientReplacementHoldError>().is_some(),
                    "unexpected wrong ACL error: {err:#}"
                );
                // Restore permissions so tempdir cleanup succeeds cleanly.
                let _ = std::process::Command::new("icacls")
                    .arg(&foreign_file)
                    .args(["/reset"])
                    .output();
                assert_eq!(fs::read(&foreign_file)?, b"old-acl");
            } else {
                let _ = std::process::Command::new("icacls")
                    .arg(&foreign_file)
                    .args(["/reset"])
                    .output();
            }
            let _ = fs::remove_file(&foreign_file);
        }

        drop(client);
        loopback.close()?;
        Ok(())
    }

    #[test]
    fn out20_fault_injection_crash_restart_every_phase_and_unknown_commit_preservation(
    ) -> Result<()> {
        // As the program does first. Files of an elevated test belong to
        // Administrators otherwise, and those are never replaced.
        security::own_created_objects()?;
        // Part A: Crash after every phase (Prepared .. Archived), drop all state,
        // reopen cold, run real Index::recover + reconcile_committed_projections.
        for stop_phase in [
            Phase::OldMoveArmed,
            Phase::OldQuarantined,
            Phase::NewMoveArmed,
            Phase::NewVerified,
            Phase::ArchiveArmed,
            Phase::Archived,
        ] {
            let tmp = tempfile::tempdir()?;
            let root = tmp.path().canonicalize()?.join("root");
            let state = tmp.path().canonicalize()?.join("state");
            fs::create_dir(&root)?;
            let old_bytes = format!("old-crash-payload-{stop_phase:?}").into_bytes();
            let new_bytes = format!("new-crash-payload-{stop_phase:?}").into_bytes();
            let target = root.join("crash.bin");
            fs::write(&target, &old_bytes)?;
            let old_inode = native_id_of(&target)?;
            let old_acl = acl_of(&target)?;

            let (stage_inode, history_id) = {
                let w = Workspace::open(&root, &state)?;
                let db = Index::open(&w.state.join("index.db"), &w.root)?;
                let old_entry = w.inspect("crash.bin", None, true)?;
                let mf = manifest(&new_bytes[..])?;
                let new_entry = mf.entry();
                let prepared = native_client_replacement::prepare_candidate(
                    &w, "crash.bin", &old_entry, &new_entry, true,
                )?;
                let stage_inode = security::full_file_identity_handle(&prepared.exclusive)?;
                let backup = prepared.basis.backup.clone();
                let history_id = prepared.basis.history_id.clone();
                prepared.exclusive.writer_at(0).write_all(&new_bytes)?;
                prepared.exclusive.set_len(new_bytes.len() as u64)?;
                let (stage_token, _intent) =
                    native_client_replacement::seal_candidate(&w, prepared, &mf)?;
                let op = Pending {
                    apply: Apply {
                        path: "crash.bin".into(),
                        old: old_entry,
                        new: new_entry,
                        stage: stage_token,
                        backup,
                    },
                    mutation: None,
                };
                db.prepare(&op)?;
                let crashed = w.apply_native_client_replacement(&op.apply, &mut |ph| {
                    if ph == stop_phase {
                        anyhow::bail!("injected crash right after {ph:?}");
                    }
                    Ok(())
                });
                assert!(crashed.is_err(), "crash hook did not fire at {stop_phase:?}");
                (stage_inode, history_id)
            };

            // Cold restart & real production recovery path (Index::recover).
            let w = Workspace::open(&root, &state)?;
            let mut db = Index::open(&w.state.join("index.db"), &w.root)?;
            db.recover(&w)?;
            assert!(db.pending()?.is_none(), "pending should clear after recovery from {stop_phase:?}");
            let projected = native_client_replacement::reconcile_committed_projections(
                &w,
                db.pending()?.is_some(),
                |hid, basis| {
                    let v = crate::storage::version(&db, hid)?;
                    Ok(v.path == basis.path && v.entry.hash == basis.old_hash)
                },
            )?;
            assert_eq!(projected, 1, "expected 1 recovered projection from {stop_phase:?}");

            let archive = w.work.join(format!("retired-{history_id}"));
            assert_eq!(native_id_of(&target)?, stage_inode, "stage inode mismatch after {stop_phase:?}");
            assert_eq!(native_id_of(&archive)?, old_inode, "old inode mismatch after {stop_phase:?}");
            assert_eq!(acl_of(&target)?, old_acl);
            assert_eq!(fs::read(&target)?, new_bytes);
            assert_eq!(fs::read(&archive)?, old_bytes);
            security::private_file(&archive)?;
            let versions = crate::storage::list(&db, Some("crash.bin"), None, 16)?;
            assert_eq!(versions.len(), 1);
            assert_eq!(versions[0].id, history_id);
            let census = census_workspace_files(&w)?;
            assert_eq!(census.len(), 2, "zero extra copies after {stop_phase:?}: {census:?}");
        }

        // Part B: Crash at Phase -1 (CandidateBound) -> scanner skips owned stage,
        // competing replacement HELD (PendingReplacementOverlap), old untouched.
        {
            let tmp = tempfile::tempdir()?;
            let root = tmp.path().canonicalize()?.join("root");
            let state = tmp.path().canonicalize()?.join("state");
            fs::create_dir(&root)?;
            let target = root.join("bound.bin");
            fs::write(&target, b"bound-old")?;
            let old_inode = native_id_of(&target)?;
            let stage_path = {
                let w = Workspace::open(&root, &state)?;
                let old_entry = w.inspect("bound.bin", None, true)?;
                let new_entry = manifest(&b"bound-new"[..])?.entry();
                let prepared = native_client_replacement::prepare_candidate(
                    &w, "bound.bin", &old_entry, &new_entry, true,
                )?;
                prepared.exclusive.writer_at(0).write_all(b"partial")?;
                prepared.exclusive.sync_all()?;
                prepared.stage_path.clone()
                // Drop without seal/discard -> simulated crash in Phase -1!
            };
            assert!(stage_path.exists());
            let w = Workspace::open(&root, &state)?;
            let mut seen = Vec::new();
            let deferred = w.scan_each_filtered_deferred(
                true,
                |_| Ok(None),
                |name, _, _| {
                    seen.push(name);
                    Ok(())
                },
                |_, _| true,
            )?;
            assert!(deferred.is_empty());
            assert_eq!(seen, vec!["bound.bin".to_string()], "scanner must skip owned Phase -1 stage");
            let old_entry = w.inspect("bound.bin", None, true)?;
            let other_new = manifest(&b"competing-new"[..])?.entry();
            let overlap = native_client_replacement::prepare_candidate(
                &w, "bound.bin", &old_entry, &other_new, true,
            )
            .err()
            .context("competing replacement during Phase -1 must HOLD")?;
            assert!(
                overlap
                    .downcast_ref::<cloudsync_base::native_replacement_journal::PendingReplacementOverlap>()
                    .is_some(),
                "expected PendingReplacementOverlap, got {overlap:#}"
            );
            assert_eq!(fs::read(&target)?, b"bound-old");
            assert_eq!(native_id_of(&target)?, old_inode);
        }

        // Part C: Unknown Commit Preservation (crash at Phase::Committed = 7 BEFORE
        // db.finish / journal.projected), BOTH clean restart AND post-commit external edit!
        for external_edit in [false, true] {
            let tmp = tempfile::tempdir()?;
            let root = tmp.path().canonicalize()?.join("root");
            let state = tmp.path().canonicalize()?.join("state");
            fs::create_dir(&root)?;
            let target = root.join("unknown.bin");
            fs::write(&target, b"old-u1")?;
            let old_inode = native_id_of(&target)?;

            let (stage_inode, history_id, op_id, pending_op) = {
                let w = Workspace::open(&root, &state)?;
                let db = Index::open(&w.state.join("index.db"), &w.root)?;
                let old_entry = w.inspect("unknown.bin", None, true)?;
                let mf = manifest(&b"new-u2"[..])?;
                let new_entry = mf.entry();
                let prepared = native_client_replacement::prepare_candidate(
                    &w, "unknown.bin", &old_entry, &new_entry, true,
                )?;
                let stage_inode = security::full_file_identity_handle(&prepared.exclusive)?;
                let op_id = prepared.op.clone();
                let backup = prepared.basis.backup.clone();
                let history_id = prepared.basis.history_id.clone();
                prepared.exclusive.writer_at(0).write_all(b"new-u2")?;
                prepared.exclusive.set_len(6)?;
                let (stage_token, _) = native_client_replacement::seal_candidate(&w, prepared, &mf)?;
                let op = Pending {
                    apply: Apply {
                        path: "unknown.bin".into(),
                        old: old_entry,
                        new: new_entry,
                        stage: stage_token,
                        backup,
                    },
                    mutation: None,
                };
                db.prepare(&op)?;
                // Reach Phase::Committed (7), then simulate crash BEFORE db.finish & journal.projected!
                w.apply_native_client_replacement(&op.apply, &mut |_| Ok(()))?;
                (stage_inode, history_id, op_id, op)
            };

            if external_edit {
                // External user mutates the newly published target BEFORE index acknowledgement!
                fs::write(&target, b"USR-u3")?;
            }

            let w = Workspace::open(&root, &state)?;
            let mut db = Index::open(&w.state.join("index.db"), &w.root)?;
            let archive = w.work.join(format!("retired-{history_id}"));
            let owner = || -> Result<()> {
                w.require_exclusive_owner()?;
                w.verify()
            };
            let (_, intent, phase) =
                native_client_replacement::load_prepared_basis_and_intent(&w, &op_id, "unknown.bin")?;
            assert_eq!(phase, Phase::Committed);
            let receipts = query_projected_receipts(&w, "unknown.bin")?;
            assert_eq!(receipts.len(), 1);
            let receipt = &receipts[0].2;

            if external_edit {
                // Real independent readback MUST reject stale Phase 7 receipt!
                assert!(
                    intent
                        .hold_projection_current(
                            receipt,
                            &w,
                            &pending_op.apply.old,
                            &pending_op.apply.new,
                            &owner
                        )
                        .is_err(),
                    "hold_projection_current must reject externally mutated post-Phase-7 file"
                );
                // Replaying apply_native_client_replacement must NOT overwrite user's edit!
                w.apply_native_client_replacement(&pending_op.apply, &mut |_| Ok(()))?;
                assert_eq!(fs::read(&target)?, b"USR-u3");
                assert_eq!(fs::read(&archive)?, b"old-u1");
                assert_eq!(native_id_of(&archive)?, old_inode);
                // Real production cold recovery must not use the generic competing
                // settlement, acknowledge the edited inode, or clear the pending.
                assert!(db.recover(&w).is_err());
                assert_eq!(serde_json::to_string(&db.pending()?.context("native pending lost")?)?,
                    serde_json::to_string(&pending_op)?);
                assert!(crate::storage::list(&db, Some("unknown.bin"), None, 16)?.is_empty());
                assert_eq!(fs::read(&target)?, b"USR-u3");
                assert_eq!(fs::read(&archive)?, b"old-u1");
                assert_eq!(native_id_of(&archive)?, old_inode);
                let (_, _, still_phase) = native_client_replacement::load_prepared_basis_and_intent(
                    &w,
                    &op_id,
                    "unknown.bin",
                )?;
                assert_eq!(still_phase, Phase::Committed, "must stay Committed (not Projected) on mismatch");
            } else {
                // Clean restart: Index::recover settles history + clears pending, then reconciles to Projected.
                db.recover(&w)?;
                assert!(db.pending()?.is_none());
                let projected = native_client_replacement::reconcile_committed_projections(
                    &w,
                    db.pending()?.is_some(),
                    |hid, basis| {
                        let v = crate::storage::version(&db, hid)?;
                        Ok(v.path == basis.path && v.entry.hash == basis.old_hash)
                    },
                )?;
                assert_eq!(projected, 1);
                assert_eq!(fs::read(&target)?, b"new-u2");
                assert_eq!(native_id_of(&target)?, stage_inode);
                assert_eq!(fs::read(&archive)?, b"old-u1");
                assert_eq!(native_id_of(&archive)?, old_inode);
                assert_eq!(crate::storage::list(&db, Some("unknown.bin"), None, 16)?.len(), 1);
            }
        }
        Ok(())
    }
}
