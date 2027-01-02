//! Index access and final publication stay on the pass owner. The parallel
//! section only moves already qualified, disjoint chunks or private stages.
use super::*;
use std::sync::Arc;
type Interrupt<'a> = Option<&'a (dyn Fn() -> bool + Sync)>;

/// Parallel protocol chunks may be cached or reused remotely, and their
/// independent per-chunk hashes are not a complete ordered logical BLAKE3
/// receipt. Verify actual current complete source before dispatching commit.
/// Known prior committed results bypass this helper in finish_push.
fn dispatch_verified_source<T>(source:Option<&crate::upload_source::StableUploadSource>,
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
        held: Option<crate::upload_source::StableUploadSource>,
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
        let link = crate::links::read_symlink_strm_for_rel(&self.w.root, source)?;
        let source = physical;
        check_watch_interrupt(interrupt)?;
        let (mf, projected, held) = match link {
            Some((_, bytes, entry)) => (Manifest::for_link(&entry), Some(bytes), None),
            None => {
                let held=crate::upload_source::StableUploadSource::open_workspace(&source,&self.w.root,
                    crate::upload_source::WorkspaceSourcePolicy{resident_cloud:self.cloud.is_some(),approved_hardlinks:true})?;
                ensure!(held.len()==e.size,"local file changed");
                let mf = match crate::catalog::manifest_for(&self.db.db, &e.hash)? {
                    Some(m) => m,
                    None => manifest(cloudsync_transfer_io::file::input(&held.open_reader()?)?)?,
                };
                held.verify_unchanged()?;
                (mf, None, Some(held))
            }
        };
        ensure!(mf.entry().same(e), "local file changed");
        crate::catalog::store(&self.db.db, std::slice::from_ref(&mf))?;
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
    fn prepare_download(
        &self,
        p: &str,
        e: &Entry,
        l: &Entry,
        interrupt: Interrupt<'_>,
    ) -> Result<Plan> {
        check_watch_interrupt(interrupt)?;
        let mf = self.manifest(p, e)?;
        check_watch_interrupt(interrupt)?;
        let stage = format!("download-{}", digest(format!("{p}\0{}", e.hash).as_bytes()));
        #[cfg(windows)]
        let mut out = crate::managed_local_security::open_native_download_stage(
            &self.w,
            &self.w.work.join(&stage),
        )?;
        #[cfg(not(windows))]
        let mut out = open_download_stage(&self.w.work.join(&stage))?;
        let mut reuse = HashMap::new();
        check_watch_interrupt(interrupt)?;
        let mut local = if l.kind == "file" {
            let path = self.w.path(p)?;
            let m = match crate::catalog::manifest_for(&self.db.db, &l.hash)? {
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
            let sources = crate::catalog::candidates(&self.db.db, c)?;
            if let Some(data) = crate::catalog::reuse_verified(&self.w, c, sources) {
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
        let Plan::Receive { stage, mf, out, .. } = plan else {
            anyhow::bail!("unexpected upload plan")
        };
        drop(out);
        crate::catalog::store(&self.db.db, std::slice::from_ref(&mf))?;
        sync_dir(&self.w.work)?;
        check_watch_interrupt(interrupt)?;
        Ok(stage)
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
        let plan = self.prepare_download(p, e, l, interrupt)?;
        self.link().transport(p, &plan, progress, interrupt)?;
        self.finish_download(plan, interrupt)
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
        #[cfg(windows)]
        if l.kind == "file" && e.kind == "file" {
            self.w.apply_fresh_client_download(&op.apply)?;
        } else {
            self.w.apply(&op.apply)?;
        }
        #[cfg(not(windows))]
        self.w.apply(&op.apply)?;
        // Apply has a live durable journal. The visible file may still
        // share exactly two names with the verified private stage until
        // settlement; this is not an approval for ordinary user hardlinks.
        // Validate actual content without replacing the remote revision
        // or other existing acknowledgement fields with a local Entry.
        let observed=self.w.inspect_apply_destination(&op.apply)?;
        ensure!(observed.same(e),"downloaded content differs before acknowledgement");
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
        rows: &[(String, Option<crate::reconcile::Side>)],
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
            let (state, local) = crate::clientdb::path_state(&self.db, epoch, seq, p)?;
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
            let result = plan.and_then(|plan| {
                link.transport(p, &plan, progress.as_ref(), interrupt)?;
                Ok(plan)
            });
            Ok((p, s, l, b, r, send, progress, result))
        })?;
        let mut outcomes = std::collections::VecDeque::new();
        for job in results {
            let (p, mut state, local, base, remote, send, progress, result) = job?;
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
 const M:usize=1024*1024;const LEN:usize=512*M;
 let d=tempfile::tempdir()?;let path=d.path().join("source.bin");
 let mut writer=fs::OpenOptions::new().create_new(true).read(true).write(true).share_mode(7).open(&path)?;
 let mut b=vec![b'A';M];for _ in 0..512{writer.write_all(&b)?;}writer.sync_all()?;
 let mapping=unsafe{CreateFileMappingW(writer.as_raw_handle() as _,std::ptr::null(),PAGE_READWRITE,0,0,std::ptr::null())};
 ensure!(!mapping.is_null(),"fixture map failed");let view=unsafe{MapViewOfFile(mapping,FILE_MAP_WRITE,0,0,LEN)};
 ensure!(!view.Value.is_null(),"fixture view failed");
 struct MapGuard(windows_sys::Win32::Foundation::HANDLE,windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS);
 impl Drop for MapGuard{fn drop(&mut self){unsafe{UnmapViewOfFile(self.1);CloseHandle(self.0);}}}
 let _map=MapGuard(mapping,view);
 unsafe{std::ptr::write_bytes(view.Value.cast::<u8>(),b'B',LEN);ensure!(FlushViewOfFile(view.Value,LEN)!=0,"fixture initial flush");}
 b.fill(b'B');let mut h=blake3::Hasher::new();for _ in 0..512{h.update(&b);}
 let expected=Entry{kind:"file".into(),size:LEN as u64,hash:h.finalize().to_hex().to_string(),..Default::default()};
 let source=crate::upload_source::StableUploadSource::open_workspace(&path,d.path(),crate::upload_source::WorkspaceSourcePolicy{resident_cloud:true,approved_hardlinks:true})?;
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
 println!("CS no-body 512MiB exact same metadata/native guard passes, current independent B3 rejects changed source; actual loopback commit never dispatched");
 Ok(())
}
