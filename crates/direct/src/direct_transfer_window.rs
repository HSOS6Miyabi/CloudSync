//! Bounded independent ordinary publications. SQLite, MOVE and baseline
//! settlement stay on the workspace owner. Never reorder a folder or delete.
use super::*;
use crate::remote_store::{DirectPublishedLease, DirectWebdavStage};
use cloudsync_base::transfer::FileBatches;

type Job = (String, Entry, Entry);
enum Receipt {
    Move(Box<DirectWebdavStage>, DirectUploadInput),
    Ready(Stat, Option<DirectPublishedLease>),
}

impl Direct {
    pub(super) fn file_capabilities(&self) -> cloudsync_base::transfer::Capabilities {
        let mut c = self.store.direct_capabilities();
        if matches!(
            self.mode,
            DirectMode::Bidirectional | DirectMode::LocalRecovery
        ) {
            c.files = false;
        }
        c
    }

    // The parallel receipt records a plaintext identity only. Route active
    // transforms and prior encoded wire identities through apply_measured,
    // including toggling a previously encoded object back to plaintext.
    pub(super) fn plain_file_batch_eligible(&self, path: &str) -> Result<bool> {
        if self.transforms.as_ref().map(|tx| tx.active_for_path(path)).transpose()?.unwrap_or(false) {
            return Ok(false);
        }
        Ok(self.load_oneway_transform(path)?.is_none())
    }

    pub(super) fn flush_files(
        &self,
        pool: &mut FileBatches,
        queue: &mut Vec<Job>,
        rules: &Rules,
        deferred:&mut bool,
    ) -> Result<()> {
        if queue.is_empty() {
            return Ok(());
        }
        if queue.len() == 1 {
            let (path, new, old) = queue.remove(0);
            return match self.classify_publication_result(self.apply_measured(&path,&new,&old,rules,None)){
                Ok(())=>{
                    if new.kind=="file" {
                        if let Ok(fp)=self.w.path(&path) {
                            self.empty_file_guard.lock().unwrap_or_else(|e|e.into_inner()).clear_on_success(&path,&fp);
                        }
                    }
                    Ok(())
                }
                Err(error) if cloudsync_base::upload_source::is_deferred(error.as_ref())=>{*deferred=true;Ok(())}
                Err(error) if new.kind=="file" && {
                    let wire_size=if self.transforms.as_ref().is_some_and(|tx|tx.active_for_path(&path).unwrap_or(true)){1}else{new.size};
                    self.w.path(&path).ok().is_some_and(|fp|
                        self.empty_file_guard.lock().unwrap_or_else(|e|e.into_inner()).handle_upload_error(&path,&fp,&new.file_key,wire_size,&error)
                    )
                }=>{
                    let _=self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[&path]);
                    Ok(())
                }
                result=>result
            };
        }
        let jobs = std::mem::take(queue);
        // Admission failures are per-file. Keep the original pending row,
        // but let qualified neighbors reach their own transport/commit.
        let mut qualified=Vec::with_capacity(jobs.len());
        let mut held=Vec::with_capacity(jobs.len());
        for (p,e,old) in jobs{
            match self.source_for_upload(&p,&e,false){
                Ok(source)=>{qualified.push((p,e,old));held.push(source);}
                Err(error) if cloudsync_base::upload_source::is_deferred(error.as_ref())=>{*deferred=true;}
                Err(error)=>return Err(error)
            }
        }
        let jobs=qualified;
        if jobs.is_empty(){return Ok(())}
        let mode = self.mode;
        let additions = mode.discovers();
        let mut sources = Vec::with_capacity(jobs.len());
        let mut witnesses = Vec::new();
        let targets: Vec<_> = jobs.iter().map(|(p, _, _)| Self::remote_path(p)).collect();
        for (((p,e,old),dest),source) in jobs.iter().zip(&targets).zip(held) {
            // No raw source or prior logical hash may enter this route when
            // a codec or previously encoded wire witness is required.
            ensure!(self.plain_file_batch_eligible(p)?, "Direct batch requires plaintext source and predecessor: {p}");
            ensure!(
                e.kind == "file"
                    && e.valid()
                    && !old.same(e)
                    && (!old.exists() || old.kind == "file"),
                "unexpected Direct transfer"
            );
            if additions {
                ensure!(
                    !old.exists()
                        && !p.split('/').any(|part| part
                            .to_ascii_lowercase()
                            .starts_with(".cloudsync-upload-")),
                    "Direct additions conflict: {p}"
                );
                ensure!(
                    self.store.stat_dir_or_file(dest)?.is_none(),
                    "Direct additions destination occupied: {p}"
                );
            }
            if self.store.is_s3() {
                if additions {
                    self.store.qualify_s3_addition(e.size)?;
                }
                witnesses.push((p.as_str(), dest.as_str(), old, e));
            }
            sources.push((self.store.file_worker(), source, p, dest, e, old));
        }
        // Verify all predecessors before arming a journal or writing remote bytes.
        // As on the serial route this is not a conditional replacement.
        let ready = pool
            .run(sources, |(store, source, p, dest, e, old)| {
                let mut published = false;
                if !(store.is_s3() || store.is_webdav()) {
                    if old.exists() || !matches!(store, Store::Local(_)) {
                        published = already_published(mode, &store, dest, old, e, p)?;
                    }
                } else if old.exists() {
                    ensure!(old.valid(), "invalid Direct file baseline: {p}");
                    let current = store.copy_full_checked(dest, old.size, &mut std::io::sink())?;
                    ensure!(
                        current.digest == old.hash,
                        "Direct remote content conflict: {p}"
                    );
                } else {
                    ensure!(
                        store.stat(dest)?.is_none(),
                        "Direct remote create conflict: {p}"
                    );
                }
                Ok((store, source, p, dest, e, old, published))
            })?
            .into_iter()
            .collect::<Result<Vec<_>>>()?;
        let mut attempts = if witnesses.is_empty() {
            Vec::new()
        } else {
            direct_s3_publication::begin_batch(&self.db.db, &witnesses, &self.owner)?
        }
        .into_iter();
        self.mutated_in_pass.store(true, Ordering::Relaxed);
        let mut progress: Vec<_> = jobs.iter().map(|(p, e, _)|
            cloudsync_base::transfer::FileProgress::start(&self.w.root, p, true, e.size, Some(&e.file_key))
        ).collect();
        let ready = ready.into_iter().zip(progress.iter_mut()).collect();
        let outcomes = pool.run(ready, |((store, source, p, dest, e, old, published), meter)| {
            let expected = cloudsync_base::ordinary_file::Identity {
                size: e.size,
                digest: e.hash.clone(),
            };
            if store.is_webdav() {
                let stage=store.direct_webdav_stage_checked(dest,&source.held,&expected,!additions)?;
                return Ok(Receipt::Move(Box::new(stage),source));
            }
            if store.is_s3() && additions {
                store.create_s3_addition_checked(dest, &source.held, &expected)?;
            } else {
                let dispatch = Default::default();
                let mut published = published;
                if !old.exists() && !published {
                    match store.direct_publish_local_new_checked(dest, &source.held, &expected, &dispatch) {
                        Ok(Some(lease)) => {
                            return Ok(Receipt::Ready(
                                lease.baseline_stamp(&expected)?,
                                Some(lease),
                            ));
                        }
                        Ok(None) => {}
                        Err(_) if already_published(mode, &store, dest, old, e, p).unwrap_or(false) => published = true,
                        Err(error) => return Err(error),
                    }
                }
                if published {
                    source.held.verify_expected_entry(e)?;
                } else {
                    store.publish_direct_checked(dest, &source.held, &expected, &dispatch, Some(meter))?;
                }
            }
            let stamp = if store.is_s3() {
                store.direct_s3_published_stamp(dest, &expected)?
            } else if matches!(store, Store::Ftp(_)) {
                verified_ftp_published_stamp(&store, dest, e, p)?
            } else {
                store.stat(dest)?.context("uploaded file missing")?
            };
            Ok(Receipt::Ready(stamp, None))
        })?;
        // Drain successful peers even if another transfer has failed. Failed
        // S3 rows retain their individual witness and the batch marker.
        let mut failure = None;
        for (((p, e, old), receipt), meter) in jobs.iter().zip(outcomes).zip(progress) {
            let s3 = attempts.next();
            let result = (|| -> Result<()> {
                let (stamp, lease, moved, attempt) = match receipt? {
                    Receipt::Move(stage, source) => {
                        source.held.verify_unchanged()?;
                        let (attempt, published) =
                            self.store.direct_webdav_finish(*stage, |w| {
                                direct_webdav_move::begin(&self.db.db, p, old, e, w)
                            })?;
                        (
                            published.stamp.clone(),
                            None,
                            Some(published),
                            Some(attempt),
                        )
                    }
                    Receipt::Ready(stamp, lease) => (stamp, lease, None, None),
                };
                ensure!(
                    stamp.file && stamp.size == e.size,
                    "uploaded file length mismatch"
                );
                self.commit_publication(p, e, old, stamp, None, lease, moved, attempt, s3, None)
            })();
            if let Err(error) = result {
                let safe_deferred=cloudsync_base::upload_source::is_deferred(error.as_ref())&&
                    !self.store.is_s3()&&(!self.store.is_webdav()||direct_webdav_move::gate(&self.db.db).is_ok());
                let empty_rejected=!safe_deferred
                    && (!self.store.is_s3() || direct_s3_publication::gate(&self.db.db).is_ok())
                    && (!self.store.is_webdav() || direct_webdav_move::gate(&self.db.db).is_ok())
                    && self.w.path(p).ok().is_some_and(|fp|
                        self.empty_file_guard.lock().unwrap_or_else(|e|e.into_inner()).handle_upload_error(p,&fp,&e.file_key,e.size,&error)
                    );
                if safe_deferred{*deferred=true;}
                else if empty_rejected{let _=self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[p]);}
                else{failure.get_or_insert(error);}
            } else {
                if let Ok(fp)=self.w.path(p) {
                    self.empty_file_guard.lock().unwrap_or_else(|e|e.into_inner()).clear_on_success(p,&fp);
                }
                meter.complete();
            }
        }
        failure.map_or(Ok(()), Err)
    }
}
