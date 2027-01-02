//! File conflicts are decided against one complete, live desktop snapshot.
//! No durable preference or path from a toast is accepted as permission.
use super::*;
pub(super) use cloudsync_base::sync_decision::{Batch, Decision};
use cloudsync_base::sync_decision::{Choice, Item};
pub(super) type Control = cloudsync_base::sync_decision::Control<retained::Target>;

impl WpsSync {
    /// Only file/file differences reach the chooser. Equal content (including
    /// a lost baseline commit) is reconciled without asking. Remember the
    /// compared snapshot so repeated polls do not download it again.
    pub(super) fn review_file_conflicts(
        &mut self,
        actions: &mut Vec<Action>,
        local: &BTreeMap<String, Entry>,
        remote: &BTreeMap<String, RemoteNode>,
        report: &mut PassReport,
        decision: &Decision,
    ) -> Result<()> {
        let mut resolved_equal = BTreeSet::new();
        for action in actions.iter() {
            let Action::Conflict { path } = action else {
                continue;
            };
            let (Some(le), Some(re)) = (local.get(path), remote.get(path)) else {
                continue;
            };
            let base = self.baseline.get(path);
            if le.kind != "file" || re.kind != "file" || base.is_some_and(|b| b.kind != "file") {
                continue;
            }
            self.require_upload_action_clear(path,
                re.group_id,
                re.parent_id,
                &re.remote_name,
                re.id,
                None,
            )?;
            let item = Item::capture(
                &(le, re.as_file(), base),
                le.modified / 1_000_000_000,
                re.mtime,
                le.size,
                re.size,
            )?;
            if decision.prior.get(path) != Some(&item)
                && (le.size == re.size
                    || !Self::placeholder_eligible(path)
                    || self.client.resolve_transform_for_path(path)?.active())
            {
                let download =
                    self.client
                        .observe_logical_b3_for_path(re.group_id, re.id, path)?;
                ensure!(download.group_id==re.group_id&&download.file_id==re.id&&download.version==re.fver,
                    "WPS conflict review observation revision changed");
                Self::verify_listed_payload(path,re,download.stored_size,&download.stored_sha1)?;
                self.ensure_local_unchanged(path, Some(le))?;
                if download.hash == le.hash && download.size == le.size {
                    let mut pending = false;
                    self.adopt_equal_file(path, le, re, &mut pending)?;
                    resolved_equal.insert(path.clone());
                    continue;
                }
            }
            report.conflicts.insert(path.clone(), item);
        }
        let approved = decision.choice.filter(|_| {
            !report.conflicts.is_empty()
                && *decision.prior == report.conflicts
                && cloudsync_base::sync_protocol::is_event_pipe_connected()
        });
        actions.retain_mut(|a| {
            let path = a.path();
            if resolved_equal.contains(path) {
                return false;
            }
            let Some(item) = report.conflicts.get(path) else {
                return true;
            };
            let Some(choice) = approved else { return false };
            let path = path.to_owned();
            *a = match item.decide(choice) {
                Choice::Both => Action::Conflict { path },
                Choice::Local => Action::UpdateFile { path },
                Choice::Remote => Action::DownloadFile { path },
                Choice::Latest => unreachable!(),
            };
            true
        });
        if approved.is_none() {
            let held = std::mem::take(&mut report.conflicts);
            for path in held.keys() {
                report.protect_ancestors(path);
            }
            report.conflicts = held;
        }
        Ok(())
    }

    fn require_active_review(&self) -> Result<()> {
        ensure!(
            cloudsync_base::sync_protocol::is_event_pipe_connected()
                && !super::super::startup::desktop_stop_requested()?
                && !self.w.state.join("pause.request").exists()
                && !self.w.state.join("stop.request").exists()
                && !self.w.state.join("detach.request").exists(),
            "WPS conflict decision no longer active"
        );
        Ok(())
    }

    /// Re-read the exact parent immediately before a choice is applied.
    /// No stale notification can target a replacement with the same path.
    pub(super) fn check_conflict_version(
        &self,
        path: &str,
        expected: &Entry,
        remote: &RemoteNode,
    ) -> Result<()> {
        self.require_active_review()?;
        self.w.verify()?;
        self.client.check_bound_sync_session()?;
        let live = self.client.observe_delete_target(
            remote.group_id,
            remote.parent_id,
            remote.id,
            &remote.remote_name,
        )?;
        ensure!(
            live.is_some_and(|f| !f.deleted
                && f.ftype == "file"
                && f.id == remote.id
                && f.groupid == remote.group_id
                && f.parentid == remote.parent_id
                && f.fname == remote.remote_name
                && f.fver > 0
                && f.fver == remote.fver
                && f.fsize >= 0
                && f.fsize as u64 == remote.size
                && f.fsha == remote.fsha
                && f.mtime == remote.mtime),
            "WPS file changed since scan"
        );
        let current = self.w.inspect(path, None, true)?;
        ensure!(
            current.same(expected)
                && !expected.file_key.is_empty()
                && current.file_key == expected.file_key
                && current.modified == expected.modified,
            "local file changed since scan"
        );
        Ok(())
    }

    pub(super) fn prepare_conflict_choice(
        &self,
        action: &Action,
        local: &Entry,
        remote: &RemoteNode,
    ) -> Result<()> {
        let path = action.path();
        self.check_conflict_version(path, local, remote)?;
        if matches!(action, Action::UpdateFile { .. }) {
            return Ok(());
        }
        let dest = self.w.path(path)?;
        // Existing-file replacement requires an ordinary file, including
        // when the local edit began life as an on-demand WPS file.
        if let Some(provider) = self
            .provider
            .as_ref()
            .filter(|_| cloud::is_placeholder(&dest))
        {
            let prior =
                cloud::wps_identity_at(&dest)?.context("WPS conflict source unavailable")?;
            ensure!(
                prior.path == path
                    && self
                        .baseline
                        .get(path)
                        .is_some_and(|b| b.remote_id == prior.file_id
                            && b.group_id == prior.group_id
                            && b.fver == prior.fver),
                "WPS conflict source changed"
            );
            provider.revert_local(&dest)?;
            self.check_conflict_version(path, local, remote)?;
        }
        Ok(())
    }
}

/// The ordinary replacement journal deliberately rejects reparse-point
/// parents. In an attached WPS root, the root and the team's directory are
/// Cloud Filter directories. Hold those directories, move the exact original
/// by handle to private recovery storage, then publish without replacement.
/// A crash or a late arrival never permits unlinking or overwriting either
/// file. A missing active path is reviewed again on the next full scan.
#[cfg(windows)]
impl WpsSync {
    pub(super) fn publish_reviewed_cloud_file(
        &self,
        path: &str,
        expected: &Entry,
        download: tempfile::NamedTempFile,
        hash: &str,
        size: u64,
    ) -> Result<String> {
        use cloudsync_base::managed_local_security as security;
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            DELETE, FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
        };
        let dest = self.w.path(path)?;
        ensure!(
            self.provider.is_some()
                && cloud::owned_root(&self.w.root)?
                && download.path().parent() == Some(self.w.work.as_path()),
            "WPS cloud conflict scope changed"
        );
        let parents = media_observation::ordinary_parents(&self.w, &dest)?;
        // CloudSync excluded its own work folder from Files On-Demand, which
        // makes it a reparse point. This lease accepts that one kind.
        let work = cloudsync_base::model::ordinary_directory_lease(&self.w.work)?;
        held_final_path_matches(&work, &self.w.work)?;
        let verify = || -> Result<()> {
            media_observation::verify_parents(&self.w, &dest, &parents)?;
            ensure!(
                cloud::owned_root(&self.w.root)?,
                "WPS cloud conflict parent changed"
            );
            held_final_path_matches(&work, &self.w.work)?;
            self.client.check_bound_sync_session()?;
            self.require_active_review()
        };
        verify()?;
        require_ordinary_download_destination(&dest, expected)?;
        let old = fs::OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | DELETE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL | FILE_FLAG_OVERLAPPED)
            .open(&dest)?;
        // SAFETY: this freshly opened exclusive handle is overlapped and unbound.
        let old = unsafe { cloudsync_transfer_io::file::Exclusive::from_overlapped(old) }?;
        let id = seed_only_source_identity(&old)?;
        let stage = seed_only_source_identity(download.as_file())?;
        ensure!(
            id.0 == expected.file_key && id.1 != stage.1,
            "WPS conflict original changed"
        );
        held_final_path_matches(&old, &dest)?;
        let original =
            cloudsync_base::ordinary_file::copy_checked(&mut old.reader(), &mut std::io::sink(), expected.size)?;
        ensure!(
            original.digest == expected.hash
                && original.size == expected.size
                && old
                    .metadata()?
                    .modified()?
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()
                    == expected.modified as u128,
            "WPS conflict original content changed"
        );
        let mut input = cloudsync_transfer_io::file::input(download.as_file())?;
        let incoming =
            cloudsync_base::ordinary_file::copy_checked(&mut input, &mut std::io::sink(), size)?;
        drop(input);
        ensure!(
            incoming.size == size && incoming.digest == hash,
            "WPS conflict staged content changed"
        );
        download.as_file().sync_all()?;
        let saved = self
            .w
            .work
            .join(format!("wps-conflict-{}", model::new_id()));
        security::create_private(&saved)?;
        let dir = security::wps_replace_directory_lease(&saved)?;
        let backup = saved.join("original");
        let mut receipt = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(saved.join("source.json"))?;
        serde_json::to_writer(&mut receipt, &(path, &expected.hash, expected.size, &id))?;
        receipt.sync_all()?;
        verify()?;
        held_final_path_matches(&dir, &saved)?;
        security::private_dir(&saved)?;
        held_final_path_matches(&old, &dest)?;
        ensure!(
            seed_only_source_identity(&old)? == id,
            "WPS conflict file changed"
        );
        security::rename_locked(&old, &backup)?;
        held_final_path_matches(&old, &backup)?;
        ensure!(
            seed_only_source_identity(&old)? == id,
            "WPS conflict backup changed"
        );
        verify()?;
        let published = download.persist_noclobber(&dest).map_err(|e| e.error)?;
        ensure!(
            seed_only_source_identity(&published)? == stage,
            "WPS conflict stage changed"
        );
        held_final_path_matches(&published, &dest)?;
        verify()?;
        Ok(stage.0)
    }
}
