//! Finishes replacements of existing files that a stopped process left open.
//! Without this, the open entry refuses every later action on that file.
use super::*;
use crate::native_replacement::{
    NativeBoundCandidate, NativeReplacementIntent, NativeReplacementReceipt, NativeReplacementReservation,
};
use crate::native_replacement_journal::{Phase, ReplacementJournal};
use serde_json::Value;

type Reservation = NativeReplacementReservation<Value>;

#[cfg(debug_assertions)]
thread_local! { static STOP: std::cell::Cell<Option<i64>> = const { std::cell::Cell::new(None) }; }
/// Tests: the next replacement ends after this phase as if the process had
/// been killed there. -1 is a finished download that is not sealed yet.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn stop_after(phase: i64) {
    STOP.set(Some(phase));
}
pub(super) fn stop_here(phase: i64) -> Result<()> {
    #[cfg(debug_assertions)]
    if STOP.get() == Some(phase) {
        STOP.set(None);
        bail!("replacement stopped by the test after phase {phase}");
    }
    let _ = phase;
    Ok(())
}

impl WpsSync {
    /// One file that cannot be settled keeps its entry and does not stop others.
    pub(super) fn settle_open_replacements(&mut self) -> Result<()> {
        let scope: String = self.db.query_row("SELECT value FROM wps_meta WHERE key='binding'", [], |r| r.get(0))?;
        let Some(conn) = crate::workspace_policy_state::open_owned_workspace_state(&self.w, false)? else { return Ok(()) };
        let Some(mut journal) = ReplacementJournal::open_existing_module(conn, &scope)? else { return Ok(()) };
        let mut after = String::new();
        loop {
            let page = journal.active_target_page(&after)?;
            let Some((last, _)) = page.last() else { return Ok(()) };
            after = last.clone();
            for (op, target) in &page {
                if let Err(error) = self.settle_open_replacement(&mut journal, op, target) {
                    eprintln!("WPS: the interrupted replacement of {target} cannot be finished yet; all its files are kept: {error:#}");
                }
            }
        }
    }

    fn settle_open_replacement(&mut self, journal: &mut ReplacementJournal, op: &str, target: &str) -> Result<()> {
        let client = self.client.clone();
        let (reservation, bound, phase) = journal.inspect_candidate::<Reservation, NativeBoundCandidate>(op, target)?;
        let w = &self.w;
        let authority = || { w.verify()?; client.check_bound_sync_session() };
        ensure!(bound.is_some(), "stopped before its download file was recorded");
        if phase < Phase::Prepared as i64 {
            // Nothing of the user was touched. This pass downloads again.
            let (file, _, _) = reservation.open_bound_candidate(journal, &authority)?;
            let id = crate::managed_local_security::full_file_identity_handle(&file)?;
            let acl = crate::managed_local_security::acl_fingerprint_handle(&file)?;
            drop(file);
            return reservation.discard_bound_unpublished(journal, &id, &acl, &authority);
        }
        let intent = journal.load::<NativeReplacementIntent, NativeReplacementReceipt>(op, target)?.intent;
        let receipt = match intent.recover(journal, &authority, &mut |_| Ok(())) {
            Ok(receipt) => receipt,
            Err(error) => {
                let phase = journal.load::<NativeReplacementIntent, NativeReplacementReceipt>(op, target)?.phase;
                if !matches!(phase, Phase::Prepared | Phase::OldMoveArmed) { return Err(error) }
                // The user changed the file before anything was moved.
                return intent.withdraw_unmoved(journal, &authority).with_context(|| format!("{error:#}"));
            }
        };
        let basis = reservation.remote_basis();
        let codec = intent.download_projection_for_remote(basis)?.0.codec().to_owned();
        // A later edit or deletion by the user does not undo the publication:
        // the baseline names the published version, and the plan sees the change.
        let (local, visible) = match intent.verify_visible_entry(&receipt, w, &authority) {
            Ok(entry) => (entry, true),
            Err(_) => {
                // A lost session or a file held by another program proves no
                // change: these return here, and the next pass tries again.
                authority()?;
                w.inspect(target, None, true)?;
                (intent.download_receipt_entry(&receipt, basis)?, false)
            }
        };
        let number = |key: &str| basis[key].as_i64().with_context(|| format!("replacement entry without {key}"));
        let text = |key: &str| basis[key].as_str().map(str::to_owned).with_context(|| format!("replacement entry without {key}"));
        let node = RemoteNode {
            path: target.to_owned(), group_id: number("group")?, id: number("id")?, parent_id: number("parent")?,
            kind: "file".into(), remote_name: text("name")?, size: basis["stored_size"].as_u64().context("replacement entry without stored_size")?,
            mtime: number("mtime")?, fver: number("version")?, fsha: text("stored_sha1")?, is_root: false,
        };
        let row: Option<String> = self.db.query_row("SELECT data FROM wps_base WHERE path=?1 COLLATE BINARY", [target], |r| r.get(0)).optional()?;
        if let Some(raw) = &row {
            let base: Baseline = serde_json::from_str(raw)?;
            if matches_base_remote(&base, &node) && base.hash == local.hash && base.local_file_key == local.file_key {
                // Stopped between the baseline and the end of the entry.
                return journal.projected(op, &receipt, blake3::hash(raw.as_bytes()).to_hex().as_str());
            }
        }
        self.project_native_replacement(journal, op, &intent, &receipt, &node, local, &codec, basis["prior"].as_str(), visible)
    }

    /// Writes the baseline of a published replacement and ends its entry.
    /// `prior` is the exact baseline row from before the replacement.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn project_native_replacement(&mut self, journal: &mut ReplacementJournal, op: &str, intent: &NativeReplacementIntent,
        receipt: &NativeReplacementReceipt, node: &RemoteNode, local: Entry, codec: &str, prior: Option<&str>, visible: bool) -> Result<()> {
        let path = node.path.as_str();
        let mut base = Baseline::from_parts(&local, &node.as_file(), node.parent_id);
        base.stored_codec = Some(codec.to_owned());
        if let Some(old) = self.baseline.get(path) {
            if old.remote_id == node.id && old.group_id == node.group_id
                && old.upload_revision.as_ref().is_some_and(|r| r.hash == local.hash && r.size == local.size) {
                base.upload_revision = old.upload_revision.clone();
            }
        }
        if base.upload_revision.is_none() { base.upload_revision = self.adopt_observed_upload_revision(path, &local, node)?; }
        let raw = serde_json::to_string(&base)?;
        let tx = self.db.transaction()?;
        let n = if let Some(previous) = prior {
            tx.execute("UPDATE wps_base SET data=?1 WHERE path=?2 COLLATE BINARY AND data=?3 COLLATE BINARY", params![raw, path, previous])?
        } else { tx.execute("INSERT INTO wps_base(path,data) VALUES(?1,?2)", params![path, raw])? };
        ensure!(n == 1, "replacement exact derived baseline CAS failed");
        tx.commit()?;
        // From here on the database holds the new row, also if a later step fails.
        self.baseline.insert(path.to_owned(), base);
        stop_here(8)?;
        let readback: String = self.db.query_row("SELECT data FROM wps_base WHERE path=?1 COLLATE BINARY", [path], |r| r.get(0))?;
        ensure!(readback == raw, "replacement baseline readback differs");
        if visible {
            let authority = || { self.w.verify()?; self.client.check_bound_sync_session() };
            ensure!(intent.verify_visible_entry(receipt, &self.w, &authority)? == local, "replacement final readback differs");
        }
        journal.projected(op, receipt, blake3::hash(raw.as_bytes()).to_hex().as_str())?;
        let _ = crate::storage_transforms::DiscoveredCodecs::remove(&self.w.state, path);
        self.discovered_codecs.remove(&path.replace('\\', "/").to_lowercase());
        Ok(())
    }
}
