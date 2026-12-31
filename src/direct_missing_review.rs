//! A one-way mirror can propagate an offline disappearance when deletion
//! is enabled. Ask first. Restoring an indexed item is deliberately bounded
//! to the exact last published bytes, never a general reverse discovery.
use super::*;
use crate::sync_decision::MissingChoice;

impl Direct {
    /// Only a live deletion or explicit Remove may reach the existing guarded
    /// publication/deletion path. Held rows are rebuilt from direct_files.
    pub(super) fn review_mirror_missing(&mut self, p: &str, old: &Entry) -> Result<bool> {
        if self.review.ancestor(p) == Some(MissingChoice::Hold) {
            return Ok(false);
        }
        let key = Self::remote_path(p);
        let file = old.kind == "file";
        ensure!(file || old.kind == "dir", "unknown mirror object");
        let stamp = self.store.stat_dir_or_file(&key)?;
        let Some(stamp) = stamp else {
            // An absent server reply cannot authorize a deletion.
            return Ok(false);
        };
        ensure!(stamp.file == file, "mirror item type changed");
        let children: usize = if file {
            0
        } else {
            self.db.db.query_row(
                "SELECT COUNT(*) FROM direct_files WHERE path>=?1 AND path<?2",
                params![format!("{p}/"), format!("{p}0")],
                |r| r.get(0),
            )?
        };
        let physical: Option<String> = if file {
            self.db
                .db
                .query_row(
                    "SELECT physical FROM direct_delete_identity WHERE path=?1",
                    [p],
                    |r| r.get(0),
                )
                .optional()?
        } else {
            None
        };
        let blocked = if file {
            if old.size != stamp.size {
                "changed"
            } else if !self.store.direct_identity_delete_supported() || physical.is_none() {
                "protected"
            } else {
                ""
            }
        } else if children != 0 {
            "nonempty"
        } else if !self.store.direct_nonrecursive_remove_supported()
            || stamp.modified.is_none()
            || !self.store.direct_list_children(&key)?.is_empty()
        {
            "protected"
        } else {
            ""
        };
        let decision = self
            .review
            .missing(p, &(old, &stamp, physical), file, children, blocked, self.delete_remote)?;
        if decision == MissingChoice::Hold {
            return Ok(false);
        }
        self.w.verify()?;
        ensure!(
            !self.w.inspect(p, None, true)?.exists(),
            "missing local item reappeared"
        );
        if decision == MissingChoice::Remove {
            ensure!(
                self.delete_remote && blocked.is_empty(),
                "unqualified mirror delete"
            );
            return Ok(true);
        }
        #[cfg(windows)]
        let (target, _lease) = crate::remote_store::direct_local_path_lease(&self.w.root, p)?
            .context("missing mirror parent")?;
        #[cfg(not(windows))]
        let target = self.w.path(p)?;
        if file {
            let mut stage = tempfile::NamedTempFile::new_in(&self.w.work)?;
            let verified = self
                .store
                .copy_full_checked(&key, old.size, stage.as_file_mut())?;
            ensure!(
                verified.size == old.size && verified.digest == old.hash,
                "mirror copy differs from published version"
            );
            stage.as_file().sync_all()?;
            self.w.verify()?;
            ensure!(
                self.store.stat(&key)?.as_ref() == Some(&stamp),
                "mirror copy changed during recovery"
            );
            stage.persist_noclobber(&target).map_err(|e| e.error)?;
        } else {
            fs::create_dir(&target)?;
        }
        model::sync_dir(target.parent().context("missing mirror parent")?)?;
        ensure!(
            self.w.inspect(p, None, true)?.same(old),
            "restored mirror file changed"
        );
        sync_protocol::emit_activity(
            p,
            "downloaded",
            if file { ItemKind::File } else { ItemKind::Dir },
            old.size,
            now_unix_secs(),
        );
        Ok(false)
    }
}
