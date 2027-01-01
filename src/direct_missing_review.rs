//! A one-way mirror can propagate an offline disappearance when deletion
//! is enabled. Ask first. Restoring an indexed item is deliberately bounded
//! to the exact last published bytes, never a general reverse discovery.
use super::*;
use crate::direct_s3_processor_route::{CommittedLayoutPointer, CommittedRouteRecord, DirectS3RoutePassReport};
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

    /// The same rules for files in Direct S3 packs: nothing leaves the current
    /// generation unless remote deletion is on, the scan was complete and the
    /// file is still missing. With a desktop attached, only a deletion it saw
    /// live or one the user confirmed counts. Older generations keep the file.
    pub(super) fn settle_missing_packed(
        &mut self,
        missing: Vec<CommittedRouteRecord>,
        rules_changed: bool,
        report: &DirectS3RoutePassReport,
    ) -> Result<Vec<String>> {
        if rules_changed {
            // A rule edit must not turn an absent file into a deletion.
            let mut protect = self.db.db.prepare_cached("INSERT OR IGNORE INTO direct_protected_missing VALUES(?1)")?;
            for r in &missing {
                protect.execute([&r.relative_path])?;
            }
        }
        self.db.db.execute("DELETE FROM direct_protected_missing WHERE NOT cloudsync_excluded(path) AND EXISTS(SELECT 1 FROM client_entries e WHERE e.scope=2 AND e.path=direct_protected_missing.path)", [])?;
        if missing.is_empty() || !self.delete_remote || clientdb::source_deferrals(&self.db)? {
            return Ok(Vec::new());
        }
        self.w.verify()?;
        let unfinished = self.review.take_unfinished_removals();
        let mut dropped = Vec::new();
        for r in missing {
            let p = &r.relative_path;
            let protected: bool = self.db.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM direct_protected_missing WHERE path=?1)", [p], |row| row.get(0))?;
            if protected || self.w.inspect(p, None, true)?.exists() {
                continue;
            }
            // A split file has its own head, and that format has no deletion.
            let split = matches!(r.layout, CommittedLayoutPointer::DataSplitV4 { .. });
            let decision = if !split && unfinished.contains(p) {
                MissingChoice::Remove
            } else if self.review.active() {
                self.review.missing(p, &r, true, 0, if split { "protected" } else { "" }, self.delete_remote)?
            } else if split {
                MissingChoice::Hold
            } else {
                MissingChoice::Remove
            };
            match decision {
                MissingChoice::Hold => {}
                MissingChoice::Restore => self.restore_packed(&r)?,
                MissingChoice::Remove => dropped.push(r),
            }
        }
        if dropped.is_empty() {
            return Ok(Vec::new());
        }
        let still_missing = || -> Result<()> {
            self.w.verify()?;
            for r in &dropped {
                ensure!(!self.w.inspect(&r.relative_path, None, true)?.exists(), "missing local item reappeared");
            }
            Ok(())
        };
        let route = self.s3_processor_route.as_ref().context("Direct S3 route detached")?;
        let result = crate::direct_s3_processor_route::drop_missing(route, report, &dropped, &still_missing);
        match &result {
            Ok(names) if !names.is_empty() => eprintln!(
                "Direct S3: {} deleted files left the current generation; older generations keep them: {}{}",
                names.len(),
                names.iter().take(10).map(String::as_str).collect::<Vec<_>>().join(", "),
                if names.len() > 10 { ", ..." } else { "" }
            ),
            Ok(_) => {}
            Err(_) => self.review.keep_unfinished_removals(dropped.into_iter().map(|r| r.relative_path).collect()),
        }
        result
    }
    fn restore_packed(&self, r: &CommittedRouteRecord) -> Result<()> {
        let p = &r.relative_path;
        for (at, _) in p.match_indices('/') {
            let dir = self.w.path(&p[..at])?;
            if !dir.try_exists()? {
                fs::create_dir(&dir)?;
            }
        }
        let target = self.w.path(p)?;
        let stage = tempfile::Builder::new().tempdir_in(&self.w.work)?;
        let copy = stage.path().join("file");
        let route = self.s3_processor_route.as_ref().context("Direct S3 route detached")?;
        route.adapter.cold_read_committed(r, &copy)?;
        self.w.verify()?;
        tempfile::TempPath::try_from_path(copy)?.persist_noclobber(&target).map_err(|e| e.error)?;
        model::sync_dir(target.parent().context("missing restored parent")?)?;
        sync_protocol::emit_activity(p, "downloaded", ItemKind::File, r.logical_bytes, now_unix_secs());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct_s3_processor_route::runtime::tests::{fixture, pass_and_find_missing, store_of};

    #[test]
    fn packed_files_are_dropped_only_with_consent_and_can_be_restored() -> Result<()> {
        let t = tempfile::tempdir()?;
        let (root, state, remote) = (t.path().join("root"), t.path().join("state"), t.path().join("remote"));
        for dir in [&root, &state, &remote, &root.join("docs")] {
            fs::create_dir(dir)?;
        }
        let names = ["docs/a", "docs/b", "docs/c"];
        for name in names {
            fs::write(root.join(name), name)?;
        }
        let config = Config {
            processor_family: crate::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression: None,
            backend: "local".into(),
            options: std::collections::BTreeMap::from([("root".into(), remote.to_string_lossy().into_owned())]),
            credentials: Default::default(),
        };
        let mut d = Direct::open(&root, &state, &config, true, true, false)?;
        clientdb::configure_rules(&d.db, &Rules::default())?;
        let adapter = std::sync::Arc::new(fixture(&t.path().join("route"))?.0);
        let all: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        pass_and_find_missing(&adapter, &root, &all, &Rules::default())?;
        fs::remove_file(root.join("docs/c"))?;
        let (route, report, missing) = pass_and_find_missing(&adapter, &root, &all[..2], &Rules::default())?;
        assert_eq!(missing.len(), 1);
        d.s3_processor_route = Some(route);

        // Remote deletion is off.
        assert!(d.settle_missing_packed(missing.clone(), false, &report)?.is_empty());
        d.delete_remote = true;
        // A rule was edited in this pass: absent, but not known to be deleted.
        assert!(d.settle_missing_packed(missing.clone(), true, &report)?.is_empty());
        assert!(d.settle_missing_packed(missing.clone(), false, &report)?.is_empty());
        d.db.db.execute("DELETE FROM direct_protected_missing", [])?;
        // The scan skipped a file that was busy.
        d.db.db.execute("INSERT INTO client_scan_deferred(path) VALUES('docs/busy')", [])?;
        assert!(d.settle_missing_packed(missing.clone(), false, &report)?.is_empty());
        d.db.db.execute("DELETE FROM client_scan_deferred", [])?;

        // Restoring never replaces a file, and the restored file stays listed.
        d.restore_packed(&missing[0])?;
        assert_eq!(fs::read(root.join("docs/c"))?, b"docs/c");
        fs::write(root.join("docs/c"), b"newer")?;
        assert!(d.restore_packed(&missing[0]).is_err());
        assert_eq!(fs::read(root.join("docs/c"))?, b"newer");
        assert!(d.settle_missing_packed(missing.clone(), false, &report)?.is_empty());
        // A whole folder can be restored as well.
        fs::remove_dir_all(root.join("docs"))?;
        d.restore_packed(&missing[0])?;
        assert_eq!(fs::read(root.join("docs/c"))?, b"docs/c");

        fs::remove_file(root.join("docs/c"))?;
        for name in &names[..2] {
            fs::write(root.join(name), name)?;
        }
        // A failed removal is tried again and not asked about again.
        let (_, _, stale) = pass_and_find_missing(&adapter, &root, &all[..2], &Rules::default())?;
        let config = t.path().join("route/direct-s3-route-state/committed-catalog.json");
        let good = fs::read(&config)?;
        fs::write(&config, b"{}")?;
        assert!(d.settle_missing_packed(stale.clone(), false, &report).is_err());
        fs::write(&config, good)?;
        assert_eq!(d.review.take_unfinished_removals(), std::collections::BTreeSet::from(["docs/c".to_owned()]));
        assert_eq!(d.settle_missing_packed(stale, false, &report)?, ["docs/c"]);
        assert!(d.review.take_unfinished_removals().is_empty());
        Ok(())
    }
    #[test]
    fn unqualified_pack_prune_holds_before_destination_lock() -> Result<()> {
        let t = tempfile::tempdir()?;
        let (root, state, remote) = (t.path().join("root"), t.path().join("state"), t.path().join("remote"));
        for dir in [&root, &state, &remote, &root.join("docs")] {
            fs::create_dir(dir)?;
        }
        let config = Config {
            processor_family: crate::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression: None,
            backend: "local".into(),
            options: std::collections::BTreeMap::from([("root".into(), remote.to_string_lossy().into_owned())]),
            credentials: Default::default(),
        };
        let (adapter, oracle) = fixture(&t.path().join("route"))?;
        let adapter = std::sync::Arc::new(adapter);
        let all = ["docs/a", "docs/b"].map(String::from);
        let publish = |text: &str| -> Result<_> {
            for name in &all {
                fs::write(root.join(name), format!("{name} {text}"))?;
            }
            Ok(pass_and_find_missing(&adapter, &root, &all, &Rules::default())?.0)
        };
        publish("1")?;
        let mut d = Direct::open(&root, &state, &config, true, true, false)?;
        d.s3_processor_route = Some(publish("2")?);
        d.store = store_of(&adapter);
        d.store.put_bytes(OWNER, &d.owner)?;

        oracle.lock().unwrap().set_lock_behavior(true);
        // Even with the fixture configured to refuse lock release, unqualified
        // physical GC must never acquire it in the first place.
        assert!(d.prune_s3_packs(Duration::ZERO, true, None).unwrap_err().to_string().contains(crate::immutable_pack::PACK_GC_HOLD));
        assert!(d.store.stat(".cloudsync-direct/write.lock")?.is_none());
        assert!(d.prune_s3_packs(Duration::ZERO, true, None).is_err());
        oracle.lock().unwrap().set_lock_behavior(false);
        publish("3")?;
        assert!(d.prune_s3_packs(Duration::ZERO, true, None).unwrap_err().to_string().contains(crate::immutable_pack::PACK_GC_HOLD));
        assert!(d.store.stat(".cloudsync-direct/write.lock")?.is_none());
        Ok(())
    }
}
