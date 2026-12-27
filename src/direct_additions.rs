//! Opt-in immutable additions. No replace or delete path. If the process
//! stops between the exclusive rename and SQLite commit, the next pass
//! rechecks both byte streams before adopting the unindexed equal pair.
use super::*;

#[cfg(not(windows))]
impl Direct {
    pub(super) fn discover_additions(&self, _: &Rules) -> Result<()> {
        anyhow::bail!("Direct additions requires Windows")
    }
}

#[cfg(windows)]
impl Direct {
    pub(super) fn discover_additions(&self, rules: &Rules) -> Result<()> {
        use std::collections::{BTreeMap, BTreeSet};
        let mut todo = vec!["files".to_owned()];
        let mut paths = BTreeMap::new();
        let mut names = BTreeSet::new();
        while let Some(dir) = todo.pop() {
            for (child, is_dir) in self.store.direct_list_children(&dir)? {
                let p = child
                    .strip_prefix("files/")
                    .context("outside Direct namespace")?;
                ensure!(model::valid_path(p), "invalid remote addition path");
                if !rules.may_scan(p, is_dir) {
                    continue;
                }
                ensure!(
                    !p.split('/')
                        .any(|part| part.to_ascii_lowercase().starts_with(".cloudsync-upload-")),
                    "unsettled remote upload stage"
                );
                ensure!(
                    names.insert(p.to_lowercase()),
                    "ambiguous remote addition: {p}"
                );
                ensure!(
                    names.len() <= 100_000,
                    "Direct additions discovery limit exceeded"
                );
                if !rules.excludes(p) {
                    paths.insert(p.to_owned(), is_dir);
                }
                if is_dir {
                    todo.push(child);
                }
            }
        }
        // Detect missing remote baselines before any local publication.
        let mut query = self
            .db
            .db
            .prepare("SELECT path FROM direct_files WHERE NOT cloudsync_excluded(path)")?;
        for row in query.query_map([], |r| r.get::<_, String>(0))? {
            let p = row?;
            ensure!(
                paths.contains_key(&p),
                "Direct additions remote removal: {p}"
            );
        }
        drop(query);
        for (p, is_dir) in paths {
            self.receive_addition(&p, is_dir)?;
        }
        Ok(())
    }

    fn receive_addition(&self, p: &str, is_dir: bool) -> Result<()> {
        use crate::managed_local_security as security;
        use std::io::{Seek, SeekFrom};
        let mut parents = vec![
            model::ordinary_directory_lease(&self.w.root)?,
            model::ordinary_directory_lease(&self.w.work)?,
        ];
        let mut parent = self.w.root.clone();
        for part in p.split('/').take(p.matches('/').count()) {
            parent.push(part);
            parents.push(model::ordinary_directory_lease(&parent)?);
        }
        let target = self.w.path(p)?;
        let key = Self::remote_path(p);
        let old: Option<String> = self
            .db
            .db
            .query_row("SELECT entry FROM direct_files WHERE path=?1", [p], |row| {
                row.get(0)
            })
            .optional()?;
        let old: Option<Entry> = old.map(|s| serde_json::from_str(&s)).transpose()?;
        let local = self.w.inspect(p, None, true)?;
        if let Some(previous) = &old {
            ensure!(
                previous.same(&local),
                "Direct additions local edit or removal: {p}"
            );
        }
        let stamp = self
            .store
            .stat_dir_or_file(&key)?
            .context("remote addition disappeared")?;
        ensure!(stamp.file != is_dir, "remote addition type changed: {p}");
        let mut held = None;
        let entry = if is_dir {
            ensure!(
                !local.exists() || local.kind == "dir",
                "Direct additions type conflict: {p}"
            );
            if !local.exists() {
                fs::create_dir(&target)?;
            }
            parents.push(model::ordinary_directory_lease(&target)?);
            Entry::directory()
        } else if local.exists() {
            ensure!(
                local.kind == "file" && local.size == stamp.size,
                "Direct additions conflict: {p}"
            );
            let actual = self
                .store
                .copy_full_checked(&key, stamp.size, &mut std::io::sink())?;
            ensure!(
                actual.digest == local.hash,
                "Direct additions content conflict: {p}"
            );
            held = Some(self.w.hold_ordinary_publish_readback(p, &local, &local)?);
            local
        } else {
            let path = self.w.work.join(format!("direct-add-{}", model::new_id()));
            let mut stage = security::open_move_locked(&path, true)?;
            let prepared = (|| -> Result<Entry> {
                let received = self.store.copy_full_checked(&key, stamp.size, &mut stage)?;
                stage.sync_all()?;
                stage.seek(SeekFrom::Start(0))?;
                let readback = crate::ordinary_file::copy_checked(
                    &mut stage,
                    &mut std::io::sink(),
                    stamp.size,
                )?;
                ensure!(
                    received == readback && received.size == stamp.size,
                    "Direct addition stage changed"
                );
                // Also re-read providers without an immutable generation token.
                ensure!(
                    self.store
                        .copy_full_checked(&key, stamp.size, &mut std::io::sink())?
                        == received,
                    "remote addition changed while staging"
                );
                ensure!(
                    self.store.stat(&key)?.as_ref() == Some(&stamp),
                    "remote addition metadata changed"
                );
                self.w.verify()?;
                Ok(Entry {
                    kind: "file".into(),
                    size: received.size,
                    hash: received.digest,
                    ..Entry::default()
                })
            })();
            let entry = match prepared {
                Ok(e) => e,
                Err(e) => {
                    security::delete_locked(&stage)?;
                    return Err(e);
                }
            };
            // No pathname cleanup on an uncertain rename. Keep the same
            // exclusive handle through the local database transaction.
            security::rename_locked(&stage, &target)?;
            held = Some(stage);
            entry
        };
        if old.is_none() {
            ensure!(
                self.store.stat_dir_or_file(&key)?.as_ref() == Some(&stamp),
                "remote addition changed before commit"
            );
            self.w.verify()?;
            let shard = model::prefix(p) as i64;
            let tx = self.db.db.unchecked_transaction()?;
            tx.execute(
                "INSERT INTO direct_files(path,shard,entry,stamp) VALUES(?1,?2,?3,?4)",
                params![
                    p,
                    shard,
                    serde_json::to_string(&entry.wire())?,
                    serde_json::to_string(&stamp)?
                ],
            )?;
            tx.execute("INSERT OR IGNORE INTO direct_dirty VALUES(?1)", [shard])?;
            tx.execute("DELETE FROM client_pending WHERE path=?1", [p])?;
            tx.commit()?;
        }
        drop(held);
        drop(parents);
        Ok(())
    }
}
