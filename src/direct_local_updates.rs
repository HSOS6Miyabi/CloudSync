//! Windows Local updates only. Both files are ordinary, single-link and held
//! exclusively through the database commit. This is a two-rename operation,
//! not an atomic swap. Keep the old version and stop on any uncertain move.
use super::*;
use crate::managed_local_security as sec;
use crate::remote_store::{direct_local_file_id, direct_local_path_lease};
use std::io::{Seek, SeekFrom};

const PENDING: &str = "direct_local_update_pending_v1";

fn content(file: &mut File) -> Result<Entry> {
    let size = file.metadata()?.len();
    file.rewind()?;
    let actual = crate::ordinary_file::copy_checked(file, &mut std::io::sink(), size)?;
    ensure!(actual.size == size, "Direct Local update short read");
    Ok(Entry {
        kind: "file".into(),
        size,
        hash: actual.digest,
        ..Entry::default()
    })
}

impl Direct {
    pub(super) fn update_local_pair(
        &self,
        p: &str,
        base: &Entry,
        after_archive: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<()> {
        let Store::Local(remote) = &self.store else {
            anyhow::bail!("Direct Local update requires a local peer")
        };
        ensure!(
            self.mode == DirectMode::LocalUpdates
                && base.valid()
                && base.kind == "file"
                && model::valid_path(p),
            "Direct Local update type conflict: {p}"
        );
        let db = &self.db.db;
        direct_mode_gate(db, self.mode)?;
        let shard = model::prefix(p) as i64;
        let (original, stamp): (String, String) = db.query_row(
            "SELECT entry,stamp FROM direct_files WHERE path=?1 AND shard=?2",
            params![p, shard],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(
            serde_json::from_str::<Entry>(&original)? == *base,
            "Direct Local baseline changed"
        );
        let (left, _left_parents) = direct_local_path_lease(&self.w.root, p)?
            .context("Direct Local source parent missing")?;
        let (right, _right_parents) = direct_local_path_lease(remote, &Self::remote_path(p))?
            .context("Direct Local peer parent missing")?;
        self.w.verify()?;
        let mut local = sec::open_move_locked(&left, false)
            .with_context(|| format!("Direct Local file removed or busy: {p}"))?;
        let mut peer = sec::open_move_locked(&right, false)
            .with_context(|| format!("Direct Local peer removed or busy: {p}"))?;
        let l = content(&mut local)?;
        let r = content(&mut peer)?;
        let (source, old, target, desired, upload) = match (!base.same(&l), !base.same(&r)) {
            (false, false) => return Ok(()),
            (true, false) => (&mut local, &mut peer, &right, l, true),
            (false, true) => (&mut peer, &mut local, &left, r, false),
            (true, true) => anyhow::bail!("Direct Local concurrent edits: {p}"),
        };
        let id = model::new_id();
        let (archive, _archive_parents) = if upload {
            direct_local_path_lease(remote, &format!(".cloudsync-direct/previous-{id}"))?
        } else {
            direct_local_path_lease(&self.w.root, &format!("{}/previous-{id}", model::WORK))?
        }
        .context("Direct Local archive parent missing")?;
        let stage_path = target.with_file_name(format!(".cloudsync-upload-{id}"));
        let mut stage = sec::open_move_locked(&stage_path, true)?;
        let prepared = (|| -> Result<String> {
            source.rewind()?;
            let copied = crate::ordinary_file::copy_checked(source, &mut stage, desired.size)?;
            ensure!(
                copied.digest == desired.hash && copied.size == desired.size,
                "Direct Local source changed"
            );
            stage.sync_all()?;
            ensure!(
                content(&mut stage)?.same(&desired) && content(old)?.same(base),
                "Direct Local prepublication drift"
            );
            self.w.verify()?;
            ensure!(
                self.store.read_all(OWNER)? == self.owner,
                "Direct Local owner changed"
            );
            ensure!(
                db.query_row("PRAGMA main.synchronous", [], |r| r.get::<_, i64>(0))? >= 2,
                "Direct Local update requires durable SQLite"
            );
            let receipt = serde_json::to_string(&serde_json::json!({
                "id":id,"path":p,"upload":upload,"epoch":self.db.epoch()?,
                "source_id":direct_local_file_id(source)?,"old_id":direct_local_file_id(old)?,
                "stage_id":direct_local_file_id(&stage)?,"old":base,"new":desired
            }))?;
            Ok(receipt)
        })();
        let receipt = match prepared {
            Ok(v) => v,
            Err(e) => {
                sec::delete_locked(&stage)?;
                return Err(e);
            }
        };
        // Never remove an uncertain stage by name. Commit the recovery
        // descriptor before moving the old file out of the live namespace.
        ensure!(
            db.is_autocommit(),
            "Direct Local update requires its own durable intent"
        );
        ensure!(db.execute("INSERT INTO main.meta(key,value) SELECT ?1,?2 WHERE EXISTS(SELECT 1 FROM main.direct_files WHERE path=?3 AND entry=?4 AND stamp=?5 AND shard=?6) AND EXISTS(SELECT 1 FROM main.meta WHERE key='direct_reverse_required_v1' AND value='local-updates-v1')",params![PENDING,receipt,p,original,stamp,shard])?==1,"Direct Local baseline or mode changed");
        sec::rename_locked(old, &archive)?;
        after_archive(target)?;
        sec::rename_locked(&stage, target)?;
        ensure!(
            content(&mut stage)?.same(&desired)
                && content(source)?.same(&desired)
                && content(old)?.same(base),
            "Direct Local held file changed"
        );
        self.w.verify()?;
        let new_peer = if upload { &stage } else { &*source };
        recovery::settle(
            db.unchecked_transaction()?,
            new_peer,
            &receipt,
            &original,
            &stamp,
        )
    }
}
#[path = "direct_local_recovery.rs"]
mod recovery;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Fixture {
        _tmp: tempfile::TempDir,
        root: PathBuf,
        state: PathBuf,
        remote: PathBuf,
        cfg: Config,
    }
    impl Fixture {
        fn new() -> Result<Self> {
            let t = tempfile::tempdir()?;
            let root = t.path().join("root");
            let state = t.path().join("state");
            let remote = t.path().join("remote");
            fs::create_dir(&root)?;
            fs::write(root.join("a"), b"base")?;
            let cfg = Config {
                backend: "local".into(),
                options: std::collections::BTreeMap::from([(
                    "root".into(),
                    remote.to_str().unwrap().into(),
                )]),
                credentials: Default::default(),
            };
            let fixture = Self {
                _tmp: t,
                root,
                state,
                remote,
                cfg,
            };
            let mut d = fixture.open(true)?;
            d.sync(true)?;
            assert_eq!(fs::read(fixture.remote.join("files/a"))?, b"base");
            Ok(fixture)
        }
        fn recover(&self) -> Result<()> {
            Direct::recover_local_update(
                &self.root,
                &self.state,
                &self.cfg,
                Direct::preflight_index(&self.root, &self.state, false)?,
            )
        }
        fn interrupt(&self, upload: bool) -> Result<(Entry, String)> {
            let d = self.open(false)?;
            let base = baseline(&d)?;
            let source = if upload {
                self.root.join("a")
            } else {
                self.remote.join("files/a")
            };
            fs::write(source, b"next")?;
            let err = d
                .update_local_pair("a", &base, |_| anyhow::bail!("fixture archive stop"))
                .unwrap_err();
            assert_eq!(err.to_string(), "fixture archive stop");
            let record = receipt(&d, PENDING)?;
            Ok((base, record["id"].as_str().unwrap().to_owned()))
        }
        fn open(&self, initialize: bool) -> Result<Direct> {
            Direct::open_local_updates(
                &self.root,
                &self.state,
                &self.cfg,
                initialize,
                Direct::preflight_index(&self.root, &self.state, initialize)?,
            )
        }
    }
    fn baseline(d: &Direct) -> Result<Entry> {
        let s: String =
            d.db.db
                .query_row("SELECT entry FROM direct_files WHERE path='a'", [], |r| {
                    r.get(0)
                })?;
        Ok(serde_json::from_str(&s)?)
    }
    fn receipt(d: &Direct, key: &str) -> Result<serde_json::Value> {
        let s: String = d.db.db.query_row(
            "SELECT value FROM meta WHERE key GLOB ?1 ORDER BY key LIMIT 1",
            [key],
            |r| r.get(0),
        )?;
        Ok(serde_json::from_str(&s)?)
    }
    #[test]
    fn local_updates_both_directions_same_stat_reopen_and_archive() -> Result<()> {
        let f = Fixture::new()?;
        assert!(Direct::open_additions(
            &f.root,
            &f.state,
            &f.cfg,
            false,
            Direct::preflight_index(&f.root, &f.state, false)?
        )
        .is_err());
        assert!(Direct::open(&f.root, &f.state, &f.cfg, false, false, false).is_err());
        let local = f.root.join("a");
        let remote = f.remote.join("files/a");
        for (source, bytes) in [(&remote, b"pull"), (&local, b"push")] {
            let mtime = fs::metadata(source)?.modified()?;
            fs::write(source, bytes)?;
            File::options()
                .write(true)
                .open(source)?
                .set_modified(mtime)?;
            assert_eq!(fs::metadata(source)?.modified()?, mtime);
            let mut d = f.open(false)?;
            d.sync(true)?;
            assert_eq!(fs::read(&local)?, bytes);
            assert_eq!(fs::read(&remote)?, bytes);
            assert_eq!(baseline(&d)?.hash, model::digest(bytes));
            d.sync(true)?;
        }
        let d = f.open(false)?;
        assert_eq!(
            d.db.db.query_row(
                "SELECT count(*) FROM meta WHERE key GLOB 'direct_local_archive_v1_*'",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            2
        );
        for (upload, path, prior) in [
            (false, f.root.join(model::WORK), b"base"),
            (true, f.remote.join(".cloudsync-direct"), b"pull"),
        ] {
            let id:String=d.db.db.query_row("SELECT json_extract(value,'$.id') FROM meta WHERE key GLOB 'direct_local_archive_v1_*' AND json_extract(value,'$.upload')=?1",[upload],|r|r.get(0))?;
            assert_eq!(fs::read(path.join(format!("previous-{id}")))?, prior);
        }
        Ok(())
    }
    #[test]
    fn local_updates_conflicts_and_removals_never_advance() -> Result<()> {
        let f = Fixture::new()?;
        let local = f.root.join("a");
        let remote = f.remote.join("files/a");
        let mut d = f.open(false)?;
        let base = baseline(&d)?;
        fs::write(&local, b"left")?;
        let busy = File::open(&remote)?;
        assert!(d.sync(true).is_err());
        assert_eq!(fs::read(&remote)?, b"base");
        assert_eq!(baseline(&d)?, base);
        drop(busy);
        for bytes in [b"peer", b"left"] {
            fs::write(&remote, bytes)?;
            assert!(d
                .sync(true)
                .unwrap_err()
                .to_string()
                .contains("concurrent edits"));
            assert_eq!(fs::read(&local)?, b"left");
            assert_eq!(fs::read(&remote)?, bytes);
            assert_eq!(baseline(&d)?, base);
        }
        fs::remove_file(&remote)?;
        assert!(d.sync(true).is_err());
        assert!(!remote.exists());
        assert_eq!(fs::read(&local)?, b"left");
        fs::write(&remote, b"base")?;
        fs::remove_file(&local)?;
        assert!(d.sync(true).is_err());
        assert!(!local.exists());
        assert_eq!(fs::read(&remote)?, b"base");
        assert_eq!(baseline(&d)?, base);
        direct_mode_gate(&d.db.db, DirectMode::LocalUpdates)?;
        Ok(())
    }
    #[test]
    fn local_updates_gap_contender_retains_all_versions_and_holds_reopen() -> Result<()> {
        let f = Fixture::new()?;
        let mut d = f.open(false)?;
        let base = baseline(&d)?;
        let remote = f.remote.join("files/a");
        fs::write(&remote, b"pull")?;
        let mut entered = false;
        let result = d.update_local_pair("a", &base, |path| {
            entered = true;
            assert!(File::options().write(true).open(&remote).is_err());
            fs::write(path, b"contender")?;
            Ok(())
        });
        assert!(entered && result.is_err());
        let record = receipt(&d, PENDING)?;
        let id = record["id"].as_str().unwrap();
        assert_eq!(fs::read(f.root.join("a"))?, b"contender");
        assert_eq!(fs::read(&remote)?, b"pull");
        assert_eq!(
            fs::read(f.root.join(model::WORK).join(format!("previous-{id}")))?,
            b"base"
        );
        assert_eq!(
            fs::read(f.root.join(format!(".cloudsync-upload-{id}")))?,
            b"pull"
        );
        assert_eq!(baseline(&d)?, base);
        assert!(d
            .sync(true)
            .unwrap_err()
            .to_string()
            .contains("update interrupted"));
        drop(d);
        assert!(f
            .open(false)
            .err()
            .unwrap()
            .to_string()
            .contains("update interrupted"));
        assert!(f.recover().is_err());
        assert_eq!(fs::read(f.root.join("a"))?, b"contender");
        Ok(())
    }
    #[test]
    fn local_recovery_rolls_back_missing_target_and_restarts_each_boundary() -> Result<()> {
        for upload in [false, true] {
            for boundary in 0..=2 {
                let f = Fixture::new()?;
                let (base, id) = f.interrupt(upload)?;
                let (folder, private, source) = if upload {
                    (
                        f.remote.join("files"),
                        f.remote.join(".cloudsync-direct"),
                        f.root.join("a"),
                    )
                } else {
                    (
                        f.root.clone(),
                        f.root.join(model::WORK),
                        f.remote.join("files/a"),
                    )
                };
                let target = folder.join("a");
                let archive = private.join(format!("previous-{id}"));
                let stage = folder.join(format!(".cloudsync-upload-{id}"));
                let retained = private.join(format!("retained-{id}"));
                let previous_id = sec::identity(&archive, false)?;
                let staged_id = sec::identity(&stage, false)?;
                assert!(!target.exists());
                if boundary >= 1 {
                    fs::rename(&archive, &target)?;
                }
                if boundary >= 2 {
                    fs::rename(&stage, &retained)?;
                }
                f.recover()?;
                assert_eq!(fs::read(&target)?, b"base");
                assert_eq!(fs::read(&source)?, b"next");
                assert_eq!(fs::read(&retained)?, b"next");
                assert_eq!(sec::identity(&target, false)?, previous_id);
                assert_eq!(sec::identity(&retained, false)?, staged_id);
                assert!(!stage.exists() && !archive.exists());
                assert!(f.recover().is_err());
                let mut d = f.open(false)?;
                assert_eq!(baseline(&d)?, base);
                assert_eq!(
                    receipt(&d, &format!("direct_local_rollback_v1_{id}"))?["path"],
                    "a"
                );
                d.sync(true)?;
                assert_eq!(fs::read(&target)?, b"next");
                assert_eq!(fs::read(&retained)?, b"next");
            }
        }
        Ok(())
    }

    #[test]
    fn local_recovery_rejects_drift_replacement_and_occupied_retention() -> Result<()> {
        for fault in [
            "source",
            "stage",
            "archive",
            "foreign-stage",
            "foreign-archive",
            "retained",
        ] {
            let f = Fixture::new()?;
            let (_, id) = f.interrupt(false)?;
            let private = f.root.join(model::WORK);
            let archive = private.join(format!("previous-{id}"));
            let stage = f.root.join(format!(".cloudsync-upload-{id}"));
            let retained = private.join(format!("retained-{id}"));
            let source = f.remote.join("files/a");
            match fault {
                "source" => fs::write(&source, b"edit")?,
                "stage" => fs::write(&stage, b"edit")?,
                "archive" => fs::write(&archive, b"edit")?,
                "foreign-stage" | "foreign-archive" => {
                    let replacement = if fault == "foreign-stage" {
                        &stage
                    } else {
                        &archive
                    };
                    let bytes = fs::read(replacement)?;
                    fs::rename(replacement, private.join("original"))?;
                    fs::write(replacement, bytes)?;
                }
                "retained" => fs::write(&retained, b"outsider")?,
                _ => unreachable!(),
            }
            let before = (fs::read(&archive)?, fs::read(&stage)?, fs::read(&source)?);
            assert!(f.recover().is_err(), "{fault}");
            assert_eq!(
                before,
                (fs::read(&archive)?, fs::read(&stage)?, fs::read(&source)?)
            );
            assert!(!f.root.join("a").exists());
            if fault == "retained" {
                assert_eq!(fs::read(&retained)?, b"outsider");
            }
            assert!(f
                .open(false)
                .err()
                .unwrap()
                .to_string()
                .contains("update interrupted"));
        }
        Ok(())
    }

    #[test]
    fn local_recovery_refuses_foreign_receipt_epoch() -> Result<()> {
        let f = Fixture::new()?;
        f.interrupt(false)?;
        {
            let db = Connection::open(f.state.join("direct.db"))?;
            assert_eq!(
                db.execute(
                    "UPDATE meta SET value=json_set(value,'$.epoch','other') WHERE key=?1",
                    [PENDING]
                )?,
                1
            );
        }
        assert!(f
            .recover()
            .unwrap_err()
            .to_string()
            .contains("receipt invalid"));
        assert!(!f.root.join("a").exists());
        Ok(())
    }

    #[test]
    fn local_updates_failed_settlement_keeps_marker_and_original_baseline() -> Result<()> {
        let f = Fixture::new()?;
        let mut d = f.open(false)?;
        let base = baseline(&d)?;
        fs::write(f.root.join("a"), b"push")?;
        d.db.db.execute_batch("CREATE TEMP TRIGGER stop_settlement BEFORE UPDATE ON direct_files BEGIN SELECT RAISE(ABORT,'fixture stopped settlement'); END;")?;
        assert!(format!("{:#}", d.sync(true).unwrap_err()).contains("fixture stopped settlement"));
        assert_eq!(baseline(&d)?, base);
        let record = receipt(&d, PENDING)?;
        let id = record["id"].as_str().unwrap();
        assert_eq!(
            fs::read(
                f.remote
                    .join(".cloudsync-direct")
                    .join(format!("previous-{id}"))
            )?,
            b"base"
        );
        assert_eq!(fs::read(f.remote.join("files/a"))?, b"push");
        drop(d);
        assert!(f
            .open(false)
            .err()
            .unwrap()
            .to_string()
            .contains("update interrupted"));
        let published = f.remote.join("files/a");
        let published_id = sec::identity(&published, false)?;
        f.recover()?;
        assert_eq!(sec::identity(&published, false)?, published_id);
        assert_eq!(fs::read(&published)?, b"push");
        assert!(f.recover().is_err());
        let mut reopened = f.open(false)?;
        assert_eq!(baseline(&reopened)?.hash, model::digest(b"push"));
        assert_eq!(
            receipt(&reopened, &format!("direct_local_archive_v1_{id}"))?,
            record
        );
        reopened.sync(true)?;
        assert_eq!(sec::identity(&published, false)?, published_id);
        Ok(())
    }
}
