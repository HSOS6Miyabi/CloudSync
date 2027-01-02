//! Windows Local updates only. Both files are ordinary, single-link and held
//! exclusively through the database commit. This is a two-rename operation,
//! not an atomic swap. Keep the old version and stop on any uncertain move.
use super::*;
use cloudsync_base::managed_local_security as sec;
use crate::remote_store::{direct_local_file_id, direct_local_path_lease};
use std::io::{Seek, SeekFrom};

const PENDING: &str = "direct_local_update_pending_v1";

// Session-held owner binding for this Local-only mode. This is not an
// authenticated immutable generation and must not be used across reopen.
const OWNER_LIMIT:usize=4096;
const UNORDINARY:u32=0x400|0x1000|0x40000|0x400000;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct OwnerObjectId{volume:u64,file:[u8;16]}
fn owner_object_id(f:&File)->Result<OwnerObjectId>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FileIdInfo,FILE_ID_INFO};
    let mut info:FILE_ID_INFO=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandleEx(f.as_raw_handle() as _,FileIdInfo,
        (&mut info as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0
        &&info.VolumeSerialNumber!=0&&info.FileId.Identifier!=[0;16],"Direct Local owner object identity unavailable");
    Ok(OwnerObjectId{volume:info.VolumeSerialNumber,file:info.FileId.Identifier})
}
fn owner_exact_name(f:&File,path:&Path,dir:bool)->Result<OwnerObjectId>{
    use std::os::windows::{io::AsRawHandle,ffi::OsStringExt,fs::MetadataExt};
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    let md=f.metadata()?;
    ensure!((if dir{md.is_dir()}else{md.is_file()})&&md.file_attributes()&UNORDINARY==0,
        "Direct Local owner lease is nonordinary");
    if !dir{let _=direct_local_file_id(f)?;}
    let mut out=vec![0u16;32768];
    let n=unsafe{GetFinalPathNameByHandleW(f.as_raw_handle() as _,out.as_mut_ptr(),out.len() as u32,0)} as usize;
    ensure!(n>0&&n<out.len()&&std::path::PathBuf::from(std::ffi::OsString::from_wide(&out[..n]))==path,
        "Direct Local owner lease name changed");
    owner_object_id(f)
}
pub(super) struct LocalUpdateOwnerLease{
    root:std::path::PathBuf,path:std::path::PathBuf,parents:Vec<File>,parent_ids:Vec<OwnerObjectId>,
    root_id:OwnerObjectId,marker:File,marker_id:OwnerObjectId,expected:Vec<u8>,
}
impl LocalUpdateOwnerLease{
    // Called only during LocalUpdates open under the existing destination
    // writer lock, with exact owner bytes already derived from this index.
    pub(super) fn open(store:&Store,expected:&[u8])->Result<Self>{
        use std::os::windows::fs::{OpenOptionsExt,MetadataExt};
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ};
        let Store::Local(root)=store else{anyhow::bail!("Direct Local owner lease requires Local storage")};
        ensure!(root.is_absolute()&&root.canonicalize()?==*root&&!expected.is_empty()&&expected.len()<=OWNER_LIMIT,
            "Direct Local owner lease binding invalid");
        let (path,parents)=direct_local_path_lease(root,OWNER)?.context("Direct Local owner parent missing")?;
        let mut names=path.parent().context("Direct Local owner parent")?.ancestors().collect::<Vec<_>>();
        names.reverse();
        ensure!(names.len()==parents.len(),"Direct Local owner ancestry unavailable");
        let parent_ids=parents.iter().zip(&names).map(|(f,p)|owner_exact_name(f,p,true)).collect::<Result<Vec<_>>>()?;
        let at=names.iter().position(|p|*p==root.as_path()).context("Direct Local owner root lease missing")?;
        let root_id=parent_ids[at];
        let md=fs::symlink_metadata(&path)?;
        ensure!(md.is_file()&&md.file_attributes()&UNORDINARY==0,"Direct Local owner marker nonordinary");
        let marker=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
        let marker_id=owner_exact_name(&marker,&path,false)?;
        ensure!(marker_id.volume==root_id.volume,"Direct Local owner marker volume changed");
        let lease=Self{root:root.clone(),path,parents,parent_ids,root_id,marker,marker_id,expected:expected.to_vec()};
        lease.verify(expected)?;
        Ok(lease)
    }
    // Marker read handle excludes file data writes/deletes without giving this
    // helper write or DELETE access. Parent handles exclude name replacement.
    // Verification is in-process only; a later open must requalify the owner.
    pub(super) fn verify(&self,expected:&[u8])->Result<()>{
        ensure!(self.expected==expected&&self.root.canonicalize()?==self.root,"Direct Local owner binding changed");
        let mut names=self.path.parent().context("Direct Local owner parent")?.ancestors().collect::<Vec<_>>();
        names.reverse();
        ensure!(names.len()==self.parents.len()&&names.len()==self.parent_ids.len(),"Direct Local owner ancestry changed");
        for ((handle,path),id) in self.parents.iter().zip(&names).zip(&self.parent_ids){
            ensure!(owner_exact_name(handle,path,true)?==*id,"Direct Local owner ancestor identity changed");
            if *path==self.root.as_path(){ensure!(*id==self.root_id,"Direct Local owner root identity changed");}
        }
        ensure!(owner_exact_name(&self.marker,&self.path,false)?==self.marker_id
            &&self.marker.metadata()?.len()==expected.len() as u64,"Direct Local owner marker identity or size changed");
        let mut input=&self.marker;
        input.rewind()?;
        let mut raw=Vec::with_capacity(expected.len());
        input.take((OWNER_LIMIT+1) as u64).read_to_end(&mut raw)?;
        ensure!(raw==expected&&owner_exact_name(&self.marker,&self.path,false)?==self.marker_id,
            "Direct Local owner marker bytes changed");
        Ok(())
    }
}


fn content(file: &mut File) -> Result<Entry> {
    let size = file.metadata()?.len();
    file.rewind()?;
    let actual = cloudsync_base::ordinary_file::copy_checked(file, &mut std::io::sink(), size)?;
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
        let owner_lease=self.local_update_owner.as_ref().context("Direct Local owner lease missing")?;
        owner_lease.verify(&self.owner)?;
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
            // The first held-side observation already supplied desired B3.
            // Consume the same source into this sole future destination inode,
            // then trust the independent synchronized stage readback, not a
            // second digest of the same source stream. Keep all authority and
            // post-rename content checks; no additional sharing lock or spool.
            let source_id=direct_local_file_id(source)?;
            let old_id=direct_local_file_id(old)?;
            let stage_id=direct_local_file_id(&stage)?;
            let source_modified=source.metadata()?.modified()?;
            ensure!(source_id!=old_id&&source_id!=stage_id&&old_id!=stage_id,
                "Direct Local update objects are not distinct");
            let expected=cloudsync_base::ordinary_file::Identity{size:desired.size,digest:desired.hash.clone()};
            let verified=cloudsync_base::ordinary_file::copy_to_verified_held_candidate(source,&mut stage,&expected)
                .context("Direct Local source or stage changed")?;
            ensure!(
                verified==expected && content(old)?.same(base)
                    && direct_local_file_id(source)?==source_id && source.metadata()?.modified()?==source_modified
                    && direct_local_file_id(old)?==old_id && direct_local_file_id(&stage)?==stage_id,
                "Direct Local prepublication drift"
            );
            self.w.verify()?;
            owner_lease.verify(&self.owner)?;
            ensure!(
                db.query_row("PRAGMA main.synchronous", [], |r| r.get::<_, i64>(0))? >= 2,
                "Direct Local update requires durable SQLite"
            );
            let receipt = serde_json::to_string(&serde_json::json!({
                "id":id,"path":p,"upload":upload,"epoch":self.db.epoch()?,
                "source_id":source_id,"old_id":old_id,
                "stage_id":stage_id,"old":base,"new":desired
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
        if !db.is_autocommit() {
            // The mutation was never attempted; do not strand the exact held
            // unpublished generation. No pathname-based removal.
            sec::delete_locked(&stage).context("Direct Local update intent unavailable; owned stage retained")?;
            anyhow::bail!("Direct Local update requires its own durable intent");
        }
        let reserved=db.execute("INSERT INTO main.meta(key,value) SELECT ?1,?2 WHERE EXISTS(SELECT 1 FROM main.direct_files WHERE path=?3 AND entry=?4 AND stamp=?5 AND shard=?6) AND EXISTS(SELECT 1 FROM main.meta WHERE key='direct_reverse_required_v1' AND value='local-updates-v1')",params![PENDING,receipt,p,original,stamp,shard])?;
        // A successful statement reporting zero changes definitively did not
        // arm the intent. On SQLite error above, or anything after a successful
        // arm, preserve the candidate and its evidence instead.
        if reserved==0 {
            sec::delete_locked(&stage).context("Direct Local reservation refused; owned stage retained")?;
            anyhow::bail!("Direct Local baseline or mode changed");
        }
        ensure!(reserved==1,"Direct Local update intent outcome unknown");
        owner_lease.verify(&self.owner)?;
        sec::rename_locked(old, &archive)?;
        after_archive(target)?;
        owner_lease.verify(&self.owner)?;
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
            owner_lease,
            &self.owner,
        )?;
        owner_lease.verify(&self.owner)
    }
}
#[path = "direct_local_recovery.rs"]
mod recovery;
pub(super) use recovery::{qualify_recovery_binding,qualify_recovery_schema};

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
                processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
                restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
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
    fn local_updates_known_unarmed_refusal_discards_only_held_candidate() -> Result<()> {
        for upload in [false,true] {
            let f=Fixture::new()?;let d=f.open(false)?;let base=baseline(&d)?;
            let local=f.root.join("a");let remote=f.remote.join("files/a");
            fs::write(if upload{&local}else{&remote},b"next")?;
            let parent=if upload{f.remote.join("files")}else{f.root.clone()};
            let foreign=parent.join(".cloudsync-upload-0123456789abcdef0123456789abcdef");
            fs::write(&foreign,b"foreign")?;
            // An actual statement with a positive zero-row outcome; no arm.
            d.db.db.execute_batch("CREATE TEMP TRIGGER fixture_refuse_local_reservation BEFORE INSERT ON main.meta WHEN NEW.key='direct_local_update_pending_v1' BEGIN SELECT RAISE(IGNORE); END;")?;
            let names=||->Result<std::collections::BTreeSet<std::ffi::OsString>>{Ok(fs::read_dir(&parent)?.map(|r|r.map(|e|e.file_name())).collect::<std::io::Result<_>>()?)};
            let before=names()?;
            let error=d.update_local_pair("a",&base, |_| anyhow::bail!("must not dispatch")).unwrap_err();
            assert!(error.to_string().contains("baseline or mode changed"),"{error:#}");
            assert_eq!(names()?,before);assert_eq!(fs::read(&foreign)?,b"foreign");
            assert_eq!(fs::read(&local)?,if upload{b"next"}else{b"base"});
            assert_eq!(fs::read(&remote)?,if upload{b"base"}else{b"next"});
            assert_eq!(baseline(&d)?,base);
            assert!(!d.db.db.query_row("SELECT EXISTS(SELECT 1 FROM main.meta WHERE key=?1)",[PENDING],|r|r.get::<_,bool>(0))?);
            d.db.db.execute_batch("DROP TRIGGER fixture_refuse_local_reservation;")?;
            d.update_local_pair("a",&base, |_|Ok(()))?;
            assert_eq!(fs::read(&local)?,b"next");assert_eq!(fs::read(&remote)?,b"next");
            assert_eq!(fs::read(&foreign)?,b"foreign");
        }Ok(())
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
    #[ignore="requires independently qualified private NTFS TEMP; owned Local fixture"]
    fn local_updates_owner_lease_spans_actual_archive_and_settlement()->Result<()> {
        // Same actual LocalUpdates path as the existing physical fixtures,
        // with an independently qualified temp parent at execution.
        let f=Fixture::new()?;
        let d=f.open(false)?;
        let base=baseline(&d)?;
        let owner=f.remote.join(OWNER);
        let original=fs::read(&owner)?;
        let moved_owner=f.remote.join(".cloudsync-direct/fixture-moved-owner");
        let moved_root=f.remote.with_file_name("fixture-moved-remote");
        assert!(!moved_owner.exists()&&!moved_root.exists());
        fs::write(f.remote.join("files/a"),b"pull")?;
        assert!(File::options().write(true).open(&owner).is_err());
        let writer=d.store.lock(".cloudsync-direct/write.lock")?;
        let mut entered=false;
        d.update_local_pair("a",&base,|_|{
            entered=true;
            assert!(File::options().write(true).open(&owner).is_err());
            assert!(fs::rename(&owner,&moved_owner).is_err());
            assert!(fs::rename(&f.remote,&moved_root).is_err());
            Ok(())
        })?;
        writer.release()?;
        assert!(entered);
        assert_eq!(fs::read(f.root.join("a"))?,b"pull");
        assert_eq!(fs::read(f.remote.join("files/a"))?,b"pull");
        assert_eq!(baseline(&d)?.hash,model::digest(b"pull"));
        assert_eq!(fs::read(&owner)?,original);
        assert!(fs::rename(&owner,&moved_owner).is_err());
        let record=receipt(&d,"direct_local_archive_v1_*")?;
        let id=record["id"].as_str().context("fixture archive receipt")?;
        assert_eq!(fs::read(f.root.join(model::WORK).join(format!("previous-{id}")))?,b"base");
        direct_mode_gate(&d.db.db,DirectMode::LocalUpdates)?;
        drop(d);
        assert_eq!(fs::read(&owner)?,original);
        println!("DIRECT_LOCAL_UPDATE_OWNER_LEASE_PASS");
        Ok(())
    }

    #[test]
    #[ignore="requires independently qualified private NTFS TEMP; owned Local fixture"]
    fn local_recovery_refuses_malformed_baseline_and_busy_owner_before_moves()->Result<()>{
        for malformed in [true,false]{
            let f=Fixture::new()?;
            let (base,id)=f.interrupt(false)?;
            let owner=f.remote.join(OWNER);
            let marker=fs::read(&owner)?;
            let target=f.root.join("a");
            let archive=f.root.join(model::WORK).join(format!("previous-{id}"));
            let stage=f.root.join(format!(".cloudsync-upload-{id}"));
            assert!(!target.exists());
            let mut busy=None;
            if malformed{
                let db=Connection::open(f.state.join("direct.db"))?;
                cloudsync_engine::clientdb::register(&db)?;cloudsync_engine::range_tree::register(&db)?;
                // Retain original table as evidence, create a deliberately
                // nonunique shadow baseline in this synthetic DB only.
                db.execute_batch("ALTER TABLE direct_files RENAME TO fixture_original_files;
                    CREATE TABLE direct_files(path TEXT,shard INTEGER,entry TEXT,stamp TEXT);
                    INSERT INTO direct_files SELECT * FROM fixture_original_files;
                    INSERT INTO direct_files SELECT * FROM fixture_original_files;")?;
            }else{
                // Do not modify owner bytes; only hold incompatible write
                // access to prove recovery cannot acquire its read lease.
                busy=Some(File::options().write(true).open(&owner)?);
            }
            let db=Connection::open(f.state.join("direct.db"))?;
            let schema_before:i64=db.query_row("PRAGMA main.schema_version",[],|r|r.get(0))?;
            let pending:String=db.query_row("SELECT value FROM main.meta WHERE key=?1",[PENDING],|r|r.get(0))?;
            assert_eq!(db.query_row("SELECT COUNT(*) FROM main.direct_files WHERE path='a'",[],|r|r.get::<_,i64>(0))?,if malformed{2}else{1});
            drop(db);
            let err=f.recover().unwrap_err();
            if malformed{assert!(format!("{err:#}").contains("unexpected table schema"));}
            assert!(!target.exists());
            assert_eq!(fs::read(&archive)?,b"base");
            assert_eq!(fs::read(&stage)?,b"next");
            assert_eq!(fs::read(f.remote.join("files/a"))?,b"next");
            assert_eq!(fs::read(&owner)?,marker);
            drop(busy);
            let db=Connection::open(f.state.join("direct.db"))?;
            let still:String=db.query_row("SELECT value FROM main.meta WHERE key=?1",[PENDING],|r|r.get(0))?;
            assert_eq!(still,pending);
            if malformed{assert_eq!(db.query_row("PRAGMA main.schema_version",[],|r|r.get::<_,i64>(0))?,schema_before);}
            let actual:String=db.query_row("SELECT entry FROM main.direct_files WHERE path='a'",[],|r|r.get(0))?;
            assert_eq!(serde_json::from_str::<Entry>(&actual)?,base);
            assert_eq!(db.query_row("SELECT COUNT(*) FROM main.direct_files WHERE path='a'",[],|r|r.get::<_,i64>(0))?,if malformed{2}else{1});
        }
        println!("DIRECT_LOCAL_RECOVERY_SCHEMA_AND_OWNER_REFUSAL_PASS");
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

    #[test]
    fn local_recovery_rejects_same_stat_different_content_in_place() -> Result<()> {
        for slot in ["source", "stage", "archive"] {
            let f = Fixture::new()?;
            let (_, id) = f.interrupt(false)?;
            let private = f.root.join(model::WORK);
            let archive = private.join(format!("previous-{id}"));
            let stage = f.root.join(format!(".cloudsync-upload-{id}"));
            let source = f.remote.join("files/a");
            let (target_file, mutated) = match slot {
                "source" => (&source, b"nExt"),
                "stage" => (&stage, b"nExt"),
                "archive" => (&archive, b"bAse"),
                _ => unreachable!(),
            };
            let orig_id = sec::identity(target_file, false)?;
            let orig_mtime = fs::metadata(target_file)?.modified()?;
            let mut handle = File::options().write(true).open(target_file)?;
            handle.seek(SeekFrom::Start(0))?;
            handle.write_all(mutated)?;
            handle.sync_all()?;
            handle.set_modified(orig_mtime)?;
            drop(handle);
            assert_eq!(sec::identity(target_file, false)?, orig_id);
            assert_eq!(fs::metadata(target_file)?.modified()?, orig_mtime);
            assert_eq!(fs::metadata(target_file)?.len(), 4);
            let err = f.recover().unwrap_err();
            assert!(
                format!("{err:#}").contains("identity or content differs"),
                "slot={slot} err={err:#}"
            );
            assert!(!f.root.join("a").exists());
        }
        Ok(())
    }
}
