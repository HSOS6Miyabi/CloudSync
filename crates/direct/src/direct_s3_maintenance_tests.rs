//! Interrupted publications and long histories of the Direct S3 pack store.
use super::*;
use crate::remote_store::direct_s3_pack_split::confirmed_time;

struct Device {
    adapter: Arc<P6SessionCatalogAdapter>,
    root: PathBuf,
}

impl Device {
    /// The same repository opened by another device with its own local state.
    fn peer(&self, dir: &Path) -> Result<Self> {
        let adapter = P6SessionCatalogAdapter::new_with_qualified(self.adapter.store.clone(),
            self.adapter.config.clone(), &dir.join("state"), self.adapter.master_key.clone(), true)?;
        Ok(Self { adapter: Arc::new(adapter), root: dir.join("root") })
    }
    fn write(&self, name: &str, text: &str) -> Result<()> {
        let path = self.root.join(name);
        fs::create_dir_all(path.parent().unwrap())?;
        Ok(fs::write(path, text)?)
    }
    fn files(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for dir in fs::read_dir(&self.root)? {
            let dir = dir?;
            for f in fs::read_dir(dir.path())? {
                out.push(format!("{}/{}", dir.file_name().to_str().unwrap(), f?.file_name().to_str().unwrap()));
            }
        }
        out.sort();
        Ok(out)
    }
    /// A pass of a restarted process.
    fn pass(&mut self) -> Result<DirectS3RoutePassReport> {
        self.adapter = Arc::new(reopen(&self.adapter)?);
        pass(&self.adapter, &self.root, &self.files()?)
    }
    /// What the route would publish for these files, stopped at one boundary.
    fn interrupt(&self, names: &[&str], fault: PackFaultBoundary) -> Result<PackPublishOutcome> {
        let binding = pack_binding(&self.adapter.config.binding)?;
        let inputs = names.iter().map(|name| {
            let id = derive_logical_id(&binding, name);
            Ok(LogicalPackInput {
                relative_path: name.to_string(),
                directory_id: derive_directory_id(&binding, parent_dir_of(name)),
                parent_id: derive_parent_id(&binding, parent_dir_of(name)),
                logical_revision: self.adapter.next_pack_logical_revision(&id)?,
                logical_id: id,
                policy_revision: self.adapter.config.policy.revision(),
                bytes: fs::read(self.root.join(name))?,
            })
        }).collect::<Result<Vec<_>>>()?;
        self.adapter.open_pack_session()?.publish_directory_batch(&inputs, Format::Raw, false, None,
            8 * 1024 * 1024, self.adapter.pack_codec()?, fault)
    }
    /// Every record of the current remote generation decodes.
    fn assert_readable_remote(&self) -> Result<()> {
        let session = self.adapter.open_pack_session()?;
        let codec = self.adapter.pack_codec()?;
        let (head, _) = session.observe_remote_head_readonly()?.unwrap();
        let ids: Vec<String> = session.observe_manifest_readonly(&head.manifest, codec)?
            .entries.values().map(|e| e.identity.logical_id.clone()).collect();
        for id in ids.iter().step_by(50) {
            session.cold_read_current_record(id, codec)?;
        }
        Ok(())
    }
    fn assert_readable(&self) -> Result<()> {
        let out = tempfile::tempdir()?;
        let dest = out.path().join("cold");
        let files = self.files()?;
        // Each cold read derives the keys again, so sample large trees.
        for name in files.iter().step_by(files.len() / 25 + 1) {
            let record = self.adapter.lookup_committed(&name.to_lowercase())?.with_context(|| format!("{name} not committed"))?;
            self.adapter.cold_read_committed(&record, &dest)?;
            assert_eq!(fs::read(&dest)?, fs::read(self.root.join(name))?, "{name}");
        }
        Ok(())
    }
}

fn device(dir: &Path) -> Result<(Device, Arc<Mutex<Oracle>>)> {
    let (adapter, oracle) = fixture(&dir.join("state"))?;
    let d = Device { adapter: Arc::new(adapter), root: dir.join("root") };
    d.write("docs/a", "a1")?;
    d.write("docs/b", "b1")?;
    Ok((d, oracle))
}

#[test]
fn interrupted_publications_continue_after_a_restart() -> Result<()> {
    for (fault, committed) in [
        (PackFaultBoundary::DisconnectAfterPackBody, false),
        (PackFaultBoundary::DisconnectAfterManifest, false),
        (PackFaultBoundary::DisconnectAtHeadLostResponse, true),
        (PackFaultBoundary::DisconnectBeforeBaseline, true),
    ] {
        for first in [true, false] {
            let dir = tempfile::tempdir()?;
            let (mut d, oracle) = device(dir.path())?;
            if !first {
                assert_eq!(d.pass()?.packed_files, 2);
                d.write("docs/a", "a2")?;
                d.write("docs/b", "b2")?;
            }
            let label = format!("{fault:?} first={first}");
            assert!(matches!(d.interrupt(&["docs/a", "docs/b"], fault)?, PackPublishOutcome::InterruptedHold { .. }));
            assert!(d.adapter.inspect_unresolved_hold()?.is_some(), "{label}");
            let puts = oracle.lock().unwrap().pack_puts;
            let report = d.pass().with_context(|| label.clone())?;
            if committed {
                assert_eq!((report.packed_files, report.already_committed_files), (0, 2), "{label}");
                assert_eq!(oracle.lock().unwrap().pack_puts, puts, "{label} uploaded a confirmed commit again");
            } else {
                assert_eq!(report.packed_files, 2, "{label}");
            }
            d.assert_readable()?;
            d.write("docs/a", "a3")?;
            d.write("docs/b", "b3")?;
            assert_eq!(d.pass()?.packed_files, 2, "{label}");
            d.assert_readable()?;
        }
    }
    Ok(())
}

#[test]
fn unknown_head_request_is_held_until_the_head_proves_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut a, oracle) = device(&dir.path().join("a"))?;
    a.pass()?;
    a.write("docs/a", "a2")?;
    a.write("docs/b", "b2")?;
    a.interrupt(&["docs/a", "docs/b"], PackFaultBoundary::DisconnectAtHeadBeforeSend)?;
    let puts = oracle.lock().unwrap().pack_puts;
    for _ in 0..2 {
        let error = a.pass().unwrap_err().to_string();
        assert!(error.contains("HeldAtHeadUncommitted"), "{error}");
    }
    assert_eq!(oracle.lock().unwrap().pack_puts, puts);
    // Another device moves the head: the old request can no longer be applied.
    let mut b = a.peer(&dir.path().join("b"))?;
    b.write("other/x", "x1")?;
    b.write("other/y", "y1")?;
    assert_eq!(b.pass()?.packed_files, 2);
    assert_eq!(a.pass()?.packed_files, 2);
    a.assert_readable()?;
    b.assert_readable()?;
    let session = a.adapter.open_pack_session()?;
    let (head, _) = session.observe_remote_head_readonly()?.unwrap();
    assert_eq!(head.manifest.generation, 3);
    assert_eq!(session.observe_manifest_readonly(&head.manifest, a.adapter.pack_codec()?)?.entries.len(), 4);
    Ok(())
}

#[test]
fn recovery_survives_a_second_crash_and_a_failed_read() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, oracle) = device(dir.path())?;
    d.interrupt(&["docs/a", "docs/b"], PackFaultBoundary::DisconnectBeforeBaseline)?;
    {
        let mut s = oracle.lock().unwrap();
        (s.fail_manifest_after_ranges, s.pack_ranges) = (true, 2);
    }
    assert!(d.pass().is_err());
    assert!(!active_journal_files_present(&d.adapter.state_root)?.is_empty(), "a failed read must keep the journal");
    oracle.lock().unwrap().fail_manifest_after_ranges = false;
    // The revisions are durable, the journal is not yet cleared: crash here.
    let session = d.adapter.open_pack_session()?;
    assert!(session.resolve_interrupted(d.adapter.pack_codec()?, |_| bail!("crash")).is_err());
    assert!(!active_journal_files_present(&d.adapter.state_root)?.is_empty());
    assert_eq!(d.pass()?.already_committed_files, 2);
    d.assert_readable()
}

#[test]
fn endless_updates_keep_one_listed_pack_and_all_history() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (adapter, oracle) = fixture(dir.path())?;
    // Every replaced pack used to stay listed until the 64 KiB head was full.
    oracle.lock().unwrap().long_tags = true;
    let session = adapter.open_pack_session()?;
    let codec = adapter.pack_codec()?;
    let mut first = None;
    for rev in 1..=20 {
        let PackPublishOutcome::Committed(receipt) = session.publish_directory_batch(&pair(rev), Format::Raw,
            false, None, 8 * 1024 * 1024, codec, PackFaultBoundary::None)? else { panic!("held at {rev}") };
        first.get_or_insert(receipt);
    }
    let (head, wire) = session.observe_remote_head_readonly()?.unwrap();
    assert_eq!((head.manifest.generation, wire.pack_etags.len()), (20, 1));
    let first = first.unwrap();
    for item in pair(1) {
        let old = session.cold_read_historical_record(&first.head.manifest, &first.pack_etags, &item.logical_id, codec)?;
        assert_eq!(old.plaintext, item.bytes);
    }
    assert_eq!(oracle.lock().unwrap().objects.keys().filter(|k| k.contains("/packs/")).count(), 20);
    Ok(())
}

/// The same device with a policy that stores files above 5 MiB in parts.
#[cfg(windows)]
fn splitting(d: Device) -> Result<Device> {
    let mut adapter = reopen(&d.adapter)?;
    adapter.config.split = LargeFileSplitPolicyV2::new(adapter.config.binding.clone(), 1, SplitSettingV2::Configured {
        format: SplitFormatV2::RcloneSimpleJson, threshold_bytes: 5 << 20, part_bytes: 4 << 20,
    }, vec![])?;
    adapter.config.expected_split_revision = adapter.config.split.revision();
    Ok(Device { adapter: Arc::new(adapter), root: d.root })
}

#[cfg(windows)]
#[test]
fn interrupted_large_files_continue_after_a_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (d, _) = device(dir.path())?;
    let mut d = splitting(d)?;
    fs::create_dir_all(d.root.join("big"))?;
    for (step, fault) in [SplitFaultBoundary::DisconnectAfterPartBody, SplitFaultBoundary::DisconnectAfterManifest,
        SplitFaultBoundary::DisconnectAtHeadLostResponse, SplitFaultBoundary::DisconnectBeforeBaseline].into_iter().enumerate()
    {
        let mut data = vec![step as u8; 9 << 20];
        blake3::Hasher::new().update(&[step as u8]).finalize_xof().fill(&mut data);
        fs::write(d.root.join("big/file.bin"), &data)?;
        let (master, params) = d.adapter.require_key_material()?;
        let codec = LargeChunkManifestCodecV4::new(master, params, &d.adapter.config.binding, &d.adapter.config.repo_id)?;
        let out = d.adapter.open_split_session()?.publish_large_file_split_v4(&d.root.join("big/file.bin"), "file.bin",
            CombinedTransformSpec::combined(CompressModeV2::Off, 6, false, None), None,
            &LargeSplitMode::Explicit(LargeSplitConfig { format: ExternalChunkFormat::rclone_default(None),
                threshold_bytes: 5 << 20, part_bytes: 4 << 20 }),
            d.adapter.config.limits.to_large_scale_limits()?, &codec, fault)?;
        assert!(matches!(out, SplitPublishOutcome::InterruptedHold { .. }));
        let report = d.pass().with_context(|| format!("{fault:?}"))?;
        assert_eq!(report.split_files, 1, "{fault:?}: {:?}", report.file_outcomes);
        let record = d.adapter.lookup_committed("big/file.bin")?.unwrap();
        let out = dir.path().join(format!("cold-{step}"));
        d.adapter.cold_read_committed(&record, &out)?;
        assert!(fs::read(out)? == data);
    }
    Ok(())
}

/// Commits `dirs` directories of two files without a pass for each.
fn fill(d: &mut Device, dirs: std::ops::Range<usize>) -> Result<()> {
    for i in dirs {
        d.write(&format!("d{i:03}/a"), &format!("a{i}"))?;
        d.write(&format!("d{i:03}/b"), &format!("b{i}"))?;
    }
    Ok(())
}

#[test]
fn one_pass_writes_one_manifest_for_several_directories() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, oracle) = device(dir.path())?;
    fill(&mut d, 0..15)?;
    let report = d.pass()?;
    assert_eq!(report.packed_files, 32);
    assert!(report.file_outcomes.iter().all(|o| matches!(o, FileRouteOutcome::Packed { peer_count: 2, .. })));
    let s = oracle.lock().unwrap();
    assert_eq!(s.objects.keys().filter(|k| k.contains("/generations/")).count(), 2, "16 directories, 8 per generation");
    assert_eq!(s.objects.keys().filter(|k| k.contains("/packs/")).count(), 16, "a pack still holds one directory");
    drop(s);
    d.assert_readable()
}

#[test]
fn capacity_is_relieved_by_merging_and_uploads_never_stop() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, oracle) = device(dir.path())?;
    // With the longest ETags the head lists about 110 packs. Every pass adds
    // one small pack to each of 12 directories, 144 in all.
    oracle.lock().unwrap().long_tags = true;
    let (mut most, mut merged, mut before) = (0, 0, 0);
    for round in 0..12 {
        for i in 0..12 {
            d.write(&format!("d{i:02}/a{round}"), &format!("a{i}-{round}"))?;
            d.write(&format!("d{i:02}/b{round}"), &format!("b{i}-{round}"))?;
        }
        let report = d.pass()?;
        assert_eq!((report.held_other, report.held_singletons), (0, 0), "round {round}");
        let (head, wire) = d.adapter.open_pack_session()?.observe_remote_head_readonly()?.unwrap();
        assert!(head.pointer_bytes < 64 * 1024);
        most = most.max(wire.pack_etags.len());
        merged += usize::from(wire.pack_etags.len() < before);
        before = wire.pack_etags.len();
    }
    assert!(most > 70 && merged > 0 && merged <= 10, "most {most}, merged {merged} times");
    // Records written before a merge still read through their old generation.
    d.assert_readable()?;
    let session = d.adapter.open_pack_session()?;
    let codec = d.adapter.pack_codec()?;
    let binding = pack_binding(&d.adapter.config.binding)?;
    for name in d.files()?.iter().step_by(37) {
        let now = session.cold_read_current_record(&derive_logical_id(&binding, name), codec)?;
        assert_eq!(now.plaintext, fs::read(d.root.join(name))?, "{name}");
    }
    assert!(oracle.lock().unwrap().objects.keys().filter(|k| k.contains("/packs/")).count() > 144, "a pack was deleted");
    Ok(())
}

/// The same device with the processor policy that encrypts every record.
fn encrypted(d: Device) -> Result<Device> {
    let mut config = d.adapter.config.clone();
    let effective = Effective { pack: true, content_crypt: true, ..Default::default() };
    config.policy = ProcessorPolicy::new(config.binding.clone(), effective, vec![]).unwrap();
    let adapter = P6SessionCatalogAdapter::new_with_qualified(d.adapter.store.clone(), config,
        d.adapter.state_root.parent().unwrap(), d.adapter.master_key.clone(), true)?;
    Ok(Device { adapter: Arc::new(adapter), root: d.root })
}

#[test]
fn more_directories_than_the_head_can_list_share_packs() -> Result<()> {
    share_packs(false)
}

#[test]
fn encrypted_directories_share_packs() -> Result<()> {
    share_packs(true)
}

fn share_packs(encrypt: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, oracle) = device(dir.path())?;
    if encrypt {
        d = encrypted(d)?;
    }
    oracle.lock().unwrap().long_tags = true;
    // The head lists about 110 packs here, and every directory needs its own.
    fill(&mut d, 0..120)?;
    let report = d.pass()?;
    assert_eq!((report.packed_files, report.held_other, report.held_singletons), (242, 0, 0));
    let shared = |d: &Device| -> Result<(usize, usize)> {
        let session = d.adapter.open_pack_session()?;
        let (head, wire) = session.observe_remote_head_readonly()?.unwrap();
        let manifest = session.observe_manifest_readonly(&head.manifest, d.adapter.pack_codec()?)?;
        assert_eq!(manifest.entries.len(), 242);
        assert!(manifest.entries.values().all(|e| e.identity.encrypted == encrypt));
        Ok((wire.pack_etags.len(), manifest.packs.values().filter(|p| p.class.directory_id.is_none()).count()))
    };
    let (listed, siblings) = shared(&d)?;
    assert!(listed < 110 && siblings > 0, "{listed} listed, {siblings} shared");
    d.assert_readable()?;
    d.assert_readable_remote()?;
    // Records in a shared pack can change, and shared packs merge again.
    for round in 0..2 {
        for i in 0..60 {
            d.write(&format!("d{i:03}/a"), &format!("a{i}-{round}"))?;
            d.write(&format!("d{i:03}/b"), &format!("b{i}-{round}"))?;
        }
        assert_eq!(d.pass()?.packed_files, 120, "round {round}");
    }
    assert!(shared(&d)?.0 < 110);
    d.assert_readable()?;
    d.assert_readable_remote()
}

#[test]
fn a_merge_interrupted_at_any_step_keeps_every_record() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, oracle) = device(dir.path())?;
    oracle.lock().unwrap().long_tags = true;
    let listed = |d: &Device| -> Result<(u64, usize)> {
        let (head, wire) = d.adapter.open_pack_session()?.observe_remote_head_readonly()?.unwrap();
        Ok((head.pointer_bytes, wire.pack_etags.len()))
    };
    for fault in [PackFaultBoundary::DisconnectAfterPackBody, PackFaultBoundary::DisconnectAfterManifest,
        PackFaultBoundary::DisconnectAtHeadLostResponse, PackFaultBoundary::DisconnectBeforeBaseline]
    {
        for step in 0.. {
            if step > 0 && listed(&d)?.0 >= 44 * 1024 { break }
            for i in 0..8 {
                d.write(&format!("d{i}/a-{fault:?}-{step}"), "a")?;
                d.write(&format!("d{i}/b-{fault:?}-{step}"), "b")?;
            }
            d.pass()?;
        }
        let before = listed(&d)?;
        assert!(before.0 >= 44 * 1024, "{fault:?}: {before:?}");
        d.write("docs/a", &format!("{fault:?}"))?;
        d.write("docs/b", &format!("{fault:?}"))?;
        assert!(matches!(d.interrupt(&["docs/a", "docs/b"], fault)?, PackPublishOutcome::InterruptedHold { .. }));
        let puts = oracle.lock().unwrap().pack_puts;
        d.adapter = Arc::new(reopen(&d.adapter)?);
        assert_eq!(d.adapter.recover_interrupted()?, None, "{fault:?}");
        assert_eq!(oracle.lock().unwrap().pack_puts, puts);
        d.assert_readable_remote()?;
        let committed = matches!(fault, PackFaultBoundary::DisconnectAtHeadLostResponse | PackFaultBoundary::DisconnectBeforeBaseline);
        assert_eq!(listed(&d)?.1 < before.1, committed, "{fault:?}");
    }
    d.pass()?;
    d.assert_readable()
}

#[test]
fn editing_a_file_during_its_upload_does_not_stop_later_uploads() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, oracle) = device(dir.path())?;
    d.pass()?;
    d.write("docs/a", "a2")?;
    d.write("docs/b", "b2")?;
    // The edit lands while the new manifest is uploading.
    let path = d.root.join("docs/a");
    oracle.lock().unwrap().on_manifest_put = Some(Box::new(move || fs::write(&path, "a3").unwrap()));
    assert!(d.pass().is_err());
    let session = d.adapter.open_pack_session()?;
    assert_eq!(session.observe_remote_head_readonly()?.unwrap().0.manifest.generation, 1);
    assert_eq!(d.pass()?.packed_files, 2);
    d.assert_readable()
}

impl Device {
    /// A pass of a restarted process that also removes deleted files.
    fn pass_and_drop(&mut self, rules: &Rules) -> Result<(DirectS3RoutePassReport, usize)> {
        self.adapter = Arc::new(reopen(&self.adapter)?);
        let (route, report, missing) = pass_and_find_missing(&self.adapter, &self.root, &self.files()?, rules)?;
        let dropped = drop_missing(&route, &report, &missing, &|| Ok(()))?;
        Ok((report, dropped.len()))
    }
    /// Names of these files that the current remote generation lists.
    fn listed(&self, names: &[&str]) -> Result<Vec<String>> {
        let binding = pack_binding(&self.adapter.config.binding)?;
        let session = self.adapter.open_pack_session()?;
        let (head, _) = session.observe_remote_head_readonly()?.context("head")?;
        let manifest = session.observe_manifest_readonly(&head.manifest, self.adapter.pack_codec()?)?;
        Ok(names
            .iter()
            .filter(|n| manifest.entries.contains_key(&format!("data:{}", derive_logical_id(&binding, n))))
            .map(|n| n.to_string())
            .collect())
    }
    fn remove(&self, name: &str) -> Result<()> {
        Ok(fs::remove_file(self.root.join(name))?)
    }
}

#[test]
fn deleted_files_leave_the_head_and_can_come_back() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, oracle) = device(dir.path())?;
    let rules = Rules::default();
    for name in ["docs/c", "docs/d"] {
        d.write(name, name)?;
    }
    assert_eq!(d.pass_and_drop(&rules)?.1, 0);
    let old = d.adapter.lookup_committed("docs/c")?.context("record")?;
    let before: BTreeSet<String> = oracle.lock().unwrap().objects.keys().cloned().collect();
    d.remove("docs/c")?;
    d.remove("docs/d")?;
    assert_eq!(d.pass_and_drop(&rules)?.1, 2);
    assert_eq!(d.listed(&["docs/a", "docs/b", "docs/c", "docs/d"])?, ["docs/a", "docs/b"]);
    assert!(before.iter().all(|k| oracle.lock().unwrap().objects.contains_key(k)));
    // The older generation still has the file.
    let out = dir.path().join("old");
    d.adapter.cold_read_committed(&old, &out)?;
    assert_eq!(fs::read(&out)?, b"docs/c");
    // Nothing more to do, and no further generation.
    let puts = oracle.lock().unwrap().pack_puts;
    assert_eq!(d.pass_and_drop(&rules)?.1, 0);
    assert_eq!(oracle.lock().unwrap().pack_puts, puts);

    d.write("docs/c", "back")?;
    d.write("docs/d", "docs/d")?;
    assert_eq!(d.pass_and_drop(&rules)?.0.packed_files, 2);
    d.assert_readable()
}

#[test]
fn a_file_is_dropped_only_if_it_is_surely_deleted() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, _) = device(dir.path())?;
    let none = Rules::default();
    for (name, text) in [("docs/c", "c1"), ("docs/d", "d1"), ("other/x", "x1"), ("other/y", "y1")] {
        d.write(name, text)?;
    }
    d.pass_and_drop(&none)?;

    // No files at all looks like an unmounted folder.
    let (_, _, missing) = pass_and_find_missing(&d.adapter, &d.root, &[], &none)?;
    assert!(missing.is_empty());
    // An excluded path is not a deletion.
    d.remove("docs/c")?;
    let rules = Rules::parse("docs/c\n")?;
    assert_eq!(d.pass_and_drop(&rules)?.1, 0);
    // The new name of a renamed file has no copy yet: a lone file is held.
    fs::create_dir(d.root.join("lone"))?;
    fs::rename(d.root.join("docs/d"), d.root.join("lone/d"))?;
    let (report, dropped) = d.pass_and_drop(&rules)?;
    assert_eq!((report.held_singletons, dropped), (1, 0));
    assert_eq!(d.listed(&["docs/d"])?, ["docs/d"]);
    // With a peer it is uploaded, and the old name goes after that.
    d.write("lone/e", "e1")?;
    let (report, dropped) = d.pass_and_drop(&rules)?;
    assert_eq!((report.packed_files, dropped), (2, 1));
    assert_eq!(d.listed(&["docs/c", "docs/d", "lone/d", "lone/e"])?, ["docs/c", "lone/d", "lone/e"]);
    // A file that cannot be read may be any of the missing ones.
    d.remove("other/x")?;
    let mut files = d.files()?;
    files.push("other/gone".into());
    let (_, report, missing) = pass_and_find_missing(&d.adapter, &d.root, &files, &none)?;
    assert_eq!(report.held_other, 1);
    assert!(missing.is_empty());
    assert_eq!(d.pass_and_drop(&none)?.1, 2);
    d.assert_readable()
}

#[test]
fn files_changed_elsewhere_and_the_last_file_stay_listed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut a, _) = device(&dir.path().join("a"))?;
    a.write("more/x", "x")?;
    a.write("more/y", "y")?;
    a.pass()?;
    let mut b = a.peer(&dir.path().join("b"))?;
    b.write("docs/a", "newer")?;
    b.write("docs/b", "newer too")?;
    let revision = |d: &Device| -> Result<()> {
        // The other device continues from the remote revisions.
        let revisions = a.adapter.with_catalog_locked(|c| c.pack_revisions.clone())?;
        d.adapter.reserve_catalog_update(0)?.commit(|c| {
            c.pack_revisions = revisions;
            Ok(())
        })
    };
    revision(&b)?;
    assert_eq!(b.pass()?.packed_files, 2);
    let rules = Rules::default();
    for name in ["docs/a", "docs/b", "more/x"] {
        a.remove(name)?;
    }
    assert_eq!(a.pass_and_drop(&rules)?.1, 1);
    assert_eq!(a.listed(&["docs/a", "docs/b", "more/x", "more/y"])?, ["docs/a", "docs/b", "more/y"]);
    b.assert_readable()?;

    // All last current members can be logically unlisted; a held
    // singleton is not a reason to preserve a phantom live remote entry.
    // The actual previous immutable manifest remains available; physical
    // Pack GC is independently HOLD.
    let dir = tempfile::tempdir()?;
    let (mut d, _) = device(dir.path())?;
    d.pass()?;
    let session=d.adapter.open_pack_session()?;
    let(prior,prior_wire)=session.observe_remote_head_readonly()?.context("prior Pack head absent")?;
    let old=session.observe_manifest_readonly(&prior.manifest,d.adapter.pack_codec()?)?;
    assert_eq!(old.entries.len(),2);assert!(!prior_wire.pack_etags.is_empty());
    d.remove("docs/a")?;
    d.remove("docs/b")?;
    d.write("lone/z", "z")?;
    for dropped in [2, 0] {
        assert_eq!(d.pass_and_drop(&rules)?.1, dropped);
        assert!(d.listed(&["docs/a", "docs/b"])?.is_empty());
    }
    let session=d.adapter.open_pack_session()?;
    let(current,wire)=session.observe_remote_head_readonly()?.context("committed empty Pack head absent")?;
    let manifest=session.observe_manifest_readonly(&current.manifest,d.adapter.pack_codec()?)?;
    assert!(manifest.entries.is_empty()&&manifest.packs.is_empty()&&wire.pack_etags.is_empty());
    assert_eq!(session.observe_manifest_readonly(&prior.manifest,d.adapter.pack_codec()?)?,old);
    for entry in old.entries.values(){
        let read=session.cold_read_historical_record(&prior.manifest,&prior_wire.pack_etags,&entry.identity.logical_id,d.adapter.pack_codec()?)?;
        assert_eq!(read.plaintext.len() as u64,entry.identity.plain_len);
        assert_eq!(blake3::hash(&read.plaintext).to_hex().as_str(),entry.identity.plain_digest.as_str());
    }
    Ok(())
}

#[test]
fn an_interrupted_removal_never_loses_a_file_that_comes_back() -> Result<()> {
    for (fault, committed) in [
        (PackFaultBoundary::DisconnectAfterManifest, false),
        (PackFaultBoundary::DisconnectAtHeadLostResponse, true),
        (PackFaultBoundary::DisconnectBeforeBaseline, true),
    ] {
        let dir = tempfile::tempdir()?;
        let (mut d, _) = device(dir.path())?;
        d.write("docs/c", "c1")?;
        d.write("docs/d", "d1")?;
        d.pass()?;
        let binding = pack_binding(&d.adapter.config.binding)?;
        let wanted = ["docs/c", "docs/d"].iter().map(|n| {
            let r = d.adapter.lookup_committed(n)?.context("record")?;
            Ok((derive_logical_id(&binding, n), (1, r.logical_blake3)))
        }).collect::<Result<BTreeMap<_, _>>>()?;
        let outcome = d.adapter.open_pack_session()?.drop_records(&wanted, &d.adapter.config.policy, d.adapter.pack_codec()?, fault,
            &|| Ok(()), &mut |_| bail!("the process stopped before"))?;
        assert!(matches!(outcome, Some(PackPublishOutcome::InterruptedHold { .. })), "{fault:?}");
        // Both files are back before the next pass, unchanged.
        let report = d.pass()?;
        let expected = if committed { (2, 2) } else { (0, 4) };
        assert_eq!((report.packed_files, report.already_committed_files), expected, "{fault:?}");
        assert_eq!(d.listed(&["docs/a", "docs/b", "docs/c", "docs/d"])?.len(), 4, "{fault:?}");
        d.assert_readable()?;
    }
    Ok(())
}

#[test]
fn a_file_that_reappears_during_its_removal_stays() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, _) = device(dir.path())?;
    d.write("docs/c", "c1")?;
    d.pass()?;
    d.remove("docs/c")?;
    let (route, report, missing) = pass_and_find_missing(&d.adapter, &d.root, &d.files()?, &Rules::default())?;
    assert_eq!(missing.len(), 1);
    assert!(drop_missing(&route, &report, &missing, &|| bail!("reappeared")).is_err());
    d.write("docs/c", "c1")?;
    let (report, dropped) = d.pass_and_drop(&Rules::default())?;
    assert_eq!((report.already_committed_files, dropped), (3, 0));
    assert_eq!(d.listed(&["docs/c"])?, ["docs/c"]);
    d.assert_readable()
}

const DAY: u64 = 24 * 3600;
/// Every object of the fixture carries the same upload time.
fn days_later(days: u64) -> std::time::SystemTime {
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_767_225_600 + days * DAY)
}
impl Device {
    fn prune(&self, days: u64, apply: bool) -> Result<PackPruneReport> {
        self.adapter.prune_packs(std::time::Duration::from_secs(30 * DAY), days_later(days), apply, &|| Ok(()))
    }
}
fn stored(oracle: &Mutex<Oracle>, part: &str) -> BTreeSet<String> {
    oracle.lock().unwrap().objects.keys().filter(|k| k.contains(part)).cloned().collect()
}
/// Generation 1 has four files, 2 replaces docs/a and docs/b, 3 drops gone/x and gone/y.
fn with_history(dir: &Path) -> Result<(Device, Arc<Mutex<Oracle>>)> {
    let (mut d, oracle) = device(dir)?;
    d.write("gone/x", "x")?;
    d.write("gone/y", "y")?;
    d.pass()?;
    d.write("docs/a", "a2")?;
    d.write("docs/b", "b2")?;
    d.pass()?;
    d.remove("gone/x")?;
    d.remove("gone/y")?;
    assert_eq!(d.pass_and_drop(&Rules::default())?.1, 2);
    Ok((d, oracle))
}

#[test]
fn legacy_pack_reference_request_is_held_before_any_head_or_unlist() -> Result<()> {
    use cloudsync_base::remote_recycle::{RecycleStrategy,RecycleRetention};
    use cloudsync_base::remote_history::HistoryStrategy;
    let dir=tempfile::tempdir()?;
    let (d,oracle)=with_history(dir.path())?;
    let policy=d.adapter.config.policy.clone();
    let history=policy.clone().with_history(true,Some(3),HistoryStrategy::MoveAndArchive)?;
    let cs=history.clone().with_recycle(Some(true),RecycleStrategy::MoveToOwnedTrash,RecycleRetention::default())?;
    let native=history.clone().with_recycle(Some(true),RecycleStrategy::NativeProvider,RecycleRetention::default())?;
    let off=policy.clone().with_recycle(Some(false),RecycleStrategy::MoveToOwnedTrash,RecycleRetention::default())?;
    assert!(cloudsync_formats::immutable_pack::require_legacy_pack_mutation(&cs).is_err());
    assert!(cloudsync_formats::immutable_pack::require_legacy_pack_mutation(&history).is_err());
    cloudsync_formats::immutable_pack::require_legacy_pack_mutation(&native)?;
    cloudsync_formats::immutable_pack::require_legacy_pack_mutation(&off)?;
    let before=oracle.lock().unwrap().objects.clone();
    let wanted=BTreeMap::new();
    let called=std::cell::Cell::new(false);
    let result=d.adapter.open_pack_session()?.drop_records(&wanted,&cs,d.adapter.pack_codec()?,PackFaultBoundary::None,
        &||{called.set(true);Ok(())},&mut |_|{called.set(true);Ok(())});
    assert!(result.is_err());assert!(!called.get());
    assert_eq!(oracle.lock().unwrap().objects,before);
    d.assert_readable()
}

#[test]
fn prune_reports_potential_but_unqualified_physical_deletion_holds() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, oracle) = with_history(dir.path())?;
    let packs = stored(&oracle, "/packs/");
    assert_eq!(packs.len(), 3);

    let recent = d.prune(29, false)?;
    assert_eq!((recent.kept_generations, recent.removable_packs, recent.removed_packs), (3, 0, 0));
    let plan = d.prune(31, false)?;
    assert_eq!((plan.stored_packs, plan.potential_packs, plan.superseded_generations), (3, 2, 2));
    assert_eq!((plan.removable_packs,plan.removable_bytes),(0,0));
    assert_eq!((plan.lost_files, plan.lost_versions, plan.unreadable_superseded_generations), (2, 2, 0));
    assert!(plan.potential_bytes > 0 && plan.removed_packs == 0 && plan.stopped.as_deref()==Some(cloudsync_formats::immutable_pack::PACK_GC_HOLD));
    assert_eq!(stored(&oracle, "/packs/"), packs);

    let manifests = stored(&oracle, "/generations/");
    assert!(d.prune(31, true).unwrap_err().to_string().contains(cloudsync_formats::immutable_pack::PACK_GC_HOLD));
    assert_eq!(stored(&oracle, "/packs/"), packs);
    assert!(!oracle.lock().unwrap().deletes.iter().any(|(key,_,_)|key.contains("/packs/")));
    assert_eq!(stored(&oracle, "/generations/"), manifests);
    d.assert_readable()?;
    d.assert_readable_remote()?;
    // Again, also when more generations are kept than before.
    assert!(d.prune(31, true).is_err());
    assert!(d.prune(1, true).is_err());
    for name in ["docs/a", "docs/b", "gone/x", "gone/y"] {
        d.write(name, "again")?;
    }
    assert_eq!(d.pass()?.packed_files, 4);
    d.assert_readable()
}

#[test]
fn prune_keeps_what_the_local_catalog_still_reads() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut a, oracle) = device(&dir.path().join("a"))?;
    a.pass()?;
    a.write("more/x", "x")?;
    a.write("more/y", "y")?;
    a.pass()?;
    // Another device replaced docs; this one still reads generation 1.
    let mut b = a.peer(&dir.path().join("b"))?;
    b.write("docs/a", "b-a")?;
    b.write("docs/b", "b-b")?;
    let revisions = a.adapter.with_catalog_locked(|c| c.pack_revisions.clone())?;
    b.adapter.reserve_catalog_update(0)?.commit(|c| {
        c.pack_revisions = revisions;
        Ok(())
    })?;
    b.pass()?;
    let original=a.adapter.lookup_committed("more/x")?.context("record")?;
    assert_eq!(a.prune(31, false)?.removable_packs, 0);
    assert!(a.prune(31, true).is_err());
    a.assert_readable()?;
    // HOLD is before catalog reservation/projection: retain old pointer.
    let record = a.adapter.lookup_committed("more/x")?.context("record")?;
    assert_eq!(record.layout,original.layout);
    // Another device lacking citations is not a complete ownership proof.
    assert_eq!(b.prune(31, false)?.removable_packs,0);
    assert!(b.prune(31, true).is_err());
    assert_eq!(stored(&oracle, "/packs/").len(), 3);
    assert!(!oracle.lock().unwrap().deletes.iter().any(|(key,_,_)|key.contains("/packs/")));
    b.assert_readable()
}

#[test]
fn prune_refuses_whatever_it_cannot_prove() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (d, oracle) = with_history(dir.path())?;
    let packs = stored(&oracle, "/packs/");
    let manifest = |generation: u64| {
        stored(&oracle, &format!("/generations/{generation:020}/")).into_iter().next().unwrap()
    };
    let refuse = |why: &str| -> Result<()> {
        for apply in [false, true] {
            let error = format!("{:#}", d.prune(31, apply).err().with_context(|| format!("accepted: {why}"))?);
            assert!(if apply{error.contains(cloudsync_formats::immutable_pack::PACK_GC_HOLD)}else{error.contains(why)}, "{why}: {error}");
        }
        assert!(stored(&oracle, "/packs/").len() >= packs.len() - 1);
        Ok(())
    };
    let without = |key: &str, why: &str| -> Result<()> {
        let saved = oracle.lock().unwrap().objects.remove(key).unwrap();
        refuse(why)?;
        oracle.lock().unwrap().objects.insert(key.to_owned(), saved);
        Ok(())
    };
    without(&manifest(2), "listing is incomplete")?;
    let (_, wire) = d.adapter.open_pack_session()?.observe_remote_head_readonly()?.unwrap();
    let listed = wire.pack_etags.keys().next().unwrap();
    without(packs.iter().find(|k| k.ends_with(listed)).unwrap(), "listing is incomplete")?;

    // A manifest that is kept for its age does not authenticate.
    let key = manifest(2);
    let good = oracle.lock().unwrap().objects[&key].clone();
    oracle.lock().unwrap().objects.get_mut(&key).unwrap().0[40] ^= 1;
    let error = format!("{:#}", d.prune(10, false).err().context("accepted a damaged manifest")?);
    assert!(error.contains("cannot be verified"), "{error}");
    // Superseded for long, it only makes the counts incomplete.
    assert_eq!(d.prune(31, false)?.unreadable_superseded_generations, 1);
    let error = format!("{:#}", d.prune(31, true).err().context("removed without knowing what is lost")?);
    assert!(error.contains(cloudsync_formats::immutable_pack::PACK_GC_HOLD), "{error}");
    oracle.lock().unwrap().objects.insert(key, good);

    // The destination is no longer exclusive, or an object changed after the listing.
    let keep = std::time::Duration::from_secs(30 * DAY);
    let error = d.adapter.prune_packs(keep, days_later(31), true, &|| bail!("lock lost")).unwrap_err();
    assert!(error.to_string().contains(cloudsync_formats::immutable_pack::PACK_GC_HOLD));
    let called=std::cell::Cell::new(false);
    let error = d.adapter.prune_packs(keep, days_later(31), true, &|| {called.set(true);bail!("changed object")}).unwrap_err();
    assert!(error.to_string().contains(cloudsync_formats::immutable_pack::PACK_GC_HOLD));
    assert!(!called.get(),"unqualified GC must stop before mutation callback");
    assert_eq!(stored(&oracle, "/packs/"), packs);

    d.write("docs/a", "a3")?;
    d.write("docs/b", "b3")?;
    d.interrupt(&["docs/a", "docs/b"], PackFaultBoundary::DisconnectAfterManifest)?;
    refuse("unresolved")
}

#[test]
fn prune_unqualified_versioned_objects_never_dispatches_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (d, oracle) = with_history(dir.path())?;
    let packs = stored(&oracle, "/packs/");
    for seen in ["seen","null"]{
        let mut state=oracle.lock().unwrap();
        for key in &packs{state.versions.insert(key.clone(),vec!["older".into(),seen.into()]);}
        state.deletes.clear();state.replace_pack_after_head=true;
        drop(state);
        assert!(d.prune(31,true).unwrap_err().to_string().contains(cloudsync_formats::immutable_pack::PACK_GC_HOLD));
        let mut state=oracle.lock().unwrap();
        assert!(state.deletes.is_empty());
        for key in &packs{assert_eq!(state.versions[key],["older",seen]);assert!(state.objects.contains_key(key));}
        assert!(state.replace_pack_after_head,"HOLD must precede remote head/read/dispatch");
        state.replace_pack_after_head=false;
    }
    d.assert_readable()
}

#[test]
fn prune_unqualified_conditional_delete_capability_never_dispatches() -> Result<()> {
    let dir=tempfile::tempdir()?;
    let (d,oracle)=with_history(dir.path())?;
    oracle.lock().unwrap().ignores_if_match=true;
    oracle.lock().unwrap().deletes.clear();
    let saved=oracle.lock().unwrap().objects.clone();
    let called=std::cell::Cell::new(false);
    let error=d.adapter.prune_packs(std::time::Duration::from_secs(30*DAY),days_later(31),true,&||{called.set(true);bail!("must not dispatch")}).unwrap_err();
    assert!(error.to_string().contains(cloudsync_formats::immutable_pack::PACK_GC_HOLD));
    assert!(!called.get());
    assert!(!oracle.lock().unwrap().deletes.iter().any(|(key,_,_)|key.contains("/packs/")));
    assert_eq!(oracle.lock().unwrap().objects,saved);
    d.assert_readable()
}

#[test]
fn a_removal_needs_a_time_that_the_storage_confirms() -> Result<()> {
    use std::time::Duration;
    let storage = days_later(0);
    let minutes = |n: u64| Duration::from_secs(n * 60);
    assert_eq!(confirmed_time(storage + minutes(59), Ok(storage))?, storage);
    assert_eq!(confirmed_time(storage - minutes(59), Ok(storage))?, storage - minutes(59));
    assert!(confirmed_time(storage + minutes(61), Ok(storage)).is_err());
    assert!(confirmed_time(storage - minutes(61), Ok(storage)).is_err());

    let dir = tempfile::tempdir()?;
    let (d, oracle) = device(dir.path())?;
    let lock = d.adapter.store.lock(".cloudsync-direct/write.lock")?;
    let error = confirmed_time(storage, lock.stored_at()).err().context("accepted without a storage time")?;
    assert!(error.to_string().contains("nothing was removed"));
    oracle.lock().unwrap().last_modified = Some("Thu, 01 Jan 2026 00:00:00 GMT".into());
    assert_eq!(lock.stored_at()?, storage);
    lock.release()
}

fn fail_put(oracle: &Mutex<Oracle>, key: &'static str, status: u16, stored: bool) {
    oracle.lock().unwrap().fail_put = Some(FailedPut { key, status, stored });
}

#[test]
fn a_refused_head_request_is_tried_again_by_the_next_pass() -> Result<()> {
    for status in [400, 403, 404, 409, 412, 429] {
        let dir = tempfile::tempdir()?;
        let (mut d, oracle) = device(dir.path())?;
        for round in ["first", "second"] {
            fail_put(&oracle, "/head", status, false);
            assert!(d.pass().is_err(), "{status} {round}");
            assert!(oracle.lock().unwrap().fail_put.is_none(), "{status} {round} not hit");
            assert_eq!(d.pass().with_context(|| format!("{status} {round}"))?.packed_files, 2);
            d.assert_readable()?;
            d.write("docs/a", "a2")?;
            d.write("docs/b", "b2")?;
        }
    }
    Ok(())
}

#[test]
fn an_unknown_head_result_pauses_uploads_and_says_why() -> Result<()> {
    for status in [408, 500, 503] {
        let dir = tempfile::tempdir()?;
        let (mut d, oracle) = device(dir.path())?;
        d.pass()?;
        d.write("docs/a", "a2")?;
        d.write("docs/b", "b2")?;
        // A refused attempt leaves its manifest under the same generation.
        fail_put(&oracle, "/head", 403, false);
        assert!(d.pass().is_err());
        fail_put(&oracle, "/head", status, false);
        let first = format!("{:#}", d.pass().unwrap_err());
        let puts = oracle.lock().unwrap().pack_puts;
        let later = format!("{:#}", d.pass().unwrap_err());
        let shown = d.adapter.inspect_unresolved_hold()?.context("hold is not shown")?;
        for text in [&first, &later, &shown] {
            assert!(text.contains("uploads to this destination are paused") && text.contains(&format!("HTTP {status}")), "{text}");
        }
        assert_eq!(oracle.lock().unwrap().pack_puts, puts, "{status} was sent again");

        // The storage did carry it out, only the answer was wrong.
        let dir = tempfile::tempdir()?;
        let (mut d, oracle) = device(dir.path())?;
        fail_put(&oracle, "/head", status, true);
        assert!(d.pass().is_err());
        let puts = oracle.lock().unwrap().pack_puts;
        let report = d.pass()?;
        assert_eq!((report.packed_files, report.already_committed_files), (0, 2), "{status}");
        assert_eq!(oracle.lock().unwrap().pack_puts, puts);
        d.assert_readable()?;
    }
    Ok(())
}

#[test]
fn a_request_without_a_connection_was_not_sent() -> Result<()> {
    use crate::remote_store::{direct_s3_pack_split::{s3_conditional_put_once, PutNotApplied}, s3_data_pack_scope::Condition};
    crate::remote_store::initialize_tls();
    let port = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let runtime = Arc::new(tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build()?);
    let Store::Remote { op, runtime, .. } = storage(&format!("http://127.0.0.1:{port}"), runtime)? else { bail!("not remote") };
    let error = s3_conditional_put_once(&op, cloudsync_base::storage_config::ConnectionSecurity::default(), &runtime, "data-pack/x", b"x", &Condition::IfNoneMatchStar).unwrap_err();
    assert!(error.is::<PutNotApplied>() && format!("{error:#}").contains("no connection to the storage"), "{error:#}");

    // A server that closes the connection may have read the request first.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        std::io::Read::read(&mut stream, &mut [0; 4096]).unwrap();
    });
    let Store::Remote { op, runtime, .. } = storage(&format!("http://127.0.0.1:{port}"), runtime)? else { bail!("not remote") };
    let error = s3_conditional_put_once(&op, cloudsync_base::storage_config::ConnectionSecurity::default(), &runtime, "data-pack/x", b"x", &Condition::IfNoneMatchStar).unwrap_err();
    assert!(!error.is::<PutNotApplied>(), "{error:#}");
    server.join().unwrap();
    Ok(())
}

#[cfg(windows)]
#[test]
fn a_failed_large_file_does_not_hold_the_others() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (d, oracle) = device(dir.path())?;
    let mut d = splitting(d)?;
    fs::create_dir_all(d.root.join("big"))?;
    let mut seed = 0u8;
    let mut change = |d: &Device| -> Result<()> {
        seed += 1;
        for name in ["x", "y"] {
            let mut data = vec![0; 9 << 20];
            blake3::Hasher::new().update(&[seed]).update(name.as_bytes()).finalize_xof().fill(&mut data);
            fs::write(d.root.join("big").join(name), &data)?;
        }
        d.write("docs/a", &format!("a{seed}"))?;
        d.write("docs/b", &format!("b{seed}"))
    };
    let committed = |d: &Device| -> Result<u64> {
        Ok(d.adapter.lookup_committed("docs/a")?.context("docs/a")?.logical_bytes)
    };
    // The head request was never sent, or was refused.
    for (round, (key, status)) in [("/data-split/", 503), ("/generations/", 503), ("/generations/", 403), ("/head", 403)].into_iter().enumerate() {
        change(&d)?;
        fail_put(&oracle, key, status, false);
        let error = format!("{:#}", d.pass().unwrap_err());
        assert!(error.contains("tried again by the next sync"), "{key} {status}: {error}");
        assert!(oracle.lock().unwrap().fail_put.is_none(), "{key} {status} not hit");
        committed(&d)?;
        let report = d.pass().with_context(|| format!("{key} {status}"))?;
        assert_eq!((report.split_files, report.packed_files, report.already_committed_files), (2, 0, 2), "{key} {status}");
        for name in ["big/x", "big/y"] {
            let out = dir.path().join(format!("{}-{round}", name.replace('/', "-")));
            d.adapter.cold_read_committed(&d.adapter.lookup_committed(name)?.unwrap(), &out)?;
            assert!(fs::read(&out)? == fs::read(d.root.join(name))?, "{name}");
        }
    }
    // Unknown: nothing more is sent, and the reason is shown.
    change(&d)?;
    fail_put(&oracle, "/head", 503, false);
    assert!(format!("{:#}", d.pass().unwrap_err()).contains("paused"));
    let error = format!("{:#}", d.pass().unwrap_err());
    assert!(error.contains("paused") && error.contains("HTTP 503"), "{error}");
    Ok(())
}

/// Older versions wrote no marker before the split head request, so their
/// journals cannot prove that it was never sent.
#[cfg(windows)]
#[test]
fn a_split_journal_of_an_older_version_stays_held() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (d, oracle) = device(dir.path())?;
    let d = splitting(d)?;
    fs::create_dir_all(d.root.join("big"))?;
    fs::write(d.root.join("big/x"), vec![7; 9 << 20])?;
    let journal = d.adapter.split_state_dir().join("s3-data-split-journal");
    let saved = dir.path().join("intent");
    let source = journal.join("active-split-intent.json");
    let (from, to) = (source.clone(), saved.clone());
    // Keep the journal as it is right before the envelope request.
    oracle.lock().unwrap().on_manifest_put = Some(Box::new(move || { fs::copy(&from, &to).unwrap(); }));
    d.adapter.open_split_session()?.resolve_interrupted()?;
    let mut d = d;
    d.pass()?;
    let mut intent: serde_json::Value = serde_json::from_slice(&fs::read(&saved)?)?;
    let generation = intent["generation"].as_u64().unwrap();
    intent["generation"] = (generation + 1).into();
    assert_eq!(intent.as_object_mut().unwrap().remove("marks_head_request"), Some(true.into()));
    fs::write(&source, serde_json::to_vec(&intent)?)?;
    fs::write(journal.join("active-split-parts-receipt.json"), serde_json::to_vec(&intent["members"])?)?;
    let error = format!("{:#}", d.pass().unwrap_err());
    assert!(error.contains("paused"), "{error}");
    assert!(source.exists());
    Ok(())
}

/// Turns the current generation into one that keeps references, as the physical
/// publisher writes it: same packs, every listed file as a live reference.
fn with_references(d: &Device, oracle: &Mutex<Oracle>) -> Result<()> {
    use cloudsync_formats::immutable_pack::reference_lifecycle::{MemberReference, PackReferenceCatalog, ReferenceClass, ReferenceManifest};
    let (session, codec) = (d.adapter.open_pack_session()?, d.adapter.pack_codec()?);
    let (head, mut wire) = session.observe_remote_head_readonly()?.context("head")?;
    let manifest = session.observe_manifest_readonly(&head.manifest, codec)?;
    let binding = pack_binding(&d.adapter.config.binding)?;
    let refs = d.files()?.into_iter().map(|relative| {
        let member = manifest.entries[&format!("data:{}", derive_logical_id(&binding, &relative))].clone();
        MemberReference { relative, member, class: ReferenceClass::Live }
    }).collect::<Vec<_>>();
    let claimed = refs.iter().map(|r| r.member.identity.logical_id.clone()).collect();
    let catalog = PackReferenceCatalog::from_complete_observation(binding, 1, manifest.generation, refs, claimed, &manifest.packs, true)?;
    let sealed = codec.seal_reference_manifest(&ReferenceManifest::new(manifest, catalog)?)?;
    let digest = hash_b3(&sealed);
    let mut s = oracle.lock().unwrap();
    let head_key = s.objects.keys().find(|k| k.contains("/data-pack/") && k.ends_with("/head")).context("head")?.clone();
    let folder = format!("{}/generations/{:020}", head_key.trim_end_matches("/head"), wire.generation);
    assert!(s.objects.remove(&format!("{folder}/{}", head.manifest.digest)).is_some());
    let bytes = sealed.len() as u64;
    let etag = format!("\"{digest}\"");
    s.objects.insert(format!("{folder}/{digest}"), (sealed, etag.clone()));
    wire.manifest = crate::remote_store::s3_data_pack_scope::HistoricalSeal { generation: wire.generation, digest, bytes, etag };
    wire.reference_schema = Some(2);
    let bytes = wire.bounded_bytes()?;
    let etag = format!("\"{}\"", hash_b3(&bytes));
    s.objects.insert(head_key, (bytes, etag));
    Ok(())
}

/// Moves a file to CloudSync's own recycle bin with the real publisher.
fn recycle(d: &Device, name: &str) -> Result<(String, String)> {
    let id = derive_logical_id(&pack_binding(&d.adapter.config.binding)?, name);
    let (history, status) = owned_recycle();
    let mut group = None;
    let content = hash_b3(&fs::read(d.root.join(name))?);
    let done = d.adapter.open_pack_session()?.publish_reference_current_owned_recycle(&history, &status, &id, 1, name, &content,
        &hash_b3(b"row"), d.adapter.pack_codec()?, PackFaultBoundary::None, &|| Ok(()), &mut |action, _| {
            group = action.owned_group_id().map(str::to_owned);
            Ok(())
        })?;
    assert!(matches!(done, PackPublishOutcome::Committed(_)), "{done:?}");
    Ok((id, group.context("no recycle group")?))
}

fn owned_recycle() -> (cloudsync_base::remote_history::HistoryStatus, cloudsync_base::remote_recycle::RecycleStatus) {
    use cloudsync_base::remote_history::{HistoryAvailability, HistoryStatus, HistoryStrategy, MoveEvidence, ProviderHistory};
    use cloudsync_base::remote_recycle::*;
    let scope = [1; 32];
    (HistoryStatus { native_history: ProviderHistory::Unsupported, native_move: MoveEvidence::Qualified, availability: HistoryAvailability::Optional,
        requested: true, enabled: true, max_versions: Some(3), history_strategy: HistoryStrategy::MoveAndArchive,
        native_duplicate_confirmation_required: false },
     recycle_status_for_strategy(false, scope,
        RecycleAdvertisement { native_presence: NativeRecyclePresence::Absent, operations: RecycleOperations::all(RecycleOpEvidence::Unsupported) }, None,
        Some(ScopedOwnedRecycleCapabilities { scope, operations: RecycleOperations::all(RecycleOpEvidence::Qualified) }),
        RecycleStrategy::MoveToOwnedTrash, Some(true), RecycleViewOrigin::Unavailable))
}

/// Everything in the pack namespace, without the probes of a qualification.
fn pack_objects(oracle: &Mutex<Oracle>) -> BTreeMap<String, (Vec<u8>, String)> {
    oracle.lock().unwrap().objects.iter().filter(|(k, _)| k.contains("/data-pack/")).map(|(k, v)| (k.clone(), v.clone())).collect()
}

#[test]
fn a_recycled_file_outlives_every_prune_and_can_be_restored() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, oracle) = device(dir.path())?;
    d.write("gone/x", "recycled")?;
    d.write("gone/y", "its neighbour")?;
    d.pass()?;
    with_references(&d, &oracle)?;
    let (x, group) = recycle(&d, "gone/x")?;
    let (y, _) = recycle(&d, "gone/y")?;
    // No current file is in that pack any more: only the recycle bin needs it.
    let (_, now) = d.adapter.open_pack_session()?.observe_reference_head_readonly(d.adapter.pack_codec()?)?;
    let (trashed, _) = now.catalog().select(&x, 1, &now.manifest().packs)?;
    assert!(now.manifest().entries.values().all(|e| e.pack_id != trashed.member.pack_id));
    assert_eq!(now.catalog().select(&y, 1, &now.manifest().packs)?.0.member.pack_id, trashed.member.pack_id);

    let before = pack_objects(&oracle);
    for days in [1, 31, 36500] {
        let error = format!("{:#}", d.prune(days, true).err().context("prune ran")?);
        assert!(error.contains(cloudsync_formats::immutable_pack::PACK_GC_HOLD), "{error}");
        // Also without that stop: the report does not guess about references.
        let error = format!("{:#}", d.prune(days, false).err().context("prune judged references")?);
        assert!(error.contains("history or a recycle bin"), "{error}");
    }
    assert!(pack_objects(&oracle) == before);
    assert!(!oracle.lock().unwrap().deletes.iter().any(|(key, _, _)| key.contains("/data-pack/")));

    use cloudsync_base::remote_history::GroupRestoreChoice;
    let session = d.adapter.open_pack_session()?;
    let done = session.publish_reference_group_restore(&owned_recycle().1, &x, 1, "gone/x", &hash_b3(b"recycled"), &group,
        GroupRestoreChoice::Original, &hash_b3(b"absent"), d.adapter.pack_codec()?, PackFaultBoundary::None, &|| Ok(()), &mut |_, _| Ok(()))?;
    assert!(matches!(done, PackPublishOutcome::Committed(_)), "{done:?}");
    assert_eq!(session.cold_read_reference_current_record(&x, d.adapter.pack_codec()?)?.plaintext, b"recycled");
    Ok(())
}

/// None of the older writers may replace a generation that keeps references by
/// one that lists only the current files.
#[test]
fn older_writers_never_touch_a_generation_with_references() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, oracle) = device(dir.path())?;
    oracle.lock().unwrap().long_tags = true;
    // Eleven full generations: only the last one leaves so many packs listed that
    // the next upload would merge and unlist some.
    fill(&mut d, 0..87)?;
    d.pass()?;
    let (head, _) = d.adapter.open_pack_session()?.observe_remote_head_readonly()?.context("head")?;
    assert!(head.pointer_bytes > 44 * 1024, "{}", head.pointer_bytes);
    // An upload of this device that stopped before its head request.
    d.write("docs/a", "a2")?;
    d.write("docs/b", "b2")?;
    d.interrupt(&["docs/a", "docs/b"], PackFaultBoundary::DisconnectAtHeadBeforeSend)?;
    d.write("docs/a", "a1")?;
    d.write("docs/b", "b1")?;
    let intent = d.adapter.pack_state_dir().join("s3-data-pack-journal");
    let parked = dir.path().join("parked");
    fs::rename(&intent, &parked)?;
    with_references(&d, &oracle)?;
    recycle(&d, "d000/a")?;
    let before = pack_objects(&oracle);
    let catalog = fs::read(d.adapter.catalog_path())?;

    // Recovery: the head moved on, but nothing of it can be adopted here.
    let own = dir.path().join("own");
    fs::rename(&intent, &own)?;
    fs::rename(&parked, &intent)?;
    assert!(reopen(&d.adapter)?.recover_interrupted().is_err());
    assert!(intent.join("active-intent.json").exists(), "the unresolved upload was forgotten");
    fs::remove_dir_all(&intent)?;
    fs::rename(&own, &intent)?;
    // Removal of deleted files.
    let (id, content) = (derive_logical_id(&pack_binding(&d.adapter.config.binding)?, "docs/a"), hash_b3(b"a1"));
    let mut settled = false;
    assert!(d.adapter.open_pack_session()?.drop_records(&BTreeMap::from([(id, (1, content))]), &d.adapter.config.policy,
        d.adapter.pack_codec()?, PackFaultBoundary::None, &|| Ok(()), &mut |_| { settled = true; Ok(()) }).is_err());
    assert!(!settled);
    // Upload, with the merge of small packs and the trimming of the list.
    d.write("docs/a", "a3")?;
    d.write("docs/b", "b3")?;
    let error = format!("{:#}", d.pass().err().context("uploaded over references")?);
    assert!(error.contains("reference Pack"), "{error}");

    assert!(pack_objects(&oracle) == before);
    assert!(fs::read(d.adapter.catalog_path())? == catalog);
    Ok(())
}
