//! Interrupted publications and long histories of the Direct S3 pack store.
use super::*;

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
            8 * 1024 * 1024, &self.adapter.build_pack_codec()?, fault)
    }
    /// Every record of the current remote generation decodes.
    fn assert_readable_remote(&self) -> Result<()> {
        let session = self.adapter.open_pack_session()?;
        let codec = self.adapter.build_pack_codec()?;
        let (head, _) = session.observe_remote_head_readonly()?.unwrap();
        let ids: Vec<String> = session.observe_manifest_readonly(&head.manifest, &codec)?
            .entries.values().map(|e| e.identity.logical_id.clone()).collect();
        for id in ids.iter().step_by(50) {
            session.cold_read_current_record(id, &codec)?;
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
    assert_eq!(session.observe_manifest_readonly(&head.manifest, &a.adapter.build_pack_codec()?)?.entries.len(), 4);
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
    assert!(!active_journal_files_present(&d.adapter.state_root).is_empty(), "a failed read must keep the journal");
    oracle.lock().unwrap().fail_manifest_after_ranges = false;
    // The revisions are durable, the journal is not yet cleared: crash here.
    let session = d.adapter.open_pack_session()?;
    assert!(session.resolve_interrupted(&d.adapter.build_pack_codec()?, |_| bail!("crash")).is_err());
    assert!(!active_journal_files_present(&d.adapter.state_root).is_empty());
    assert_eq!(d.pass()?.already_committed_files, 2);
    d.assert_readable()
}

#[test]
fn endless_updates_keep_one_listed_pack_and_all_history() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (adapter, oracle) = fixture(dir.path())?;
    // The longest ETags filled the 64 KiB head after about 110 updates.
    oracle.lock().unwrap().long_tags = true;
    let session = adapter.open_pack_session()?;
    let codec = adapter.build_pack_codec()?;
    let mut first = None;
    for rev in 1..=130 {
        let PackPublishOutcome::Committed(receipt) = session.publish_directory_batch(&pair(rev), Format::Raw,
            false, None, 8 * 1024 * 1024, &codec, PackFaultBoundary::None)? else { panic!("held at {rev}") };
        first.get_or_insert(receipt);
    }
    let (head, wire) = session.observe_remote_head_readonly()?.unwrap();
    assert_eq!((head.manifest.generation, wire.pack_etags.len()), (130, 1));
    let first = first.unwrap();
    for item in pair(1) {
        let old = session.cold_read_historical_record(&first.head.manifest, &first.pack_etags, &item.logical_id, &codec)?;
        assert_eq!(old.plaintext, item.bytes);
    }
    assert_eq!(oracle.lock().unwrap().objects.keys().filter(|k| k.contains("/packs/")).count(), 130);
    Ok(())
}

#[cfg(windows)]
#[test]
fn interrupted_large_files_continue_after_a_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (mut d, _) = device(dir.path())?;
    let mut adapter = reopen(&d.adapter)?;
    adapter.config.split = LargeFileSplitPolicyV2::new(adapter.config.binding.clone(), 1, SplitSettingV2::Configured {
        format: SplitFormatV2::RcloneSimpleJson, threshold_bytes: 5 << 20, part_bytes: 4 << 20,
    }, vec![])?;
    adapter.config.expected_split_revision = adapter.config.split.revision();
    d.adapter = Arc::new(adapter);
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
        if fault == SplitFaultBoundary::DisconnectAfterManifest {
            // The head request may have been sent: only the head can prove it.
            assert!(d.pass().unwrap_err().to_string().contains("HeldAtManifest"));
            fs::remove_dir_all(d.adapter.split_state_dir().join("s3-data-split-journal"))?;
            continue;
        }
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
    // one small pack to each of 12 directories, 240 in all.
    oracle.lock().unwrap().long_tags = true;
    let (mut most, mut merged, mut before) = (0, 0, 0);
    for round in 0..20 {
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
    let codec = d.adapter.build_pack_codec()?;
    let binding = pack_binding(&d.adapter.config.binding)?;
    for name in d.files()?.iter().step_by(37) {
        let now = session.cold_read_current_record(&derive_logical_id(&binding, name), &codec)?;
        assert_eq!(now.plaintext, fs::read(d.root.join(name))?, "{name}");
    }
    assert!(oracle.lock().unwrap().objects.keys().filter(|k| k.contains("/packs/")).count() > 240, "a pack was deleted");
    Ok(())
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
        let manifest = session.observe_manifest_readonly(&head.manifest, &self.adapter.build_pack_codec()?)?;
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

    // The head format always lists a pack.
    let dir = tempfile::tempdir()?;
    let (mut d, _) = device(dir.path())?;
    d.pass()?;
    d.remove("docs/a")?;
    d.remove("docs/b")?;
    d.write("lone/z", "z")?;
    for dropped in [1, 0] {
        assert_eq!(d.pass_and_drop(&rules)?.1, dropped);
        assert_eq!(d.listed(&["docs/a", "docs/b"])?.len(), 1);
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
        let outcome = d.adapter.open_pack_session()?.drop_records(&wanted, &d.adapter.build_pack_codec()?, fault,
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
