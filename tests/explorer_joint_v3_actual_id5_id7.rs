#![cfg(windows)]

use anyhow::{Context, Result, ensure};
use cloudsync::cloud;
use cloudsync::explorer_joint_v3_publisher::{
    ID1_INCLUDED_RESOURCE, ID3_CRYPT_RESOURCE, ID4_COMPRESS_RESOURCE, ID5_PACK_RESOURCE,
    ID6_PREVIEW_RESOURCE, ID7_SPLIT_RESOURCE, JointV3ConfiguredPolicy, JointV3LayoutMode,
    JointV3RootOwner, JointV3SyncHealth, create_private_dir, observe_joint_v3_registration,
    owned_root_joint_v3, read_joint_v3_custom_states_strict,
};
use cloudsync::immutable_pack::Format;
use cloudsync::local_managed_repository::{
    managed_packed_data_put_first, managed_packed_data_put_folder_batch, managed_streaming_v4_init,
    managed_streaming_v4_put_first, managed_streaming_v4_sync_next,
};
use std::fs;
use std::io::{BufRead, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

fn ensure_explorer_test_env() -> bool {
    if std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref() != Ok("1")
        || std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref() != Ok("1")
    {
        return false;
    }
    if std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").is_none() {
        if let Some(home) = std::env::var_os("USERPROFILE") {
            let home = PathBuf::from(home);
            for cand in [
                home.join(r"cp7dd4-o-32dc0c1a9dc640ed\b\installer-stage\CloudSyncDesktop.exe"),
                home.join(r"attn-d9e7a3fcda30\gui\CloudSyncDesktop.exe"),
            ] {
                if cand.is_file() {
                    std::env::set_var("CLOUDSYNC_DESKTOP_ICON_EXE", &cand);
                    break;
                }
            }
        }
    }
    std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").is_some()
}

fn create_private_ntfs_dir(path: &Path) -> Result<()> {
    create_private_dir(path)
}

fn uncompressible_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let b = x.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    out
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

#[test]
fn joint_v3_refuses_appdata_nonempty_and_never_upgrades_existing_v2_root() -> Result<()> {
    if !ensure_explorer_test_env() {
        return Ok(());
    }
    let mut temp = cloud::sync_root_tempdir("p2-v3-boundaries-")?;
    temp.disable_cleanup(true);
    let base = temp.path().canonicalize()?;

    // 1. Existing V2 root (6 definitions) must NOT auto-upgrade or be accepted by V3 register/open.
    let v2_root = base.join("v2-root");
    create_private_ntfs_dir(&v2_root)?;
    let v2_root = v2_root.canonicalize()?;
    let mut v2_provider = cloud::Provider::start_with_options(
        &v2_root,
        "http://127.0.0.1:9".into(),
        "v2-isolation-token".into(),
        true,
        true,
    )?;
    assert!(cloud::owned_root(&v2_root)?);
    assert!(cloud::shell_joint_schema_qualified(&v2_root)?);
    assert!(observe_joint_v3_registration(&v2_root)?.is_none());
    assert!(!owned_root_joint_v3(&v2_root, None, 0, 0)?);

    let v3_state_for_v2 = base.join("v3-state-on-v2");
    create_private_ntfs_dir(&v3_state_for_v2)?;
    assert!(
        JointV3RootOwner::register_fresh_root(&v3_state_for_v2, &v2_root).is_err(),
        "V3 registration must refuse an existing V2 root without upgrading it"
    );
    // Verify V2 root remains 100% intact with 6 definitions.
    let v2_query = cloud::shell_query_sync_root(&v2_root)?;
    assert_eq!(v2_query.by_id_property_ids, vec![1, 2, 3, 4, 5, 6]);
    assert!(cloud::shell_joint_schema_qualified(&v2_root)?);
    v2_provider.disconnect()?;
    drop(v2_provider);
    cloud::unregister(&v2_root)?;
    assert!(!cloud::owned_root(&v2_root)?);
    assert!(!cloud::explorer_registered(&v2_root)?);

    // 2. Non-empty directory must be refused before V3 registration.
    let nonempty_root = base.join("nonempty-v3");
    create_private_ntfs_dir(&nonempty_root)?;
    fs::write(nonempty_root.join("preexisting.bin"), b"preexisting")?;
    let nonempty_state = base.join("nonempty-v3-state");
    create_private_ntfs_dir(&nonempty_state)?;
    assert!(JointV3RootOwner::register_fresh_root(&nonempty_state, &nonempty_root).is_err());
    assert!(!cloud::explorer_registered(&nonempty_root)?);
    assert!(observe_joint_v3_registration(&nonempty_root)?.is_none());

    // 3. AppData descendant must be refused before V3 registration without ghost SyncRootManager key.
    if let Some(local_appdata) = std::env::var_os("LOCALAPPDATA") {
        let appdata_temp = PathBuf::from(local_appdata).join("Temp");
        if appdata_temp.is_dir() {
            let appdata_holder =
                tempfile::Builder::new().prefix("p2-v3-appdata-").tempdir_in(&appdata_temp)?;
            let appdata_base = appdata_holder.path().canonicalize()?;
            let appdata_root = appdata_base.join("v3-appdata-root");
            create_private_ntfs_dir(&appdata_root)?;
            let appdata_state = base.join("appdata-v3-state");
            create_private_ntfs_dir(&appdata_state)?;
            assert!(JointV3RootOwner::register_fresh_root(&appdata_state, &appdata_root).is_err());
            assert!(!cloud::explorer_registered(&appdata_root)?);
            assert!(observe_joint_v3_registration(&appdata_root)?.is_none());
        }
    }

    temp.disable_cleanup(false);
    Ok(())
}

#[test]
fn joint_v3_actual_marker2_id5_marker4_id7_negatives_and_clean_retirement() -> Result<()> {
    if !ensure_explorer_test_env() {
        return Ok(());
    }
    let mut temp = cloud::sync_root_tempdir("p2-v3-e2e-")?;
    temp.disable_cleanup(true);
    let base = temp.path().canonicalize()?;
    for anc in base.ancestors() {
        let attrs = fs::symlink_metadata(anc)?.file_attributes();
        ensure!(
            attrs & 0x400 == 0,
            "sync_root_tempdir ancestor {} unexpectedly has reparse attribute",
            anc.display()
        );
    }

    let v3_owner_state = base.join("v3-owner-state");
    let v3_root = base.join("v3-sync-root");
    create_private_ntfs_dir(&v3_owner_state)?;
    create_private_ntfs_dir(&v3_root)?;

    // 1. Register fresh 7-definition Joint V3 SyncRoot and connect Cloud Filter.
    let mut owner = JointV3RootOwner::register_fresh_root(&v3_owner_state, &v3_root)?;
    let gen1 = owner.registration_generation();
    owner.connect_cf()?;
    assert!(owner.is_cf_connected());

    let query = cloud::shell_query_sync_root(&v3_root)?;
    assert!(query.registry_present && query.by_id_found && query.by_folder_found);
    assert_eq!(query.by_id_property_ids, vec![1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(query.by_folder_property_ids, vec![1, 2, 3, 4, 5, 6, 7]);

    // 2. Create disjoint private workspace alongside v3_root with all resident test files.
    //    (Registered CF SyncRoots hold reparse tag 0x9000101A on v3_root itself, while
    //    RootLease::open(workspace) requires ordinary non-reparse ancestors.)
    let workspace = base.join("workspace");
    create_private_ntfs_dir(&workspace)?;

    let bytes_pack_a = vec![0x41u8; 8192];
    let bytes_pack_b = vec![0x42u8; 6144];
    let bytes_split_large = uncompressible_bytes(9 * 1024 * 1024 + 19, 0xCAFE_BABE_2026_1228);
    let bytes_single_compressed = vec![0x5Au8; 5 * 1024 * 1024]; // 5 MiB compresses way below 4 MiB wire threshold!
    let bytes_policy_unpacked = vec![0x33u8; 4096];

    let f_pack_a = workspace.join("01-pack-member-a.bin");
    let f_pack_b = workspace.join("02-pack-member-b.bin");
    let f_split = workspace.join("03-split-multichunk.bin");
    let f_single = workspace.join("04-single-below-wire.bin");
    let f_unpacked = workspace.join("05-policy-only-unpacked.bin");

    let d_pack_a = v3_root.join("01-pack-member-a.bin");
    let d_pack_b = v3_root.join("02-pack-member-b.bin");
    let d_split = v3_root.join("03-split-multichunk.bin");
    let d_single = v3_root.join("04-single-below-wire.bin");
    let d_unpacked = v3_root.join("05-policy-only-unpacked.bin");

    fs::write(&f_pack_a, &bytes_pack_a)?;
    fs::write(&f_pack_b, &bytes_pack_b)?;
    fs::write(&f_split, &bytes_split_large)?;
    fs::write(&f_single, &bytes_single_compressed)?;
    fs::write(&f_unpacked, &bytes_policy_unpacked)?;
    fs::write(&d_unpacked, &bytes_policy_unpacked)?;

    let policy_all_configured = JointV3ConfiguredPolicy {
        included: true,
        sync_health: JointV3SyncHealth::Healthy,
        crypt_configured: true,
        compress_configured: true,
        pack_configured: true, // Configured true, yet MUST NOT emit ID5 without marker2 proof!
        preview_configured: true,
    };

    // 3. Negative Case A: Configured pack:true on unpacked singleton MUST NOT publish ID5 or ID7.
    //    Display projection omits Included ID1 (202) while retaining logical ID1 scope.
    let unpacked_receipt =
        owner.publish_configured_policy_only(&d_unpacked, &policy_all_configured, None)?;
    assert!(!unpacked_receipt.id5_published);
    assert!(!unpacked_receipt.id7_published);
    assert!(!unpacked_receipt.confirmed_empty_display);
    assert_eq!(
        unpacked_receipt.logical_resources,
        vec![
            ID1_INCLUDED_RESOURCE,
            ID3_CRYPT_RESOURCE,
            ID4_COMPRESS_RESOURCE,
            ID6_PREVIEW_RESOURCE
        ]
    );
    assert_eq!(
        unpacked_receipt.published_resources,
        vec![
            ID3_CRYPT_RESOURCE,
            ID4_COMPRESS_RESOURCE,
            ID6_PREVIEW_RESOURCE
        ]
    );
    let unpacked_states = read_joint_v3_custom_states_strict(&v3_root, &d_unpacked)?;
    assert_eq!(
        unpacked_states.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![3, 4, 6]
    );

    // 4. Positive Case 1: Real 2-file marker2 DataPack -> publishes ID5 (-243) on both files.
    let master = "p2-v3-actual-master-secret-20261228";
    let repos_parent = base.join("repos-parent");
    create_private_ntfs_dir(&repos_parent)?;
    let pack_state = base.join("pack-state");
    create_private_ntfs_dir(&pack_state)?;
    let pack_repo = repos_parent.join("pack-repo");

    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    let pack_commit = managed_packed_data_put_first(
        &pack_state,
        &workspace,
        &pack_repo,
        vec![
            "01-pack-member-a.bin".into(),
            "02-pack-member-b.bin".into(),
        ],
        Format::Gzip,
        true,
        true,
    )?;
    assert_eq!(pack_commit["status"], "committed_baseline_observed");

    // Unselected file in same workspace must still be rejected by packed proof!
    assert!(
        owner
            .publish_manual_packed_state(
                &pack_state,
                &workspace,
                "05-policy-only-unpacked.bin",
                master,
                &policy_all_configured,
                None
            )
            .is_err()
    );
    // Cancelled request must never publish!
    assert!(
        owner
            .publish_manual_packed_state(
                &pack_state,
                &workspace,
                "01-pack-member-a.bin",
                master,
                &policy_all_configured,
                Some(&|| true)
            )
            .is_err()
    );

    let pack_a_receipt = owner.publish_manual_packed_state(
        &pack_state,
        &workspace,
        "01-pack-member-a.bin",
        master,
        &policy_all_configured,
        None,
    )?;
    let pack_b_receipt = owner.publish_manual_packed_state(
        &pack_state,
        &workspace,
        "02-pack-member-b.bin",
        master,
        &policy_all_configured,
        None,
    )?;
    for (receipt, file) in [(&pack_a_receipt, &d_pack_a), (&pack_b_receipt, &d_pack_b)] {
        assert!(receipt.id5_published);
        assert!(!receipt.id7_published);
        assert_ne!(receipt.item_physical_id, receipt.source_physical_id);
        assert_eq!(
            receipt.layout_mode,
            JointV3LayoutMode::PackedMarker2 { members: 2 }
        );
        assert_eq!(
            receipt.logical_resources,
            vec![
                ID1_INCLUDED_RESOURCE,
                ID3_CRYPT_RESOURCE,
                ID4_COMPRESS_RESOURCE,
                ID5_PACK_RESOURCE,
                ID6_PREVIEW_RESOURCE
            ]
        );
        assert_eq!(
            receipt.published_resources,
            vec![
                ID3_CRYPT_RESOURCE,
                ID4_COMPRESS_RESOURCE,
                ID5_PACK_RESOURCE,
                ID6_PREVIEW_RESOURCE
            ]
        );
        let readback = read_joint_v3_custom_states_strict(&v3_root, file)?;
        assert_eq!(
            readback.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![3, 4, 5, 6]
        );
        let id5_entry = readback.iter().find(|e| e.id == 5).context("missing ID5")?;
        assert_eq!(id5_entry.value, "Packing enabled / 已启用打包");
        assert!(id5_entry.icon_reference.ends_with(",-243"));
    }

    // 5. Positive Case 2: Real multi-chunk marker4 V4 Split -> publishes ID7 (-245), NEVER ID5!
    let v4_pw = "p2-v4-content-password";
    let v4_salt = "p2-v4-content-salt";
    let v4_split_state = base.join("v4-split-state");
    let v4_split_repo = repos_parent.join("v4-split-repo");
    create_private_ntfs_dir(&v4_split_state)?;

    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD", v4_pw);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT", v4_salt);
    managed_streaming_v4_init(
        &v4_split_state,
        &workspace,
        &v4_split_repo,
        "03-split-multichunk.bin",
        "zstd",
        true,
        4_194_304,
        true,
    )?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD", v4_pw);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT", v4_salt);
    let split_commit =
        managed_streaming_v4_put_first(&v4_split_state, "03-split-multichunk.bin", true)?;
    assert_eq!(split_commit["generation"], 1);

    let split_receipt = owner.publish_streaming_v4_state(
        &v4_split_state,
        &workspace,
        "03-split-multichunk.bin",
        1,
        master,
        Some((v4_pw, Some(v4_salt))),
        true,
        &policy_all_configured,
        None,
    )?;
    assert!(split_receipt.id7_published);
    assert!(split_receipt.published_resources.contains(&ID7_SPLIT_RESOURCE));
    assert!(
        !split_receipt.id5_published,
        "V4 split file must never emit ID5 even when pack_configured is true"
    );
    match split_receipt.layout_mode {
        JointV3LayoutMode::SplitMarker4 {
            data_parts,
            wire_bytes,
        } => {
            assert!(data_parts >= 3, "expected >= 3 wire DataChunk parts, got {data_parts}");
            assert!(wire_bytes > 8 * 1024 * 1024);
        }
        other => panic!("unexpected layout mode: {other:?}"),
    }
    let split_states = read_joint_v3_custom_states_strict(&v3_root, &d_split)?;
    assert_eq!(
        split_states.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![3, 4, 6, 7]
    );
    let id7_entry = split_states.iter().find(|e| e.id == 7).context("missing ID7")?;
    assert_eq!(
        id7_entry.value,
        "Large-file splitting active / 已采用大文件分片"
    );
    assert!(id7_entry.icon_reference.ends_with(",-245"));

    // 6. Negative Case B: Single-chunk V4 compressed below wire threshold (with sidecar) -> NO ID7!
    let v4_single_state = base.join("v4-single-state");
    let v4_single_repo = repos_parent.join("v4-single-repo");
    create_private_ntfs_dir(&v4_single_state)?;

    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD", v4_pw);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT", v4_salt);
    managed_streaming_v4_init(
        &v4_single_state,
        &workspace,
        &v4_single_repo,
        "04-single-below-wire.bin",
        "zstd",
        true,
        4_194_304,
        true,
    )?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD", v4_pw);
    std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT", v4_salt);
    let single_commit =
        managed_streaming_v4_put_first(&v4_single_state, "04-single-below-wire.bin", true)?;
    assert_eq!(single_commit["generation"], 1);

    // Requiring split MUST reject single-chunk V4 without projecting into v3_root!
    assert!(
        owner
            .publish_streaming_v4_state(
                &v4_single_state,
                &workspace,
                "04-single-below-wire.bin",
                1,
                master,
                Some((v4_pw, Some(v4_salt))),
                true,
                &policy_all_configured,
                None
            )
            .is_err()
    );
    assert!(
        !d_single.exists(),
        "rejected require_split=true single-chunk V4 must not touch SyncRoot"
    );
    // Publishing non-split V4 emits [3,4,6] WITHOUT ID1/202, ID5, or ID7!
    let single_receipt = owner.publish_streaming_v4_state(
        &v4_single_state,
        &workspace,
        "04-single-below-wire.bin",
        1,
        master,
        Some((v4_pw, Some(v4_salt))),
        false,
        &policy_all_configured,
        None,
    )?;
    assert!(!single_receipt.id7_published);
    assert!(!single_receipt.id5_published);
    let single_states = read_joint_v3_custom_states_strict(&v3_root, &d_single)?;
    assert_eq!(
        single_states.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![3, 4, 6]
    );

    // Optional interactive Explorer visual screenshot pause when requested by visual controller.
    if std::env::var("CLOUDSYNC_P2_VISUAL_HOLD").as_deref() == Ok("1") {
        let ready = serde_json::json!({
            "stage": "ready",
            "sync_root": v3_root,
            "workspace": workspace,
            "generation": owner.registration_generation_hex(),
            "files": {
                "pack_a": d_pack_a,
                "pack_b": d_pack_b,
                "split": d_split,
                "single": d_single,
                "unpacked": d_unpacked,
            }
        });
        println!("P2_VISUAL_JSON:{ready}");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        ensure!(
            line.trim_start_matches('\u{feff}').trim() == "capture-complete",
            "unexpected visual controller signal: {line:?}"
        );
    }

    // 7. Negative Case C: Stale digest / in-place source byte mutation MUST be rejected!
    {
        let mut f = fs::OpenOptions::new().write(true).open(&f_pack_a)?;
        f.write_all(&[0xFF])?;
        f.sync_all()?;
    }
    assert!(
        owner
            .publish_manual_packed_state(
                &pack_state,
                &workspace,
                "01-pack-member-a.bin",
                master,
                &policy_all_configured,
                None
            )
            .is_err(),
        "mutated source with stale marker2 digest must be rejected"
    );
    // Restore original byte on f_pack_a.
    {
        let mut f = fs::OpenOptions::new().write(true).open(&f_pack_a)?;
        f.write_all(&[bytes_pack_a[0]])?;
        f.sync_all()?;
    }

    {
        let mut f = fs::OpenOptions::new().write(true).open(&f_split)?;
        f.write_all(&[bytes_split_large[0] ^ 0xFF])?;
        f.sync_all()?;
    }
    assert!(
        owner
            .publish_streaming_v4_state(
                &v4_split_state,
                &workspace,
                "03-split-multichunk.bin",
                1,
                master,
                Some((v4_pw, Some(v4_salt))),
                true,
                &policy_all_configured,
                None
            )
            .is_err(),
        "mutated source with stale marker4 digest must be rejected"
    );
    // Restore original byte on f_split.
    {
        let mut f = fs::OpenOptions::new().write(true).open(&f_split)?;
        f.write_all(&[bytes_split_large[0]])?;
        f.sync_all()?;
    }

    // 8. Also test folder-batch marker2 + V4 gen1->gen2 split-to-nonsplit badge transition & reopen!
    let docs = workspace.join("Docs");
    create_private_ntfs_dir(&docs)?;
    let doc1 = vec![0x71u8; 4096];
    let doc2 = vec![0x72u8; 4096];
    fs::write(docs.join("d1.bin"), &doc1)?;
    fs::write(docs.join("d2.bin"), &doc2)?;
    let batch_state = base.join("batch-pack-state");
    create_private_ntfs_dir(&batch_state)?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    managed_packed_data_put_folder_batch(
        &batch_state,
        &workspace,
        &repos_parent.join("batch-repo"),
        "Docs".into(),
        vec!["d1.bin".into(), "d2.bin".into()],
        8 * 1024 * 1024,
        Format::Gzip,
        true,
        true,
    )?;
    let batch_receipt = owner.publish_folder_packed_state(
        &batch_state,
        &workspace,
        "Docs/d1.bin",
        master,
        &policy_all_configured,
        None,
    )?;
    assert!(batch_receipt.id5_published && !batch_receipt.id7_published);
    assert_eq!(
        read_joint_v3_custom_states_strict(&v3_root, &v3_root.join("Docs").join("d1.bin"))?
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>(),
        vec![3, 4, 5, 6]
    );

    // V4 Gen1 Split -> Gen2 NonSplit clears ID7 cleanly on the SAME physical SyncRoot item,
    // and rejects stale Gen1 replay!
    let f_trans = workspace.join("06-transition-v4.bin");
    let d_trans = v3_root.join("06-transition-v4.bin");
    let trans_gen1_bytes = uncompressible_bytes(5 * 1024 * 1024 + 33, 0x1234_5678_9ABC_DEF0);
    fs::write(&f_trans, &trans_gen1_bytes)?;
    let trans_state = base.join("v4-trans-state");
    let trans_repo = repos_parent.join("v4-trans-repo");
    create_private_ntfs_dir(&trans_state)?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    managed_streaming_v4_init(
        &trans_state,
        &workspace,
        &trans_repo,
        "06-transition-v4.bin",
        "off",
        false,
        4_194_304,
        true,
    )?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    managed_streaming_v4_put_first(&trans_state, "06-transition-v4.bin", true)?;
    let plain_policy = JointV3ConfiguredPolicy::included_plain();
    let trans_r1 = owner.publish_streaming_v4_state(
        &trans_state,
        &workspace,
        "06-transition-v4.bin",
        1,
        master,
        None,
        true,
        &plain_policy,
        None,
    )?;
    assert!(trans_r1.id7_published);
    assert_eq!(trans_r1.logical_resources, vec![ID1_INCLUDED_RESOURCE, ID7_SPLIT_RESOURCE]);
    assert_eq!(trans_r1.published_resources, vec![ID7_SPLIT_RESOURCE]);
    assert_eq!(
        read_joint_v3_custom_states_strict(&v3_root, &d_trans)?
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>(),
        vec![7]
    );

    let trans_gen2_bytes = vec![0xABu8; 128 * 1024];
    fs::write(&f_trans, &trans_gen2_bytes)?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    let g2 = managed_streaming_v4_sync_next(&trans_state, "06-transition-v4.bin", 1, true)?;
    assert_eq!(g2["generation"], 2);
    let trans_r2 = owner.publish_streaming_v4_state(
        &trans_state,
        &workspace,
        "06-transition-v4.bin",
        2,
        master,
        None,
        false,
        &plain_policy,
        None,
    )?;
    assert!(!trans_r2.id7_published);
    assert!(trans_r2.confirmed_empty_display);
    assert_eq!(trans_r2.logical_resources, vec![ID1_INCLUDED_RESOURCE]);
    assert!(trans_r2.published_resources.is_empty());
    assert_eq!(
        trans_r1.item_physical_id, trans_r2.item_physical_id,
        "in-place SyncRoot display projection must preserve FileID across Gen1 -> Gen2 transition"
    );
    assert!(read_joint_v3_custom_states_strict(&v3_root, &d_trans)?.is_empty());
    // Stale Gen1 replay must be rejected!
    assert!(
        owner
            .publish_streaming_v4_state(
                &trans_state,
                &workspace,
                "06-transition-v4.bin",
                1,
                master,
                None,
                true,
                &plain_policy,
                None,
            )
            .is_err(),
        "stale Gen1 replay after Gen2 must fail closed"
    );

    // Drop and reopen durable owner, verifying generation persistence!
    owner.disconnect_cf()?;
    drop(owner);
    let reopened = JointV3RootOwner::open_existing_root(&v3_owner_state, &v3_root)?;
    assert_eq!(reopened.registration_generation(), gen1);

    // 9. Retire & unregister Joint V3 SyncRoot; verify 4-way absence & 100% content preservation!
    let retirement = reopened.retire_and_unregister()?;
    assert!(
        retirement.registry_absent
            && retirement.winrt_by_id_absent
            && retirement.winrt_by_folder_absent
            && retirement.cf_definitely_absent
            && retirement.plain_tree_verified
    );
    assert!(observe_joint_v3_registration(&v3_root)?.is_none());
    assert!(!owned_root_joint_v3(&v3_root, None, 0, 0)?);
    assert!(!cloud::explorer_registered(&v3_root)?);

    // Verify every single resident & projected file's exact content & BLAKE3 digest survived unregistration!
    for (p, expected) in [
        (&f_pack_a, &bytes_pack_a),
        (&d_pack_a, &bytes_pack_a),
        (&f_pack_b, &bytes_pack_b),
        (&d_pack_b, &bytes_pack_b),
        (&f_split, &bytes_split_large),
        (&d_split, &bytes_split_large),
        (&f_single, &bytes_single_compressed),
        (&d_single, &bytes_single_compressed),
        (&f_unpacked, &bytes_policy_unpacked),
        (&d_unpacked, &bytes_policy_unpacked),
        (&docs.join("d1.bin"), &doc1),
        (&v3_root.join("Docs").join("d1.bin"), &doc1),
        (&docs.join("d2.bin"), &doc2),
        (&f_trans, &trans_gen2_bytes),
        (&d_trans, &trans_gen2_bytes),
    ] {
        assert_eq!(
            blake3_hex(&fs::read(p)?),
            blake3_hex(expected),
            "file bytes corrupted after V3 retirement: {}",
            p.display()
        );
    }

    // Reopening a retired owner state must fail closed!
    assert!(JointV3RootOwner::open_existing_root(&v3_owner_state, &v3_root).is_err());

    // Generation drift check: register a new V3 generation on a fresh directory and confirm old state rejects it.
    let v3_root_2 = base.join("v3-sync-root-gen2");
    let v3_state_2 = base.join("v3-owner-state-gen2");
    create_private_ntfs_dir(&v3_root_2)?;
    create_private_ntfs_dir(&v3_state_2)?;
    let owner2 = JointV3RootOwner::register_fresh_root(&v3_state_2, &v3_root_2)?;
    assert_ne!(owner2.registration_generation(), gen1);
    assert!(JointV3RootOwner::open_existing_root(&v3_owner_state, &v3_root_2).is_err());
    let ret2 = owner2.retire_and_unregister()?;
    assert!(ret2.registry_absent && ret2.cf_definitely_absent);

    if std::env::var("CLOUDSYNC_P2_VISUAL_HOLD").as_deref() == Ok("1") {
        println!(
            "P2_VISUAL_JSON:{}",
            serde_json::json!({
                "stage": "retired",
                "registry_absent": retirement.registry_absent,
                "winrt_by_id_absent": retirement.winrt_by_id_absent,
                "winrt_by_folder_absent": retirement.winrt_by_folder_absent,
                "cf_definitely_absent": retirement.cf_definitely_absent,
                "content_preserved": true
            })
        );
        std::io::stdout().flush()?;
    }

    temp.disable_cleanup(false);
    Ok(())
}

#[test]
#[ignore = "requires interactive owned Explorer visual controller for same-FileID Split clear without F5"]
fn joint_v3_same_fid_split_clear_no_f5_visual_actual() -> Result<()> {
    ensure!(
        ensure_explorer_test_env(),
        "CLOUDSYNC_CFAPI_TEST=1, CLOUDSYNC_EXPLORER_TEST=1, and CLOUDSYNC_DESKTOP_ICON_EXE required"
    );
    let mut temp = cloud::sync_root_tempdir("p2-v3-nof5-")?;
    temp.disable_cleanup(true);
    let base = temp.path().canonicalize()?;

    let v3_owner_state = base.join("v3-owner-state");
    let v3_root = base.join("v3-sync-root");
    let workspace = base.join("workspace");
    let trans_state = base.join("v4-trans-state");
    let repos_parent = base.join("repos-parent");
    for d in [&v3_owner_state, &v3_root, &workspace, &trans_state, &repos_parent] {
        create_private_ntfs_dir(d)?;
    }

    let mut owner = JointV3RootOwner::register_fresh_root(&v3_owner_state, &v3_root)?;
    owner.connect_cf()?;

    let master = "p2-v3-nof5-master-secret-20261229";
    let f_trans = workspace.join("01-split-transition.bin");
    let d_trans = v3_root.join("01-split-transition.bin");
    let gen1_bytes = uncompressible_bytes(5 * 1024 * 1024 + 33, 0x1234_5678_9ABC_DEF0);
    fs::write(&f_trans, &gen1_bytes)?;

    let trans_repo = repos_parent.join("v4-trans-repo");
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    managed_streaming_v4_init(
        &trans_state,
        &workspace,
        &trans_repo,
        "01-split-transition.bin",
        "off",
        false,
        4_194_304,
        true,
    )?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    managed_streaming_v4_put_first(&trans_state, "01-split-transition.bin", true)?;

    let plain_policy = JointV3ConfiguredPolicy::included_plain();
    let r1 = owner.publish_streaming_v4_state(
        &trans_state,
        &workspace,
        "01-split-transition.bin",
        1,
        master,
        None,
        true,
        &plain_policy,
        None,
    )?;
    ensure!(r1.id7_published, "gen1 must publish ID7 Split");
    let pkey_before = read_joint_v3_custom_states_strict(&v3_root, &d_trans)?;
    ensure!(
        pkey_before.iter().map(|e| e.id).collect::<Vec<_>>() == vec![7],
        "gen1 PKEY readback must be exactly [7] (no default +)"
    );

    let visual_hold = std::env::var("CLOUDSYNC_NO_F5_VISUAL_HOLD").as_deref() == Ok("1");
    if visual_hold {
        println!(
            "NO_F5_VISUAL_JSON:{}",
            serde_json::json!({
                "stage": "before_transition",
                "sync_root": v3_root,
                "target": d_trans,
                "generation": owner.registration_generation_hex(),
                "item_fid": r1.item_physical_id,
                "ack_digest": r1.ack_digest,
                "pkey_before": pkey_before,
            })
        );
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        ensure!(
            line.trim_start_matches('\u{feff}').trim() == "proceed-transition",
            "unexpected no-f5 stage1 signal: {line:?}"
        );
    }

    // Gen1 Split -> Gen2 NonSplit on the EXACT SAME physical FileID!
    let gen2_bytes = vec![0xABu8; 128 * 1024];
    fs::write(&f_trans, &gen2_bytes)?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER", master);
    let g2 = managed_streaming_v4_sync_next(&trans_state, "01-split-transition.bin", 1, true)?;
    ensure!(g2["generation"] == 2, "gen2 successor not committed");
    let r2 = owner.publish_streaming_v4_state(
        &trans_state,
        &workspace,
        "01-split-transition.bin",
        2,
        master,
        None,
        false,
        &plain_policy,
        None,
    )?;
    ensure!(!r2.id7_published, "gen2 NonSplit must clear ID7");
    ensure!(
        r1.item_physical_id == r2.item_physical_id,
        "FileID drifted across Split -> NonSplit transition ({} != {})",
        r1.item_physical_id,
        r2.item_physical_id
    );
    let pkey_after = read_joint_v3_custom_states_strict(&v3_root, &d_trans)?;
    ensure!(
        pkey_after.is_empty(),
        "gen2 PKEY readback must be empty [], got {pkey_after:?}"
    );

    if visual_hold {
        println!(
            "NO_F5_VISUAL_JSON:{}",
            serde_json::json!({
                "stage": "after_transition",
                "sync_root": v3_root,
                "target": d_trans,
                "item_fid_before": r1.item_physical_id,
                "item_fid_after": r2.item_physical_id,
                "same_fid": r1.item_physical_id == r2.item_physical_id,
                "ack_digest_before": r1.ack_digest,
                "ack_digest_after": r2.ack_digest,
                "pkey_after": pkey_after,
            })
        );
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        ensure!(
            line.trim_start_matches('\u{feff}').trim() == "capture-complete",
            "unexpected no-f5 stage2 signal: {line:?}"
        );
    }

    let retired = owner.retire_and_unregister()?;
    ensure!(
        retired.registry_absent
            && retired.winrt_by_id_absent
            && retired.winrt_by_folder_absent
            && retired.cf_definitely_absent
            && retired.plain_tree_verified,
        "no-f5 visual test retirement incomplete"
    );
    ensure!(
        blake3_hex(&fs::read(&d_trans)?) == blake3_hex(&gen2_bytes),
        "gen2 bytes corrupted after retirement"
    );

    if visual_hold {
        println!(
            "NO_F5_VISUAL_JSON:{}",
            serde_json::json!({
                "stage": "retired",
                "retirement": retired,
            })
        );
        std::io::stdout().flush()?;
    }

    temp.disable_cleanup(false);
    Ok(())
}
