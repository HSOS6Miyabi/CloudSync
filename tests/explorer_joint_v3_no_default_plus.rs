#![cfg(windows)]

//! Real Windows Explorer Joint V3 acceptance & witness suite for R3-8:
//! - Default Included `+` (ID1 / resource 202) omitted ONLY from display projection
//! - Logical scope, authentication, and 7-definition registration (including ID1) retained
//! - Real Windows `SetAsync([])` empty-vector commit, strict ACK, and readback
//!   distinguishing ConfirmedEmpty vs UnreadableOrUnknown / MalformedOrDrifted
//! - Excluded (ID1 / resource 231), ID2 (Failed 232 / Conflict 233), and ID3..ID7 preserved
//! - Legacy same-semantics re-projection requires explicit authorization/epoch/item fence
//! - Existing V2 roots never auto-upgrade; same-file bytes/FileID unchanged; 4-way retirement

use anyhow::{Context, Result, ensure};
use cloudsync::cloud;
use cloudsync::explorer_joint_v3_publisher::{
    ID1_EXCLUDED_RESOURCE, ID1_INCLUDED_RESOURCE, ID2_CONFLICT_RESOURCE, ID2_FAILED_RESOURCE,
    ID3_CRYPT_RESOURCE, ID4_COMPRESS_RESOURCE, ID6_PREVIEW_RESOURCE, JointV3ConfiguredPolicy,
    JointV3ReadbackObservation, JointV3RootOwner, JointV3SyncHealth, SameSemanticsRepublishFence,
    create_private_dir, observe_joint_v3_custom_states_strict, observe_joint_v3_registration,
    owned_root_joint_v3, read_joint_v3_custom_states_strict,
};
use rusqlite::{Connection, OpenFlags, params};
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

fn ensure_r3_8_env() -> bool {
    if std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref() != Ok("1")
        || std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref() != Ok("1")
    {
        return false;
    }
    if std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").is_none() {
        if let Some(home) = std::env::var_os("USERPROFILE") {
            let home = PathBuf::from(home);
            for cand in [
                home.join(r"cpb05f-o-ad53a25da99e488e\b\installer-stage\CloudSyncDesktop.exe"),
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

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

fn file_digest_and_id(path: &Path) -> Result<(String, String)> {
    let bytes = fs::read(path)?;
    let id = cloud::file_id(path)?;
    Ok((blake3_hex(&bytes), id))
}

#[test]
fn r3_8_v3_no_default_plus_empty_ack_transitions_negatives_and_retirement() -> Result<()> {
    if !ensure_r3_8_env() {
        return Ok(());
    }

    let mut temp = cloud::sync_root_tempdir("r3-8-no-plus-")?;
    temp.disable_cleanup(true);
    let base = temp.path().canonicalize()?;

    let v3_state = base.join("v3-state");
    let v3_root = base.join("v3-root");
    create_private_dir(&v3_state)?;
    create_private_dir(&v3_root)?;

    // 1. Register fresh 7-definition Joint V3 SyncRoot and verify ID1 is NOT deleted.
    let mut owner = JointV3RootOwner::register_fresh_root(&v3_state, &v3_root)?;
    owner.connect_cf()?;
    let reg_query = cloud::shell_query_sync_root(&v3_root)?;
    ensure!(reg_query.registry_present && reg_query.by_id_found && reg_query.by_folder_found);
    ensure!(reg_query.by_id_property_ids == vec![1, 2, 3, 4, 5, 6, 7]);
    ensure!(reg_query.by_folder_property_ids == vec![1, 2, 3, 4, 5, 6, 7]);
    let expected_fqid = reg_query.expected_id.clone();

    // 2. Create resident test files inside v3_root and record original identity + BLAKE3.
    let files = [
        ("01-included-plain.bin", b"r3-8 included plain file payload".as_slice()),
        ("02-included-crypt-compress.bin", b"r3-8 included crypt+compress payload".as_slice()),
        ("03-included-failed.bin", b"r3-8 included failed payload".as_slice()),
        ("04-included-conflict.bin", b"r3-8 included conflict+policy payload".as_slice()),
        ("05-excluded.bin", b"r3-8 excluded item payload".as_slice()),
        ("06-cancelled.bin", b"r3-8 cancelled item payload".as_slice()),
        ("07-sticky-held.bin", b"r3-8 sticky held item payload".as_slice()),
    ];
    let mut initial_fingerprints = Vec::new();
    for (name, payload) in files {
        let p = v3_root.join(name);
        fs::write(&p, payload)?;
        initial_fingerprints.push((name, p.clone(), file_digest_and_id(&p)?));
    }
    let f_plain = v3_root.join("01-included-plain.bin");
    let f_policy = v3_root.join("02-included-crypt-compress.bin");
    let f_failed = v3_root.join("03-included-failed.bin");
    let f_conflict = v3_root.join("04-included-conflict.bin");
    let f_excluded = v3_root.join("05-excluded.bin");
    let f_cancelled = v3_root.join("06-cancelled.bin");
    let f_sticky = v3_root.join("07-sticky-held.bin");

    // 3. CRITICAL NEGATIVE: Untouched file BEFORE SetAsync MUST be UnreadableOrUnknown,
    //    NEVER ConfirmedEmpty!
    let before_obs = observe_joint_v3_custom_states_strict(&v3_root, &f_plain)?;
    ensure!(
        before_obs == JointV3ReadbackObservation::UnreadableOrUnknown,
        "untouched file before SetAsync must be UnreadableOrUnknown, got {before_obs:?}"
    );
    ensure!(
        read_joint_v3_custom_states_strict(&v3_root, &f_plain).is_err(),
        "strict readback on untouched file must refuse empty ACK"
    );

    // 4. POSITIVE: Included-only plain item -> logical [(1,202)], display projection [],
    //    real Windows SetAsync([]), strict readback ConfirmedEmpty, durable SQLite ACK!
    let plain_policy = JointV3ConfiguredPolicy::included_plain();
    let r_plain = owner.publish_configured_policy_only(&f_plain, &plain_policy, None)?;
    ensure!(r_plain.logical_resources == vec![ID1_INCLUDED_RESOURCE]);
    ensure!(r_plain.published_resources.is_empty());
    ensure!(r_plain.confirmed_empty_display);
    ensure!(r_plain.readback_states.is_empty());
    ensure!(
        observe_joint_v3_custom_states_strict(&v3_root, &f_plain)?
            == JointV3ReadbackObservation::ConfirmedEmpty
    );
    ensure!(read_joint_v3_custom_states_strict(&v3_root, &f_plain)?.is_empty());
    let diag_plain = cloud::shell_read_item_properties(&f_plain)?;
    ensure!(diag_plain.custom_provider_fqid == expected_fqid);
    ensure!(diag_plain.custom_states.is_empty());

    // Idempotent re-publish of ConfirmedEmpty verifies live ConfirmedEmpty & keeps same ACK digest.
    let r_plain_idem = owner.publish_configured_policy_only(&f_plain, &plain_policy, None)?;
    ensure!(r_plain_idem.confirmed_empty_display && r_plain_idem.ack_digest == r_plain.ack_digest);

    // 5. POSITIVE: Included + Crypt + Compress -> omits (1,202), preserves [(3,241),(4,242)].
    let crypt_compress_policy = JointV3ConfiguredPolicy {
        included: true,
        sync_health: JointV3SyncHealth::Healthy,
        crypt_configured: true,
        compress_configured: true,
        pack_configured: false,
        preview_configured: false,
    };
    let r_policy = owner.publish_configured_policy_only(&f_policy, &crypt_compress_policy, None)?;
    ensure!(
        r_policy.logical_resources
            == vec![ID1_INCLUDED_RESOURCE, ID3_CRYPT_RESOURCE, ID4_COMPRESS_RESOURCE]
    );
    ensure!(r_policy.published_resources == vec![ID3_CRYPT_RESOURCE, ID4_COMPRESS_RESOURCE]);
    ensure!(!r_policy.confirmed_empty_display);
    ensure!(
        read_joint_v3_custom_states_strict(&v3_root, &f_policy)?
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![3, 4]
    );

    // 6. POSITIVE: Included + Failed -> omits (1,202), preserves ID2 Failed (232).
    let failed_policy = JointV3ConfiguredPolicy {
        sync_health: JointV3SyncHealth::Failed,
        ..plain_policy
    };
    let r_failed = owner.publish_configured_policy_only(&f_failed, &failed_policy, None)?;
    ensure!(r_failed.logical_resources == vec![ID1_INCLUDED_RESOURCE, ID2_FAILED_RESOURCE]);
    ensure!(r_failed.published_resources == vec![ID2_FAILED_RESOURCE]);
    let failed_rb = read_joint_v3_custom_states_strict(&v3_root, &f_failed)?;
    ensure!(
        failed_rb.len() == 1
            && failed_rb[0].id == 2
            && failed_rb[0].icon_reference.ends_with(",-232")
    );

    // 7. POSITIVE: Included + Conflict + Crypt + Compress + Preview -> omits (1,202), preserves [2,3,4,6].
    let conflict_policy = JointV3ConfiguredPolicy {
        included: true,
        sync_health: JointV3SyncHealth::Conflict,
        crypt_configured: true,
        compress_configured: true,
        pack_configured: true, // configured pack without marker2 proof never emits ID5
        preview_configured: true,
    };
    let r_conflict = owner.publish_configured_policy_only(&f_conflict, &conflict_policy, None)?;
    ensure!(
        r_conflict.published_resources
            == vec![
                ID2_CONFLICT_RESOURCE,
                ID3_CRYPT_RESOURCE,
                ID4_COMPRESS_RESOURCE,
                ID6_PREVIEW_RESOURCE,
            ]
    );
    ensure!(
        read_joint_v3_custom_states_strict(&v3_root, &f_conflict)?
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![2, 3, 4, 6]
    );

    // 8. POSITIVE: Excluded -> MUST retain ID1 Excluded (231) visibly!
    let excluded_policy = JointV3ConfiguredPolicy {
        included: false,
        ..plain_policy
    };
    let r_excluded = owner.publish_configured_policy_only(&f_excluded, &excluded_policy, None)?;
    ensure!(r_excluded.logical_resources == vec![ID1_EXCLUDED_RESOURCE]);
    ensure!(r_excluded.published_resources == vec![ID1_EXCLUDED_RESOURCE]);
    ensure!(!r_excluded.confirmed_empty_display);
    let excl_rb = read_joint_v3_custom_states_strict(&v3_root, &f_excluded)?;
    ensure!(
        excl_rb.len() == 1
            && excl_rb[0].id == 1
            && excl_rb[0].value == "Excluded from sync / 已排除同步"
            && excl_rb[0].icon_reference.ends_with(",-231")
    );

    // Optional live Explorer visual screenshot pause (test binary only; never in production).
    if std::env::var("CLOUDSYNC_R3_8_VISUAL_HOLD").as_deref() == Ok("1") {
        let ready = serde_json::json!({
            "stage": "ready",
            "sync_root": v3_root,
            "fqid": expected_fqid,
            "generation": owner.registration_generation_hex(),
            "files": {
                "included_plain": f_plain,
                "included_crypt_compress": f_policy,
                "included_failed": f_failed,
                "included_conflict": f_conflict,
                "excluded": f_excluded,
            },
            "receipts": {
                "included_plain": r_plain,
                "included_crypt_compress": r_policy,
                "included_failed": r_failed,
                "included_conflict": r_conflict,
                "excluded": r_excluded,
            }
        });
        println!("R3_8_VISUAL_JSON:{ready}");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        ensure!(
            line.trim_start_matches('\u{feff}').trim() == "capture-complete",
            "unexpected visual hold reply: {line:?}"
        );
    }

    // 9. POSITIVE TRANSITIONS on 02-included-crypt-compress.bin:
    //    NonEmpty [(3,241),(4,242)] -> ConfirmedEmpty [] -> Excluded [(1,231)] -> ConfirmedEmpty []
    let r_to_empty = owner.publish_configured_policy_only(&f_policy, &plain_policy, None)?;
    ensure!(r_to_empty.confirmed_empty_display && r_to_empty.published_resources.is_empty());
    ensure!(
        observe_joint_v3_custom_states_strict(&v3_root, &f_policy)?
            == JointV3ReadbackObservation::ConfirmedEmpty
    );
    let r_to_excl = owner.publish_configured_policy_only(&f_policy, &excluded_policy, None)?;
    ensure!(r_to_excl.published_resources == vec![ID1_EXCLUDED_RESOURCE]);
    ensure!(
        read_joint_v3_custom_states_strict(&v3_root, &f_policy)?
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
            == vec![1]
    );
    let r_back_empty = owner.publish_configured_policy_only(&f_policy, &plain_policy, None)?;
    ensure!(r_back_empty.confirmed_empty_display && r_back_empty.published_resources.is_empty());
    ensure!(
        observe_joint_v3_custom_states_strict(&v3_root, &f_policy)?
            == JointV3ReadbackObservation::ConfirmedEmpty
    );

    // 10. NEGATIVE: Cancelled publication MUST NOT write Acknowledged or touch Explorer state!
    ensure!(
        owner
            .publish_configured_policy_only(&f_cancelled, &plain_policy, Some(&|| true))
            .is_err()
    );
    ensure!(
        observe_joint_v3_custom_states_strict(&v3_root, &f_cancelled)?
            == JointV3ReadbackObservation::UnreadableOrUnknown
    );

    // 11. NEGATIVE: StickyUncertain / unknown ACK row in durable SQLite refuses automatic replay!
    let db_path = v3_state.join("joint-v3-owner.db");
    {
        let db = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let acked_count: i64 = db.query_row(
            "SELECT count(*) FROM joint_v3_item_publications WHERE state = 'Acknowledged'",
            [],
            |r| r.get(0),
        )?;
        ensure!(acked_count == 5, "expected 5 acknowledged rows, got {acked_count}");

        let plain_row: (String, String, Option<String>) = db.query_row(
            "SELECT vector_json, state, ack_digest FROM joint_v3_item_publications
             WHERE relative_path = '01-included-plain.bin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        ensure!(plain_row.0 == "[]" && plain_row.1 == "Acknowledged" && plain_row.2 == Some(r_plain.ack_digest.clone()));

        let sticky_id = cloud::file_id(&f_sticky)?;
        let (sv, sf) = {
            let (v, f) = sticky_id.split_once(':').context("sticky id")?;
            (u64::from_str_radix(v, 16)?, u64::from_str_radix(f, 16)?)
        };
        let canonical_sticky_id = format!("{sv:08x}:{sf:016x}");
        db.execute(
            "INSERT INTO joint_v3_item_publications
             (root_physical_id, registration_generation, item_physical_id, relative_path,
              layout_tag, catalog_generation, source_digest, manifest_digest,
              catalog_digest, baseline_digest, vector_json, state, attempt_token, ack_digest, updated_ms)
             VALUES (?1, ?2, ?3, '07-sticky-held.bin', 'configured_policy_unpacked', 1,
                     '1111111111111111111111111111111111111111111111111111111111111111',
                     '2222222222222222222222222222222222222222222222222222222222222222',
                     '2222222222222222222222222222222222222222222222222222222222222222',
                     '2222222222222222222222222222222222222222222222222222222222222222',
                     '[]', 'StickyUncertain', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', NULL, 1)",
            params![owner.root_physical_id(), owner.registration_generation_hex(), canonical_sticky_id],
        )?;
    }
    ensure!(
        owner.publish_configured_policy_only(&f_sticky, &plain_policy, None).is_err(),
        "StickyUncertain item must fail closed and never write Acknowledged"
    );
    ensure!(
        observe_joint_v3_custom_states_strict(&v3_root, &f_sticky)?
            == JointV3ReadbackObservation::UnreadableOrUnknown
    );

    // 12. NEGATIVE: Existing V2 root (6 defs) is NEVER auto-upgraded by V3 register/open!
    let v2_root = base.join("v2-legacy-root");
    let v3_state_for_v2 = base.join("v3-state-on-v2");
    create_private_dir(&v2_root)?;
    create_private_dir(&v3_state_for_v2)?;
    let v2_root = v2_root.canonicalize()?;
    let mut v2_provider = cloud::Provider::start_with_options(
        &v2_root,
        "http://127.0.0.1:9".into(),
        "r3-8-v2-isolation-token".into(),
        true,
        true,
    )?;
    ensure!(cloud::shell_joint_schema_qualified(&v2_root)?);
    ensure!(JointV3RootOwner::register_fresh_root(&v3_state_for_v2, &v2_root).is_err());
    ensure!(JointV3RootOwner::open_existing_root(&v3_state_for_v2, &v2_root).is_err());
    let v2_q = cloud::shell_query_sync_root(&v2_root)?;
    ensure!(v2_q.by_id_property_ids == vec![1, 2, 3, 4, 5, 6]);
    v2_provider.disconnect()?;
    drop(v2_provider);
    cloud::unregister(&v2_root)?;
    ensure!(!cloud::explorer_registered(&v2_root)?);

    // 13. Clean 4-way retirement & 100% same-file byte + physical FileID verification!
    let retirement = owner.retire_and_unregister()?;
    ensure!(
        retirement.registry_absent
            && retirement.winrt_by_id_absent
            && retirement.winrt_by_folder_absent
            && retirement.cf_definitely_absent
            && retirement.plain_tree_verified
    );
    ensure!(observe_joint_v3_registration(&v3_root)?.is_none());
    ensure!(!owned_root_joint_v3(&v3_root, None, 0, 0)?);
    ensure!(
        observe_joint_v3_custom_states_strict(&v3_root, &f_plain).is_err(),
        "unregistered root item must fail closed, never ConfirmedEmpty"
    );
    for (name, path, (orig_hash, orig_id)) in &initial_fingerprints {
        let (after_hash, after_id) = file_digest_and_id(path)?;
        ensure!(
            &after_hash == orig_hash && &after_id == orig_id,
            "file {name} bytes or physical FileID mutated!"
        );
    }

    let summary = serde_json::json!({
        "test": "r3_8_v3_no_default_plus_empty_ack_transitions_negatives_and_retirement",
        "registered_definitions": reg_query.by_id_property_ids,
        "fqid": expected_fqid,
        "untouched_before_setasync": "UnreadableOrUnknown",
        "included_plain_receipt": r_plain,
        "included_crypt_compress_receipt": r_policy,
        "included_failed_receipt": r_failed,
        "included_conflict_receipt": r_conflict,
        "excluded_receipt": r_excluded,
        "transition_nonempty_to_empty_ack": r_to_empty.ack_digest,
        "transition_empty_to_excluded_resources": r_to_excl.published_resources,
        "transition_excluded_to_empty_ack": r_back_empty.ack_digest,
        "cancelled_unchanged": true,
        "sticky_uncertain_held": true,
        "v2_non_auto_upgrade_verified": true,
        "retirement": retirement,
        "all_source_bytes_and_file_ids_unchanged": true
    });
    println!("R3_8_EVIDENCE_JSON:{summary}");
    std::io::stdout().flush()?;

    temp.disable_cleanup(false);
    Ok(())
}

#[test]
fn r3_8_legacy_same_semantics_republish_fence_enforced() -> Result<()> {
    if !ensure_r3_8_env() {
        return Ok(());
    }

    let mut temp = cloud::sync_root_tempdir("r3-8-fence-")?;
    temp.disable_cleanup(true);
    let base = temp.path().canonicalize()?;
    let v3_state = base.join("v3-state");
    let v3_root = base.join("v3-root");
    create_private_dir(&v3_state)?;
    create_private_dir(&v3_root)?;

    let mut owner = JointV3RootOwner::register_fresh_root(&v3_state, &v3_root)?;
    owner.connect_cf()?;

    let target = v3_root.join("legacy-item.bin");
    fs::write(&target, b"r3-8 same-semantics fence payload")?;
    let orig = file_digest_and_id(&target)?;
    let plain_policy = JointV3ConfiguredPolicy::included_plain();

    // Publish once under R3-8 so the durable row exists and is Acknowledged.
    let first = owner.publish_configured_policy_only(&target, &plain_policy, None)?;
    ensure!(first.confirmed_empty_display);

    // Simulate a legacy pre-R3-8 SQLite record whose stored vector still carried (1, 202),
    // while live Explorer PKEY is ConfirmedEmpty (drift) OR matched via wrong fence!
    let db_path = v3_state.join("joint-v3-owner.db");
    {
        let db = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.execute(
            "UPDATE joint_v3_item_publications SET vector_json = '[[1,202]]'
             WHERE relative_path = 'legacy-item.bin'",
            [],
        )?;
    }

    // 1. Without explicit fence -> MUST fail closed!
    ensure!(owner.publish_configured_policy_only(&target, &plain_policy, None).is_err());

    // 2. With mismatched fence (wrong owner_epoch / wrong item / wrong prior ack) -> MUST fail closed!
    let base_fence = owner.republish_fence_for_item(&first.item_physical_id, &first.ack_digest);
    for bad_fence in [
        SameSemanticsRepublishFence {
            owner_epoch_hex: "ffffffffffffffffffffffffffffffff".into(),
            ..base_fence.clone()
        },
        SameSemanticsRepublishFence {
            item_physical_id: "00000001:0000000000000001".into(),
            ..base_fence.clone()
        },
        SameSemanticsRepublishFence {
            registration_generation_hex: "ffffffffffffffffffffffffffffffff".into(),
            ..base_fence.clone()
        },
        SameSemanticsRepublishFence {
            expected_prior_ack_digest: "0".repeat(64),
            ..base_fence.clone()
        },
    ] {
        ensure!(
            owner
                .reproject_legacy_configured_policy_only(&target, &plain_policy, &bad_fence, None)
                .is_err()
        );
    }

    // 3. Even with a syntactically matching fence, if live PKEY (ConfirmedEmpty) disagrees
    //    with the legacy durable vector [[1,202]], it MUST fail closed (drifted prior ACK)!
    ensure!(
        owner
            .reproject_legacy_configured_policy_only(&target, &plain_policy, &base_fence, None)
            .is_err()
    );

    let retirement = owner.retire_and_unregister()?;
    ensure!(
        retirement.registry_absent
            && retirement.winrt_by_id_absent
            && retirement.winrt_by_folder_absent
            && retirement.cf_definitely_absent
            && retirement.plain_tree_verified
    );
    ensure!(file_digest_and_id(&target)? == orig);

    temp.disable_cleanup(false);
    Ok(())
}
