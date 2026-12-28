//! Top-level CLI product entry for Joint V3 (7-definition) SyncRoot lifecycle:
//! create / status / explicit join / stop / rearm / retire / rejoin.
//!
//! All mutating operations require `--execute` (without `--execute`, returns a
//! read-only preflight plan without touching OS registration, SQLite, or files).
//! Credentials are read ONLY from environment variables
//! (`CLOUDSYNC_JOINT_V3_CREDENTIAL`, falling back to `CLOUDSYNC_MANAGED_MASTER`)
//! and are never accepted on the command line or stored in plaintext.

use crate::cloud;
use crate::explorer_joint_v3_publisher::{
    JointV3LifecyclePhase, JointV3RootOwner, observe_joint_v3_registration,
    validate_final_base_projection,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::path::Path;

fn read_lifecycle_credential() -> Result<String> {
    for var in ["CLOUDSYNC_JOINT_V3_CREDENTIAL", "CLOUDSYNC_MANAGED_MASTER"] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                return Ok(v);
            }
        }
    }
    bail!(
        "Joint V3 lifecycle credential missing: set CLOUDSYNC_JOINT_V3_CREDENTIAL or CLOUDSYNC_MANAGED_MASTER"
    )
}

fn read_managed_master() -> Result<String> {
    if let Ok(v) = std::env::var("CLOUDSYNC_MANAGED_MASTER") {
        if !v.trim().is_empty() {
            return Ok(v);
        }
    }
    bail!("CLOUDSYNC_MANAGED_MASTER is required for authenticated marker2/marker4 layout proofs")
}

fn read_optional_v4_content_secret() -> Option<(String, Option<String>)> {
    let pw = std::env::var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD")
        .ok()
        .filter(|s| !s.is_empty())?;
    let salt = std::env::var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT")
        .ok()
        .filter(|s| !s.is_empty());
    Some((pw, salt))
}

/// Parses a caller-supplied final base projection vector CSV such as:
/// - `""` -> `vec![]` (valid when default-plus `(1,202)` is omitted on a plain included file)
/// - `"3:241,4:242,6:244"` -> `vec![(3, 241), (4, 242), (6, 244)]`
/// - `"1:231"` -> `vec![(1, 231)]` (Excluded)
/// - `"2:232"` -> `vec![(2, 232)]` (Sync failed)
/// - `"1:202,3:241"` -> `vec![(1, 202), (3, 241)]`
///
/// Strictly rejects `5:243` or `7:245` because ID5 and ID7 may ONLY be added
/// from live authenticated marker2/marker4 layout proofs.
pub fn parse_final_base_vector_csv(spec: &str) -> Result<Vec<(u8, u16)>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for token in trimmed.split(',') {
        let tok = token.trim();
        ensure!(!tok.is_empty(), "empty token in --base-vector CSV");
        let (p_str, i_str) = tok
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("invalid --base-vector entry '{tok}', expected id:icon"))?;
        let pid: u8 = p_str
            .trim()
            .parse()
            .with_context(|| format!("invalid property id '{p_str}' in --base-vector"))?;
        let iid: u16 = i_str
            .trim()
            .parse()
            .with_context(|| format!("invalid icon resource id '{i_str}' in --base-vector"))?;
        entries.push((pid, iid));
    }
    validate_final_base_projection(&entries)
}

pub fn cli_status(state_dir: &Path, sync_root: &Path) -> Result<Value> {
    let status = JointV3RootOwner::inspect_root_status(state_dir, sync_root)?;
    let mut val = serde_json::to_value(&status)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("schema".into(), json!(1));
        obj.insert("action".into(), json!("status"));
    }
    Ok(val)
}

pub fn cli_create(state_dir: &Path, sync_root: &Path, execute: bool) -> Result<Value> {
    let state_canon = state_dir.canonicalize().context("canonicalize --state")?;
    let root_canon = sync_root.canonicalize().context("canonicalize --root")?;
    if !execute {
        let preview = JointV3RootOwner::inspect_root_status(&state_canon, &root_canon)?;
        let eligible = preview.lifecycle_phase == JointV3LifecyclePhase::Uninitialized
            && !preview.live_v2_or_legacy_detected
            && !preview.live_v3_qualified;
        return Ok(json!({
            "schema": 1,
            "action": "create",
            "status": if eligible { "planned_only" } else { "held" },
            "eligible": eligible,
            "lifecycle_phase": preview.lifecycle_phase,
            "live_v2_or_legacy_detected": preview.live_v2_or_legacy_detected,
            "mutated": false
        }));
    }
    let cred = read_lifecycle_credential()?;
    let owner = JointV3RootOwner::register_fresh_root_with_credential(
        &state_canon,
        &root_canon,
        &cred,
    )?;
    let query = cloud::shell_query_sync_root(&root_canon)?;
    Ok(json!({
        "schema": 1,
        "action": "create",
        "status": "registered",
        "root_physical_id": owner.root_physical_id(),
        "root_fqid": owner.root_fqid(),
        "registration_generation_hex": owner.registration_generation_hex(),
        "owner_epoch_hex": owner.owner_epoch_hex(),
        "generation_seq": owner.generation_seq(),
        "definitions": query.by_id_property_ids,
        "mutated": true
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn cli_join(
    state_dir: &Path,
    sync_root: &Path,
    workspace: &Path,
    proof_kind: &str,
    proof_state: Option<&Path>,
    rel_path: Option<&str>,
    expected_generation: Option<u64>,
    require_split: bool,
    base_vector_csv: &str,
    execute: bool,
) -> Result<Value> {
    let state_canon = state_dir.canonicalize().context("canonicalize --state")?;
    let root_canon = sync_root.canonicalize().context("canonicalize --root")?;
    let ws_canon = workspace.canonicalize().context("canonicalize --workspace")?;
    let proof_state_canon = match proof_state {
        Some(ps) => Some(ps.canonicalize().context("canonicalize --proof-state")?),
        None => None,
    };
    let normalized_kind = proof_kind.replace('-', "_");
    let base_entries = parse_final_base_vector_csv(base_vector_csv)?;

    if !execute {
        let status = JointV3RootOwner::inspect_root_status(&state_canon, &root_canon)?;
        let eligible = status.lifecycle_phase == JointV3LifecyclePhase::Active
            && !status.has_uncertain_items
            && !cloud::owned_root(&ws_canon).unwrap_or(false)
            && !cloud::explorer_registered(&ws_canon).unwrap_or(false);
        return Ok(json!({
            "schema": 1,
            "action": "join",
            "status": if eligible { "planned_only" } else { "held" },
            "eligible": eligible,
            "lifecycle_phase": status.lifecycle_phase,
            "proof_kind": normalized_kind,
            "base_vector": base_entries,
            "mutated": false
        }));
    }

    let mut owner = JointV3RootOwner::open_existing_root(&state_canon, &root_canon)?;
    let binding = owner.explicit_join_workspace(
        &ws_canon,
        &normalized_kind,
        proof_state_canon.as_deref(),
    )?;

    let Some(path) = rel_path else {
        return Ok(json!({
            "schema": 1,
            "action": "join",
            "status": "joined_only",
            "binding": binding,
            "mutated": true
        }));
    };

    owner.connect_cf()?;
    let publish_res = match normalized_kind.as_str() {
        "policy_unpacked" => {
            let target = root_canon.join(path.replace('/', "\\"));
            owner.publish_projected_policy_only(&target, &base_entries, None)
        }
        "marker2_manual" => {
            let ps = proof_state_canon
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("--proof-state required for marker2-manual"))?;
            let master = read_managed_master()?;
            owner.publish_manual_packed_with_vector(ps, &ws_canon, path, &master, &base_entries, None)
        }
        "marker2_folder" => {
            let ps = proof_state_canon
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("--proof-state required for marker2-folder"))?;
            let master = read_managed_master()?;
            owner.publish_folder_packed_with_vector(ps, &ws_canon, path, &master, &base_entries, None)
        }
        "marker2_replaced" => {
            let ps = proof_state_canon
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("--proof-state required for marker2-replaced"))?;
            let master = read_managed_master()?;
            owner.publish_replaced_packed_with_vector(ps, &ws_canon, path, &master, &base_entries, None)
        }
        "marker4_streaming" => {
            let ps = proof_state_canon
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("--proof-state required for marker4-streaming"))?;
            let master = read_managed_master()?;
            let gen = expected_generation
                .ok_or_else(|| anyhow::anyhow!("--generation required for marker4-streaming"))?;
            let secret_owned = read_optional_v4_content_secret();
            let secret_ref = secret_owned
                .as_ref()
                .map(|(pw, salt)| (pw.as_str(), salt.as_deref()));
            owner.publish_streaming_v4_with_vector(
                ps,
                &ws_canon,
                path,
                gen,
                &master,
                secret_ref,
                require_split,
                &base_entries,
                None,
            )
        }
        other => bail!("unsupported --proof-kind '{other}'"),
    };
    let disconnect_res = owner.disconnect_cf();
    let receipt = publish_res?;
    disconnect_res?;

    Ok(json!({
        "schema": 1,
        "action": "join",
        "status": "acknowledged",
        "root_fqid": owner.root_fqid(),
        "binding": binding,
        "receipt": receipt,
        "mutated": true
    }))
}

pub fn cli_stop(state_dir: &Path, sync_root: &Path, execute: bool) -> Result<Value> {
    let state_canon = state_dir.canonicalize().context("canonicalize --state")?;
    let root_canon = sync_root.canonicalize().context("canonicalize --root")?;
    if !execute {
        let status = JointV3RootOwner::inspect_root_status(&state_canon, &root_canon)?;
        let eligible = status.lifecycle_phase == JointV3LifecyclePhase::Active
            && !status.has_uncertain_items;
        return Ok(json!({
            "schema": 1,
            "action": "stop",
            "status": if eligible { "planned_only" } else { "held" },
            "eligible": eligible,
            "lifecycle_phase": status.lifecycle_phase,
            "mutated": false
        }));
    }
    let owner = JointV3RootOwner::open_existing_root(&state_canon, &root_canon)?;
    let receipt = owner.stop_root()?;
    Ok(json!({
        "schema": 1,
        "action": "stop",
        "status": "stopped",
        "receipt": receipt,
        "mutated": true
    }))
}

pub fn cli_rearm(
    state_dir: &Path,
    sync_root: &Path,
    expected_previous_epoch: &str,
    expected_generation: &str,
    connect_check: bool,
    execute: bool,
) -> Result<Value> {
    let state_canon = state_dir.canonicalize().context("canonicalize --state")?;
    let root_canon = sync_root.canonicalize().context("canonicalize --root")?;
    if !execute {
        let status = JointV3RootOwner::inspect_root_status(&state_canon, &root_canon)?;
        let eligible = matches!(
            status.lifecycle_phase,
            JointV3LifecyclePhase::StoppedRearmEligible | JointV3LifecyclePhase::Active
        ) && status.credential_bound
            && status.owner_epoch_hex.as_deref() == Some(expected_previous_epoch)
            && status.stored_generation_hex.as_deref() == Some(expected_generation)
            && status.live_generation_hex.as_deref() == Some(expected_generation);
        return Ok(json!({
            "schema": 1,
            "action": "rearm",
            "status": if eligible { "planned_only" } else { "held" },
            "eligible": eligible,
            "lifecycle_phase": status.lifecycle_phase,
            "mutated": false
        }));
    }
    let cred = read_lifecycle_credential()?;
    let mut owner = JointV3RootOwner::rearm_root(
        &state_canon,
        &root_canon,
        expected_previous_epoch,
        expected_generation,
        &cred,
    )?;
    let mut cf_connect_verified = false;
    if connect_check {
        owner.connect_cf()?;
        let live = observe_joint_v3_registration(&root_canon)?
            .ok_or_else(|| anyhow::anyhow!("Joint V3 registration vanished during rearm connect check"))?;
        ensure!(
            live.generation == owner.registration_generation(),
            "Joint V3 generation drifted during rearm connect check"
        );
        owner.disconnect_cf()?;
        cf_connect_verified = true;
    }
    Ok(json!({
        "schema": 1,
        "action": "rearm",
        "status": "rearmed",
        "root_physical_id": owner.root_physical_id(),
        "root_fqid": owner.root_fqid(),
        "registration_generation_hex": owner.registration_generation_hex(),
        "previous_owner_epoch_hex": expected_previous_epoch,
        "owner_epoch_hex": owner.owner_epoch_hex(),
        "generation_seq": owner.generation_seq(),
        "cf_connect_verified": cf_connect_verified,
        "mutated": true
    }))
}

pub fn cli_retire(
    state_dir: &Path,
    sync_root: &Path,
    expected_previous_epoch: Option<&str>,
    expected_generation: Option<&str>,
    execute: bool,
) -> Result<Value> {
    let state_canon = state_dir.canonicalize().context("canonicalize --state")?;
    let root_canon = sync_root.canonicalize().context("canonicalize --root")?;
    let status = JointV3RootOwner::inspect_root_status(&state_canon, &root_canon)?;
    if !execute {
        let eligible = matches!(
            status.lifecycle_phase,
            JointV3LifecyclePhase::Active | JointV3LifecyclePhase::StoppedRearmEligible
        ) && !status.has_uncertain_items;
        return Ok(json!({
            "schema": 1,
            "action": "retire",
            "status": if eligible { "planned_only" } else { "held" },
            "eligible": eligible,
            "lifecycle_phase": status.lifecycle_phase,
            "mutated": false
        }));
    }

    let owner = match status.lifecycle_phase {
        JointV3LifecyclePhase::Active => {
            JointV3RootOwner::open_existing_root(&state_canon, &root_canon)?
        }
        JointV3LifecyclePhase::StoppedRearmEligible => {
            let prev_epoch = expected_previous_epoch.ok_or_else(|| {
                anyhow::anyhow!(
                    "retiring a Stopped Joint V3 root requires --expected-previous-epoch"
                )
            })?;
            let gen = expected_generation.ok_or_else(|| {
                anyhow::anyhow!("retiring a Stopped Joint V3 root requires --expected-generation")
            })?;
            let cred = read_lifecycle_credential()?;
            JointV3RootOwner::rearm_root(&state_canon, &root_canon, prev_epoch, gen, &cred)?
        }
        other => {
            bail!("Joint V3 retire HOLD: root is in lifecycle phase '{other:?}'");
        }
    };
    let receipt = owner.retire_and_unregister()?;
    Ok(json!({
        "schema": 1,
        "action": "retire",
        "status": "retired",
        "receipt": receipt,
        "mutated": true
    }))
}

pub fn cli_rejoin(
    state_dir: &Path,
    sync_root: &Path,
    expected_previous_generation: &str,
    expected_previous_epoch: &str,
    execute: bool,
) -> Result<Value> {
    let state_canon = state_dir.canonicalize().context("canonicalize --state")?;
    let root_canon = sync_root.canonicalize().context("canonicalize --root")?;
    if !execute {
        let status = JointV3RootOwner::inspect_root_status(&state_canon, &root_canon)?;
        let eligible = status.lifecycle_phase == JointV3LifecyclePhase::RetiredRejoinEligible
            && status.credential_bound
            && !status.live_v2_or_legacy_detected
            && !status.live_v3_qualified
            && status.stored_generation_hex.as_deref() == Some(expected_previous_generation)
            && status.owner_epoch_hex.as_deref() == Some(expected_previous_epoch);
        return Ok(json!({
            "schema": 1,
            "action": "rejoin",
            "status": if eligible { "planned_only" } else { "held" },
            "eligible": eligible,
            "lifecycle_phase": status.lifecycle_phase,
            "mutated": false
        }));
    }
    let cred = read_lifecycle_credential()?;
    let owner = JointV3RootOwner::rejoin_retired_root(
        &state_canon,
        &root_canon,
        expected_previous_generation,
        expected_previous_epoch,
        &cred,
    )?;
    let query = cloud::shell_query_sync_root(&root_canon)?;
    Ok(json!({
        "schema": 1,
        "action": "rejoin",
        "status": "rejoined",
        "root_physical_id": owner.root_physical_id(),
        "root_fqid": owner.root_fqid(),
        "previous_registration_generation_hex": expected_previous_generation,
        "registration_generation_hex": owner.registration_generation_hex(),
        "previous_owner_epoch_hex": expected_previous_epoch,
        "owner_epoch_hex": owner.owner_epoch_hex(),
        "generation_seq": owner.generation_seq(),
        "definitions": query.by_id_property_ids,
        "mutated": true
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_base_vector_csv_accepts_empty_and_omitted_default_plus_and_rejects_id5_id7() {
        assert_eq!(parse_final_base_vector_csv("").unwrap(), vec![]);
        assert_eq!(parse_final_base_vector_csv("   ").unwrap(), vec![]);
        assert_eq!(
            parse_final_base_vector_csv("3:241,4:242,6:244").unwrap(),
            vec![(3, 241), (4, 242), (6, 244)]
        );
        assert_eq!(
            parse_final_base_vector_csv("1:231").unwrap(),
            vec![(1, 231)]
        );
        assert_eq!(
            parse_final_base_vector_csv("2:232").unwrap(),
            vec![(2, 232)]
        );
        assert_eq!(
            parse_final_base_vector_csv("2:233,3:241").unwrap(),
            vec![(2, 233), (3, 241)]
        );
        assert_eq!(
            parse_final_base_vector_csv("1:202,3:241,4:242").unwrap(),
            vec![(1, 202), (3, 241), (4, 242)]
        );
        // Reject ID5 and ID7 in base vector (must come only from live proofs!)
        assert!(parse_final_base_vector_csv("3:241,5:243").is_err());
        assert!(parse_final_base_vector_csv("3:241,7:245").is_err());
        // Reject excluded mixed with others, unsorted, or unknown tuples
        assert!(parse_final_base_vector_csv("1:231,3:241").is_err());
        assert!(parse_final_base_vector_csv("4:242,3:241").is_err());
        assert!(parse_final_base_vector_csv("3:999").is_err());
    }
}
