//! WPS Cloud Drive storage and bidirectional synchronization.
//!
//! The protocol client, cookie jar helpers, inspection helpers and cloudpush
//! probe now live in the reusable [`wps365_sdk`] crate and are re-exported here
//! so existing CloudSync call sites and tests keep working unchanged.
//!
//! CloudSync keeps its desktop-specific sync orchestration in [`sync`] because
//! it integrates Windows Cloud Filter Files-On-Demand placeholders, local
//! exclusion rules and the agent's pause/detach protocol. Every WPS protocol
//! call it makes goes through the SDK's [`WpsClient`]. The SDK also exposes a
//! standalone two-way sync engine (`wps365_sdk::Syncer`) for other consumers.

pub use wps365_sdk::{client, cloudpush, cookie, ops};
pub use wps365_sdk::client::{
    parse_folders, ApiError, Download, LoginInfo, WpsClient, WpsFile, WpsHistoryEntry,
    WpsIdentity, WpsRecycleEntry, WpsRecycleScan, WpsRecycleTarget, WpsSpace,
};

mod explorer_progress;
mod local_replace_guard;
// Prospective proof model only; no active sync route or index migration.
#[allow(dead_code)]
mod path_policy_provenance;
// Detached append-only remote head model; no provider mutation caller.
#[allow(dead_code)]
mod append_only_heads;
pub mod controlled_path_policy;
pub mod remote_data_pack;
pub mod remote_preview_pack;
pub mod recycle;
pub mod sync;
pub mod startup;
pub mod media;

#[doc(hidden)]
pub mod fresh_scope_test_entry;
pub use sync::{detach, Options as WpsSyncOptions, WpsSync};

/// Static protocol advertisement, not current selected-workspace evidence.
/// The ordinary SDK list endpoint is account/corporation scoped; client-side
/// parent/group filtering does not qualify workspace native trash inventory.
/// Official KSO-1 deleted-file ID reads are a different auth/ID contract and
/// are not implemented by this ordinary session. Never send its credentials
/// to that endpoint or infer native purge/restore from raw receipt metadata.
pub fn provider_recycle_capability()->cloudsync_base::remote_recycle::RecycleAdvertisement{
    use cloudsync_base::remote_recycle::{NativeRecyclePresence,RecycleOpEvidence,RecycleOperations,RecycleAdvertisement};
    RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:RecycleOperations{
        send:RecycleOpEvidence::Advertised,list:RecycleOpEvidence::Advertised,
        preview:RecycleOpEvidence::Unknown,restore:RecycleOpEvidence::Advertised,
        permanent_delete:RecycleOpEvidence::Unknown,purge:RecycleOpEvidence::Unknown,
    }}
}

#[cfg(test)]
#[test]
fn wps_native_recycle_protocol_is_not_selected_workspace_qualification(){
    use cloudsync_base::remote_recycle as r;
    let ad=provider_recycle_capability();let scope=[1;32];
    assert_eq!(ad.native_presence,r::NativeRecyclePresence::Present);
    assert_eq!(ad.operations.list,r::RecycleOpEvidence::Advertised);
    // Corporate listing or a known ID alone is not a selected-workspace
    // qualification; no remote request or fabricated empty result.
    for strategy in [r::RecycleStrategy::ProviderDefault,r::RecycleStrategy::NativeProvider,r::RecycleStrategy::MoveToOwnedTrash]{
        let status=r::recycle_status_for_strategy(false,scope,ad,None,None,strategy,Some(true),r::RecycleViewOrigin::NativeScopedInventory);
        assert_eq!(status.view,r::RecycleViewOrigin::Unavailable);
        assert_ne!(status.effective_enabled,Some(true));
        assert!(!status.can_toggle_on&&!status.can_select_native&&!status.can_select_managed);
        assert!(!status.native_operations.can_purge_scope(true,status.view));
        assert_ne!(status.native_operations.restore,r::RecycleOpEvidence::Qualified);
        assert_ne!(status.native_operations.permanent_delete,r::RecycleOpEvidence::Qualified);
    }
}
