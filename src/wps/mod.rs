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
pub mod remote_preview_pack;
pub mod recycle;
pub mod sync;
pub mod startup;
pub mod media;

#[doc(hidden)]
pub mod fresh_scope_test_entry;
pub use sync::{detach, Options as WpsSyncOptions, WpsSync};
