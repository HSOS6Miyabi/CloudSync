//! What the WPS side states about its data packs and about the scope of its rules.
use anyhow::{bail, Result};
use cloudsync_base::model;
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const DEFAULT_MAX_MEMBER_RANGE_BYTES: u64 = 4 * 1024 * 1024;
pub const WPS_ORDINARY_DATA_PACK_WRITER_HOLD: &str =
    "WPS ordinary Data Pack writer/GC HOLD: WPS OpenAPI v5 lacks proven server-side atomic conditional create/move/CAS; append-only head observation is read-only qualification, never atomic CAS";
/// Truthful capability descriptor for ordinary WPS Data Packing.
/// Read/hydrate through shared `PackStore` + `read_bound_data_record` is
/// qualified; uncertified writer and physical GC stay explicitly HOLD.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WpsOrdinaryDataPackCapabilities {
    pub experimental: bool,
    pub domain_data_only: bool,
    pub strict_206_range_read: bool,
    pub max_member_range_bytes: u64,
    pub zero_full_pack_download: bool,
    pub zero_whole_source_copy: bool,
    pub authenticated_folder_chain_binding: bool,
    pub full_ancestor_chain_fence: bool,
    pub durable_state_db_anchor: bool,
    pub memory_hard_scrypt_kdf: bool,
    pub independent_disk_inode_readback: bool,
    pub append_only_two_round_head_observation: bool,
    pub read_qualified: bool,
    pub hydrate_qualified: bool,
    pub writer_qualified: bool,
    pub atomic_provider_cas: bool,
    pub physical_gc_qualified: bool,
}
pub const fn ordinary_data_pack_capabilities() -> WpsOrdinaryDataPackCapabilities {
    WpsOrdinaryDataPackCapabilities {
        experimental: true,
        domain_data_only: true,
        strict_206_range_read: true,
        max_member_range_bytes: DEFAULT_MAX_MEMBER_RANGE_BYTES,
        zero_full_pack_download: true,
        zero_whole_source_copy: true,
        authenticated_folder_chain_binding: true,
        full_ancestor_chain_fence: true,
        durable_state_db_anchor: true,
        memory_hard_scrypt_kdf: true,
        independent_disk_inode_readback: true,
        append_only_two_round_head_observation: true,
        read_qualified: true,
        hydrate_qualified: true,
        writer_qualified: false,
        atomic_provider_cas: false,
        physical_gc_qualified: false,
    }
}
/// Explicit writer qualification gate: ordinary WPS currently has no proven
/// server-side atomic conditional move/CAS, so live ordinary Data Pack
/// publishing MUST fail closed with an explicit HOLD.
#[inline]
pub fn require_ordinary_writer_qualified() -> Result<()> {
    bail!(WPS_ORDINARY_DATA_PACK_WRITER_HOLD)
}
pub const WPS_ORDINARY_DATA_PACK_GC_HOLD: &str =
    "WPS ordinary Data Pack physical GC HOLD: WPS OpenAPI v5 lacks proven server-side atomic conditional CAS and immutable versioned exact-VersionId permanent delete; physical pack deletion stays HOLD";
#[inline]
pub fn require_ordinary_gc_qualified() -> Result<()> {
    use anyhow::Context;
    cloudsync_formats::immutable_pack::require_pack_gc_authority(None).context(WPS_ORDINARY_DATA_PACK_GC_HOLD)
}

pub fn permits_processor_rule(state:&Path, relative:&str)->Result<bool>{
    if model::has_reserved_dot_segment(relative){return Ok(false)}
    let db_path=state.join("wps-sync.db");
    if !db_path.try_exists()?{return Ok(true)} // pre-configuration before initial connection
    let db=Connection::open_with_flags(&db_path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let stored:Option<String>=db.query_row(
        "SELECT value FROM wps_meta WHERE key='display_roots_v1'",[],|row|row.get(0)
    ).optional()?;
    let Some(stored)=stored else{return Ok(false)};
    let roots:Vec<String>=serde_json::from_str(&stored)?;
    let prefix=relative.split('/').next().unwrap_or_default().to_lowercase();
    Ok(roots.iter().any(|r|r.to_lowercase()==prefix))
}
