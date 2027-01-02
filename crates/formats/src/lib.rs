//! Stored formats above the lowest layer: immutable packs, chunks of large files,
//! previews and repository keys. They need neither a storage client nor an index.
//! Items hidden from the documentation serve the engine crates and are not part
//! of the public interface of `cloudsync`.
pub mod desktop_preview;
pub mod immutable_pack;
#[cfg(test)] mod large_file_chunk_capacity_v2_model;
#[cfg(windows)] #[doc(hidden)] pub mod large_file_chunk_decode_v2;
#[cfg(windows)] #[doc(hidden)] pub mod large_file_chunk_external_root_v2;
#[cfg(windows)] pub mod large_file_chunk_local;
pub mod large_file_chunk_manifest_v2;
pub mod large_file_chunk_policy;
#[cfg(windows)] #[doc(hidden)] pub mod large_file_chunk_prepare_v2;
#[cfg(windows)] #[doc(hidden)] pub mod large_file_chunk_read_v2;
#[cfg(windows)] pub mod large_file_streaming_chunk;
#[cfg(windows)] #[doc(hidden)] pub mod managed_streaming_catalog_v4_model;
#[doc(hidden)] pub mod pack_maintenance;
#[doc(hidden)] pub mod packed_catalog_read;
pub mod preview_pack;
pub mod repository_key_codec;
#[doc(hidden)] pub mod s3_data_pack_head;
#[doc(hidden)] pub mod stale_stages;
pub mod streaming_object;
