//! The storage client, with the data packs and split uploads that the Direct route
//! keeps in an S3 store.
pub use cloudsync_store::remote_store::*;
#[path="s3_data_pack_scope.rs"]
pub mod s3_data_pack_scope;
#[path="direct_s3_pack_split.rs"]
pub mod direct_s3_pack_split;
#[path="s3_qualified_pack_gc.rs"]
pub mod s3_qualified_pack_gc;
