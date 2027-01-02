//! Durable stages of an upload to this server. The index recovers them and the
//! storage policy counts them; the server itself is in `cloudsync`.
use crate::index::Mutation;
use cloudsync_base::model::{valid_hash,valid_path,Manifest};
use anyhow::{ensure,Result};
use serde::{Deserialize,Serialize};

#[derive(Serialize,Deserialize,Clone)]
pub struct Upload{pub mutation:Mutation,pub manifest:Manifest}
// Unknown or oversized historical descriptions are retained. Bound matches
// the normal upload request body limit, not a new API restriction.
pub const UPLOAD_DESCRIPTION_LIMIT:u64=64*1024*1024;
pub fn expired_upload_description(raw:&[u8],id:&str)->Result<()>{
    ensure!((raw.len() as u64)<=UPLOAD_DESCRIPTION_LIMIT,"upload description exceeds bound");
    let u:Upload=serde_json::from_slice(raw)?;
    ensure!(valid_hash(id)&&u.mutation.id==id&&valid_path(&u.mutation.path)&&u.mutation.entry.valid()
        &&u.manifest.valid()&&u.manifest.entry().same(&u.mutation.entry),"upload description identity differs");
    Ok(())
}
#[cfg(any(windows,target_os="linux",target_os="macos"))]
#[path="server_single_stage_intent.rs"]
pub mod server_single_stage_intent;
#[cfg(windows)]
#[path="server_single_stage.rs"]
pub mod server_single_stage;
#[cfg(any(target_os="linux",target_os="macos"))]
#[path="server_single_stage_unix.rs"]
pub mod server_single_stage;
#[cfg(windows)]
#[path="server_replacement_stage.rs"]
pub mod server_replacement_stage;

#[path="server_upload_state.rs"]
pub mod server_upload_state;
