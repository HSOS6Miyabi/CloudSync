use anyhow::Result;
use std::path::Path;
use crate::model::Entry;
#[derive(Clone,Debug)]
pub struct ResticInfo{
    pub reference:crate::restic::Reference,pub clean:bool,pub pinned:i32,pub on_disk:u64,
}
#[cfg(not(windows))]
pub fn restic_placeholder(_:&Path)->Result<Option<ResticInfo>>{Ok(None)}
#[cfg(not(windows))]
pub fn excluded_placeholder(_:&Path)->Result<bool>{Ok(false)}
#[cfg(windows)]
#[path="cloud_windows.rs"]
mod windows;
#[cfg(windows)]
pub use windows::*;
#[cfg(not(windows))]
pub fn placeholder(_: &Path)->Result<Option<Entry>>{Ok(None)}
#[cfg(not(windows))]
pub fn placeholder_at(_: &Path,_:&str)->Result<Option<Entry>>{Ok(None)}
#[cfg(not(windows))]
pub fn is_placeholder(_: &Path)->bool{false}
#[cfg(not(windows))]
pub struct Provider;
#[cfg(not(windows))]
impl Provider{
    pub fn start(_: &Path,_:String,_:String)->Result<Self>{anyhow::bail!("Cloud Filter requires Windows")}
    pub fn install(&self,_:&Path,_:&str,_:&Entry,_:&Entry)->Result<bool>{Ok(false)}
    pub fn mark(&self,_:&Path,_:&str,_:&Entry)->Result<()>{Ok(())}
    pub fn status(&self,_:i32){}
    pub fn disconnect(&mut self)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
    pub fn service_policy(&self,_:&crate::model::Workspace,_:&crate::observer::Scan,_:&crate::exclusions::Rules,_:&crate::index::Index)->Result<()>{Ok(())}
    pub fn release_requests(&self,_:&crate::model::Workspace,_:&crate::index::Index,_:&crate::exclusions::Rules)->Result<()>{Ok(())}
}

#[cfg(not(windows))]
pub fn owned_root(_: &Path)->Result<bool>{Ok(false)}
#[cfg(not(windows))]
pub fn revert_tree(_: &Path,_:bool)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
#[cfg(not(windows))]
pub fn hydrate_tree(_: &Path)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
#[cfg(not(windows))]
pub fn ensure_plain_tree(_: &Path)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
#[cfg(not(windows))]
pub fn unregister(_: &Path)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}
#[cfg(not(windows))]
pub fn detach(_: &Path,_:Option<String>,_:Option<String>)->Result<()>{anyhow::bail!("Cloud Filter requires Windows")}

#[cfg(not(windows))]
pub fn check_agent_idle()->Result<()>{anyhow::bail!("Windows installer maintenance requires Windows")}
#[cfg(not(windows))]
pub fn prepare_uninstall()->Result<()>{anyhow::bail!("Windows installer maintenance requires Windows")}

#[cfg(not(windows))]
pub fn expose_placeholders()->Result<()>{Ok(())}
