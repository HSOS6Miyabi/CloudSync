//! Independent explicit local managed repository candidate. No discovery or legacy
//! adoption, no production registration, no garbage collection. Requires exclusive
//! control of the directory by the configured account; not a sandbox against
//! another process running under that account.
use anyhow::{ensure,Context,Result};
use std::{fs::{self,File},io::{Read,Seek,SeekFrom,Write},path::{Path,PathBuf}};
use serde::{Serialize,Deserialize};
use crate::{allow_roots::Binding,immutable_pack::{PackStore,PackInfo,PackClass},logical_object::ObjectRef,streaming_object::StreamingObjectStore,model::valid_path};
 #[cfg(windows)]
 #[path="large_file_chunk_local_admission_v2.rs"] mod local_chunk_admission_v2;
 #[cfg(windows)]
 #[path="managed_split_catalog_v3.rs"] mod split_catalog_v3;
 #[cfg(windows)]
 #[path="managed_packed_catalog_successor.rs"] pub(crate) mod packed_catalog_successor;
 #[cfg(windows)]
 pub fn managed_packed_data_put_first(state:&Path,workspace:&Path,repository:&Path,paths:Vec<String>,format:crate::immutable_pack::Format,encrypted:bool,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::cli_put_first(state,workspace,repository,paths,format,encrypted,execute)}
 #[cfg(windows)]
 pub fn managed_packed_data_read_first(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::cli_read_first(state,path,output,execute)}
 #[cfg(windows)]
 pub fn managed_packed_data_put_folder_batch(state:&Path,workspace:&Path,repository:&Path,folder:String,leaves:Vec<String>,target:usize,format:crate::immutable_pack::Format,encrypted:bool,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::cli_put_batch(state,workspace,repository,folder,leaves,target,format,encrypted,execute)}
 #[cfg(windows)]
 pub fn managed_packed_data_read_batch_file(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::cli_read_batch(state,path,output,execute)}
 #[cfg(windows)]
 pub fn managed_packed_data_put_next(state:&Path,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::next_cli::cli_put_next(state,leaves,prior_catalog,prior_baseline,execute)}
 #[cfg(windows)]
 pub fn managed_packed_data_read_next(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::next_cli::cli_read_next(state,path,output,execute)}
 #[cfg(windows)]
 pub fn managed_packed_data_configure_scheduler(state:&Path,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::next_cli::cli_configure_scheduler(state,leaves,prior_catalog,prior_baseline,execute)}
 #[cfg(windows)]
 pub fn managed_packed_data_run_scheduler(state:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::next_cli::cli_run_scheduler(state,execute)}
#[cfg(windows)]
pub fn managed_packed_data_queue_ordinary(state:&Path,changed:Option<&str>,sibling:Option<&str>,ch:Option<&str>,bh:Option<&str>,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::next_cli::cli_queue_ordinary(state,changed,sibling,ch,bh,execute)}
#[cfg(windows)]
pub fn managed_packed_data_run_ordinary(state:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::next_cli::cli_run_ordinary(state,execute)}
#[cfg(windows)]
pub fn managed_packed_data_ordinary_status(state:&Path)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::next_cli::cli_ordinary_status(state)}
#[cfg(windows)]
pub fn managed_packed_data_enrollment_review(state:&Path)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::next_cli::cli_enrollment_review(state)}
#[cfg(windows)]
pub fn managed_packed_data_ordinary_control(state:&Path,action:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::next_cli::cli_ordinary_control(state,action,execute)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_capabilities()->serde_json::Value{packed_catalog_successor::fresh::desktop::desktop_capabilities()}
#[cfg(windows)]
pub fn managed_packed_data_desktop_init(state:&Path,workspace:&Path,repository:&Path,target:usize,format:crate::immutable_pack::Format,encrypted:bool,folder_rules:Option<&str>,interval_ms:u64,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::desktop::cli_desktop_init(state,workspace,repository,target,format,encrypted,folder_rules,interval_ms,execute)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_status(state:&Path)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::desktop::cli_desktop_status(state)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_control(state:&Path,action:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::desktop::cli_desktop_control(state,action,execute)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_run_once(state:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::desktop::cli_desktop_run_once(state,execute)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_daemon(state:&Path,interval_ms:Option<u64>,max_cycles:Option<u32>,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::desktop::cli_desktop_daemon(state,interval_ms,max_cycles,execute)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_resolve(state:&Path,action:&str,target:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::desktop::cli_desktop_resolve(state,action,target,execute)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_read(state:&Path,path:&str,output:&Path,generation:Option<u64>,from_tombstone:bool,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::desktop::cli_desktop_read(state,path,output,generation,from_tombstone,execute)}
 #[cfg(windows)]
 pub fn managed_packed_data_replace(state:&Path,changed:&str,sibling:&str,prior_catalog:&str,prior_baseline:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::next_cli::replacement_cli::cli_replace(state,changed,sibling,prior_catalog,prior_baseline,execute)}
 #[cfg(windows)]
 pub fn managed_packed_data_read_replaced(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");packed_catalog_successor::fresh::cli::batch::next_cli::replacement_cli::cli_read_replaced(state,path,output,execute)}
 #[cfg(windows)]
 pub use packed_catalog_successor::fresh::layout::CurrentPackedLayoutProof;
 #[cfg(windows)]
 pub(crate) use packed_catalog_successor::fresh::cli::with_current_manual_layout as with_current_manual_packed_layout;
 #[cfg(windows)]
 pub(crate) use packed_catalog_successor::fresh::cli::batch::next_cli::with_current_folder_layout as with_current_folder_packed_layout;
 #[cfg(windows)]
 pub(crate) use packed_catalog_successor::fresh::cli::batch::next_cli::replacement_cli::with_current_replacement_layout as with_current_replaced_packed_layout;
 #[cfg(windows)]
 pub use packed_catalog_successor::fresh::desktop::with_current_desktop_layout as with_current_marker2_desktop_layout;
 #[cfg(windows)]
 #[path="managed_streaming_catalog_v4_attachment.rs"] mod streaming_catalog_v4_attachment;
 #[cfg(windows)]
 pub(crate) use streaming_catalog_v4_attachment::CurrentV4LayoutProof;
 #[cfg(windows)]
 pub(crate) use streaming_catalog_v4_attachment::session::with_current_layout as with_current_streaming_v4_layout;
 #[cfg(windows)]
 pub(crate) use streaming_catalog_v4_attachment::session::with_current_layout_at_generation as with_current_streaming_v4_layout_at_generation;
 #[cfg(windows)]
 pub(crate) use streaming_catalog_v4_attachment::session::with_current_latest_layout as with_current_latest_streaming_v4_layout;
 #[cfg(windows)]
 pub fn managed_streaming_v4_init(state:&Path,workspace:&Path,repository:&Path,selected:&str,compression:&str,encrypt:bool,part:u64,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");
    streaming_catalog_v4_attachment::session::init(state,workspace,repository,selected,compression,encrypt,part,execute)
 }
 #[cfg(windows)]
 pub fn managed_streaming_v4_put_first(state:&Path,path:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::put_first(state,path,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_read_first(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::read_first(state,path,output,execute)}
   #[cfg(windows)]
 pub fn managed_streaming_v4_sync_next(state:&Path,path:&str,expected:u64,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::sync_next(state,path,expected,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_read_next(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::read_next(state,path,output,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_sync_third(state:&Path,path:&str,expected:u64,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::sync_third(state,path,expected,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_read_third(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::read_third(state,path,output,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_sync_generation(state:&Path,path:&str,expected:u64,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::sync_generation(state,path,expected,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_read_generation(state:&Path,path:&str,generation:Option<u64>,output:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::read_generation(state,path,generation,output,execute)}
   #[cfg(windows)]
 pub fn managed_streaming_v4_watch(state:&Path,path:&str,interval_seconds:u64,max_polls:u32,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::cli_watch(state,path,interval_seconds,max_polls,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_watch_with_limit(state:&Path,path:&str,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::cli_watch_with_limit(state,path,interval_seconds,max_polls,generation_limit,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_watch_control_init(state:&Path,control:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::cli_control_init(state,control,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_watch_control_path(state:&Path)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::cli_control_path(state)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_watch_control_request(state:&Path,control:&Path,action:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::cli_control_request(state,control,action,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_watch_control_status(state:&Path,control:&Path)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::cli_control_status(state,control)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_watch_controlled(state:&Path,path:&str,control:&Path,interval:u64,max_polls:u32,limit:u64,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::cli_watch_controlled(state,path,control,interval,max_polls,limit,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_watch_control_rearm_review(state:&Path,control:&Path)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::cli_control_rearm_review(state,control)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_watch_control_rearm_first(state:&Path,control:&Path,terminal:&str,catalog:&str,baseline:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::cli_control_rearm_first(state,control,terminal,catalog,baseline,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_watch_control_rearm_later_review(state:&Path,control:&Path,generation:u64)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::cli_control_rearm_later_review(state,control,generation)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_watch_control_rearm_later(state:&Path,control:&Path,generation:u64,terminal:&str,catalog:&str,baseline:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::cli_control_rearm_later(state,control,generation,terminal,catalog,baseline,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_ordinary_init(state:&Path,workspace:&Path,repository:&Path,selected:&str,compression:&str,encrypt:bool,part:u64,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_init(state,workspace,repository,selected,compression,encrypt,part,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_ordinary_enable(state:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_enable(state,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_ordinary_run(state:&Path,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_run(state,interval_seconds,max_polls,generation_limit,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_ordinary_start_background(state:&Path,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_start_background(state,interval_seconds,max_polls,generation_limit,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_ordinary_worker(state:&Path,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_worker(state,interval_seconds,max_polls,generation_limit,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_ordinary_control(state:&Path,action:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_control(state,action,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_ordinary_status(state:&Path)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_status(state)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_ordinary_reconcile_review(state:&Path)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_reconcile_review(state)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_ordinary_reconcile(state:&Path,expected_epoch:u64,expected_sequence:u64,expected_generation:u64,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_reconcile(state,expected_epoch,expected_sequence,expected_generation,execute)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_ordinary_rearm_review(state:&Path)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_rearm_review(state)}
 #[cfg(windows)]
 pub fn managed_streaming_v4_ordinary_rearm(state:&Path,expected_generation:u64,terminal:&str,catalog:&str,baseline:&str,source_digest:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_rearm(state,expected_generation,terminal,catalog,baseline,source_digest,execute)}
 #[cfg(windows)]
 pub fn managed_split_v3_init(state:&Path,workspace:&Path,repository:&Path,selected:Vec<String>,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");split_catalog_v3::attachment::selection::session::cli_init(state,workspace,repository,selected,execute)}
 #[cfg(windows)]
 pub fn managed_split_v3_init_with_part(state:&Path,workspace:&Path,repository:&Path,selected:Vec<String>,execute:bool,part:u64)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");split_catalog_v3::attachment::selection::session::cli_init_with_part(state,workspace,repository,selected,execute,part)}
 #[cfg(windows)]
 pub fn managed_split_v3_sync_first(state:&Path,path:&str,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");split_catalog_v3::attachment::selection::session::cli_sync_first(state,path,execute)}
 #[cfg(windows)]
 pub fn managed_split_v3_read_first(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{ensure!(cfg!(test),"registered CloudSync family route required");split_catalog_v3::attachment::selection::session::cold::cli_read_first(state,path,output,execute)}
#[cfg(windows)]
pub fn managed_split_v3_init_registered(preflight:crate::managed_local_profile::ManagedFamilyPreflight,selected:Vec<String>,execute:bool,part:u64)->Result<serde_json::Value>{split_catalog_v3::attachment::selection::session::cli_init_registered(preflight,selected,execute,part)}
#[cfg(windows)]
pub fn managed_split_v3_sync_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,execute:bool)->Result<serde_json::Value>{split_catalog_v3::attachment::selection::session::cli_sync_registered(family,path,execute)}
#[cfg(windows)]
pub fn managed_split_v3_read_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{split_catalog_v3::attachment::selection::session::cold::cli_read_registered(family,path,output,execute)}
#[cfg(windows)]
pub fn managed_packed_data_put_first_registered(preflight:crate::managed_local_profile::ManagedFamilyPreflight,select:Vec<String>,format:crate::immutable_pack::Format,encrypted:bool,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::cli_put_registered(preflight,select,format,encrypted,execute)}
#[cfg(windows)]
pub fn managed_packed_data_read_first_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::cli_read_registered(family,path,output,execute)}
#[cfg(windows)]
pub fn managed_packed_data_put_folder_batch_registered(preflight:crate::managed_local_profile::ManagedFamilyPreflight,folder:String,select:Vec<String>,target:usize,format:crate::immutable_pack::Format,encrypted:bool,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::cli_put_batch_registered(preflight,folder,select,target,format,encrypted,execute)}
#[cfg(windows)]
pub fn managed_packed_data_read_batch_file_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::cli_read_batch_registered(family,path,output,execute)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_init_registered(preflight:crate::managed_local_profile::ManagedFamilyPreflight,target:usize,format:crate::immutable_pack::Format,encrypted:bool,folder_rules:Option<&str>,interval_ms:u64,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::desktop::cli_desktop_init_registered(preflight,target,format,encrypted,folder_rules,interval_ms,execute)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_status_registered(family:crate::managed_local_profile::ManagedFamilyLease)->Result<serde_json::Value>{packed_catalog_successor::fresh::desktop::cli_desktop_status_registered(family)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_control_registered(family:crate::managed_local_profile::ManagedFamilyLease,action:&str,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::desktop::cli_desktop_control_registered(family,action,execute)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_run_once_registered(family:crate::managed_local_profile::ManagedFamilyLease,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::desktop::cli_desktop_run_once_registered(family,execute)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_daemon_registered(family:crate::managed_local_profile::ManagedFamilyLease,interval_ms:Option<u64>,max_cycles:Option<u32>,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::desktop::cli_desktop_daemon_registered(family,interval_ms,max_cycles,execute)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_resolve_registered(family:crate::managed_local_profile::ManagedFamilyLease,action:&str,target:&str,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::desktop::cli_desktop_resolve_registered(family,action,target,execute)}
#[cfg(windows)]
pub fn managed_packed_data_desktop_read_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,output:&Path,generation:Option<u64>,from_tombstone:bool,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::desktop::cli_desktop_read_registered(family,path,output,generation,from_tombstone,execute)}
#[cfg(windows)]
pub fn managed_packed_data_put_next_registered(family:crate::managed_local_profile::ManagedFamilyLease,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::next_cli::cli_put_next_registered(family,leaves,prior_catalog,prior_baseline,execute)}
#[cfg(windows)]
pub fn managed_packed_data_read_next_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::next_cli::cli_read_next_registered(family,path,output,execute)}
#[cfg(windows)]
pub fn managed_packed_data_configure_scheduler_registered(family:crate::managed_local_profile::ManagedFamilyLease,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::next_cli::cli_configure_scheduler_registered(family,leaves,prior_catalog,prior_baseline,execute)}
#[cfg(windows)]
pub fn managed_packed_data_run_scheduler_registered(family:crate::managed_local_profile::ManagedFamilyLease,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::next_cli::cli_run_scheduler_registered(family,execute)}
#[cfg(windows)]
pub fn managed_packed_data_queue_ordinary_registered(family:crate::managed_local_profile::ManagedFamilyLease,changed:Option<&str>,sibling:Option<&str>,ch:Option<&str>,bh:Option<&str>,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::next_cli::cli_queue_ordinary_registered(family,changed,sibling,ch,bh,execute)}
#[cfg(windows)]
pub fn managed_packed_data_run_ordinary_registered(family:crate::managed_local_profile::ManagedFamilyLease,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::next_cli::cli_run_ordinary_registered(family,execute)}
#[cfg(windows)]
pub fn managed_packed_data_ordinary_status_registered(family:crate::managed_local_profile::ManagedFamilyLease)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::next_cli::cli_ordinary_status_registered(family)}
#[cfg(windows)]
pub fn managed_packed_data_ordinary_control_registered(family:crate::managed_local_profile::ManagedFamilyLease,action:&str,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::next_cli::cli_ordinary_control_registered(family,action,execute)}
#[cfg(windows)]
pub fn managed_packed_data_enrollment_review_registered(family:crate::managed_local_profile::ManagedFamilyLease)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::next_cli::cli_enrollment_review_registered(family)}
#[cfg(windows)]
pub fn managed_packed_data_replace_registered(family:crate::managed_local_profile::ManagedFamilyLease,changed:&str,sibling:&str,prior_catalog:&str,prior_baseline:&str,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::next_cli::replacement_cli::cli_replace_registered(family,changed,sibling,prior_catalog,prior_baseline,execute)}
#[cfg(windows)]
pub fn managed_packed_data_read_replaced_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{packed_catalog_successor::fresh::cli::batch::next_cli::replacement_cli::cli_read_replaced_registered(family,path,output,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_init_registered(preflight:crate::managed_local_profile::ManagedFamilyPreflight,selected:&str,compression:&str,encrypt:bool,part:u64,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::init_registered(preflight,selected,compression,encrypt,part,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_put_first_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::put_first_registered(family,path,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_read_first_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::read_first_registered(family,path,output,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_sync_next_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,expected:u64,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::sync_next_registered(family,path,expected,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_read_next_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::read_next_registered(family,path,output,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_sync_third_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,expected:u64,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::sync_third_registered(family,path,expected,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_read_third_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::read_third_registered(family,path,output,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_sync_generation_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,expected:u64,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::sync_generation_registered(family,path,expected,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_read_generation_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,generation:Option<u64>,output:&Path,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::read_generation_registered(family,path,generation,output,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_watch_with_limit_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::cli_watch_registered(family,path,interval_seconds,max_polls,generation_limit,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_watch_control_path_registered(family:crate::managed_local_profile::ManagedFamilyLease)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::cli_control_path_registered(family)}
#[cfg(windows)]
pub fn managed_streaming_v4_watch_control_init_registered(family:crate::managed_local_profile::ManagedFamilyLease,control:&Path,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::cli_control_init_registered(family,control,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_watch_control_request_registered(family:crate::managed_local_profile::ManagedFamilyLease,control:&Path,action:&str,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::cli_control_request_registered(family,control,action,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_watch_control_status_registered(family:crate::managed_local_profile::ManagedFamilyLease,control:&Path)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::cli_control_status_registered(family,control)}
#[cfg(windows)]
pub fn managed_streaming_v4_watch_controlled_registered(family:crate::managed_local_profile::ManagedFamilyLease,path:&str,control:&Path,interval:u64,max_polls:u32,limit:u64,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::cli_watch_controlled_registered(family,path,control,interval,max_polls,limit,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_watch_control_rearm_review_registered(family:crate::managed_local_profile::ManagedFamilyLease,control:&Path)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::cli_control_rearm_review_registered(family,control)}
#[cfg(windows)]
pub fn managed_streaming_v4_watch_control_rearm_first_registered(family:crate::managed_local_profile::ManagedFamilyLease,control:&Path,terminal:&str,catalog:&str,baseline:&str,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::cli_control_rearm_first_registered(family,control,terminal,catalog,baseline,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_watch_control_rearm_later_review_registered(family:crate::managed_local_profile::ManagedFamilyLease,control:&Path,generation:u64)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::cli_control_rearm_later_review_registered(family,control,generation)}
#[cfg(windows)]
pub fn managed_streaming_v4_watch_control_rearm_later_registered(family:crate::managed_local_profile::ManagedFamilyLease,control:&Path,generation:u64,terminal:&str,catalog:&str,baseline:&str,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::cli_control_rearm_later_registered(family,control,generation,terminal,catalog,baseline,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_ordinary_init_registered(preflight:crate::managed_local_profile::ManagedFamilyPreflight,selected:&str,compression:&str,encrypt:bool,part:u64,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_init_registered(preflight,selected,compression,encrypt,part,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_ordinary_enable_registered(family:crate::managed_local_profile::ManagedFamilyLease,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_enable_registered(family,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_ordinary_run_registered(family:crate::managed_local_profile::ManagedFamilyLease,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_run_registered(family,interval_seconds,max_polls,generation_limit,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_ordinary_worker_registered(family:crate::managed_local_profile::ManagedFamilyLease,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_worker_registered(family,interval_seconds,max_polls,generation_limit,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_ordinary_control_registered(family:crate::managed_local_profile::ManagedFamilyLease,action:&str,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_control_registered(family,action,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_ordinary_status_registered(family:crate::managed_local_profile::ManagedFamilyLease)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_status_registered(family)}
#[cfg(windows)]
pub fn managed_streaming_v4_ordinary_reconcile_review_registered(family:crate::managed_local_profile::ManagedFamilyLease)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_reconcile_review_registered(family)}
#[cfg(windows)]
pub fn managed_streaming_v4_ordinary_reconcile_registered(family:crate::managed_local_profile::ManagedFamilyLease,expected_epoch:u64,expected_sequence:u64,expected_generation:u64,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_reconcile_registered(family,expected_epoch,expected_sequence,expected_generation,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_ordinary_rearm_review_registered(family:crate::managed_local_profile::ManagedFamilyLease)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_rearm_review_registered(family)}
#[cfg(windows)]
pub fn managed_streaming_v4_ordinary_rearm_registered(family:crate::managed_local_profile::ManagedFamilyLease,expected_generation:u64,terminal:&str,catalog:&str,baseline:&str,source_digest:&str,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_rearm_registered(family,expected_generation,terminal,catalog,baseline,source_digest,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_ordinary_start_registered(family:crate::managed_local_profile::ManagedFamilyLease,profile:&str,storage:&Path,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_start_registered(family,profile,storage,interval_seconds,max_polls,generation_limit,execute)}
#[cfg(windows)]
pub fn managed_streaming_v4_ordinary_worker_launch_registered(family:crate::managed_local_profile::ManagedFamilyLease,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool,launch_token:String)->Result<serde_json::Value>{streaming_catalog_v4_attachment::session::watch::ordinary::cli_ordinary_worker_launch_registered(family,interval_seconds,max_polls,generation_limit,execute,launch_token)}
const MANIFEST_MAX:usize=16*1024*1024+65536;
const PACK_MAX:u64=32*1024*1024;
const RANGE_MAX:u64=9*1024*1024;
const CHILDREN:[&str;5]=["logical","packs","pack-generations","catalog-generations","proposals"];
#[cfg(all(test,windows))]
std::thread_local!{
 static FIXTURE_ORIGINAL_ACCESS_ATTEMPTS:std::cell::Cell<usize>=const{std::cell::Cell::new(0)};
 static FIXTURE_PREVIEW_RANGE_ATTEMPTS:std::cell::Cell<usize>=const{std::cell::Cell::new(0)};
 static FIXTURE_CATALOG_READ_ATTEMPTS:std::cell::Cell<usize>=const{std::cell::Cell::new(0)};
}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
pub struct PreviewAccessTelemetry{
 pub original_open_attempts:u64,
 pub original_bytes_read:u64,
 pub pack_range_requests:u64,
 pub pack_range_bytes_read:u64,
 pub manifest_reads:u64,
 pub manifest_bytes_read:u64,
}
static TELEMETRY_ORIGINAL_OPENS:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
static TELEMETRY_ORIGINAL_BYTES:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
static TELEMETRY_PACK_RANGE_REQS:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
static TELEMETRY_PACK_RANGE_BYTES:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
static TELEMETRY_MANIFEST_READS:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
static TELEMETRY_MANIFEST_BYTES:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
pub fn reset_preview_access_telemetry(){
 use std::sync::atomic::Ordering::SeqCst;
 TELEMETRY_ORIGINAL_OPENS.store(0,SeqCst);
 TELEMETRY_ORIGINAL_BYTES.store(0,SeqCst);
 TELEMETRY_PACK_RANGE_REQS.store(0,SeqCst);
 TELEMETRY_PACK_RANGE_BYTES.store(0,SeqCst);
 TELEMETRY_MANIFEST_READS.store(0,SeqCst);
 TELEMETRY_MANIFEST_BYTES.store(0,SeqCst);
}
pub fn preview_access_telemetry()->PreviewAccessTelemetry{
 use std::sync::atomic::Ordering::SeqCst;
 PreviewAccessTelemetry{
  original_open_attempts:TELEMETRY_ORIGINAL_OPENS.load(SeqCst),
  original_bytes_read:TELEMETRY_ORIGINAL_BYTES.load(SeqCst),
  pack_range_requests:TELEMETRY_PACK_RANGE_REQS.load(SeqCst),
  pack_range_bytes_read:TELEMETRY_PACK_RANGE_BYTES.load(SeqCst),
  manifest_reads:TELEMETRY_MANIFEST_READS.load(SeqCst),
  manifest_bytes_read:TELEMETRY_MANIFEST_BYTES.load(SeqCst),
 }
}
pub trait Authority{
 fn root(&self,_binding:&Binding,_repo_id:&str,_path:&Path)->bool{false}
 // Must be separately established for the exact local filesystem root; a
 // network or unverified provider must not infer this from ordinary file I/O.
 fn local_atomic(&self,_path:&Path)->bool{false}
 fn create_repository_root(&self,path:&Path)->Result<()>{fs::create_dir(path)?;Ok(())}
 fn object(&self,_binding:&Binding,_logical_id:&str,_logical_path:&str)->bool{false}
 // Pack manifests may describe the entire root: root-wide grant is mandatory.
 fn all_packs(&self,_binding:&Binding)->bool{false}
 // Distinct fresh packed-data repository admission, never inferred from old catalog grants.
 fn fresh_packed_data_catalog(&self,_binding:&Binding,_repo_id:&str,_path:&Path)->bool{false}

 // Root-wide directory catalog authority; history is separate from current path.
 fn catalog(&self,_binding:&Binding)->bool{false}
 fn history(&self,_binding:&Binding,_logical_id:&str,_logical_path:&str)->bool{false}
 // Explicit new restore authority, never inferred from ordinary rights.
 fn restore_deleted_file(&self,_binding:&Binding,_repo_id:&str,_logical_id:&str,_path:&str,_deleted_generation:u64)->bool{false}
 fn directory(&self,_binding:&Binding,_directory_id:&str,_logical_path:&str)->bool{false}
 // Explicit opt-in to authenticated virtual-root preview placement; not an object or directory grant.
 fn preview_root(&self,_binding:&Binding,_repo_id:&str)->bool{false}
}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct Marker{format:u32,binding:Binding,repo_id:String}
fn opaque(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn ordinary(p:&Path,dir:bool)->Result<fs::Metadata>{let m=fs::symlink_metadata(p)?;ensure!((if dir{m.is_dir()}else{m.is_file()})&&!m.file_type().is_symlink(),"unexpected file type");#[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"reparse point");}Ok(m)}
#[cfg(windows)]
fn id(p:&Path)->Result<String>{Ok(identity(p)?.0)}
/// Identity of an ordinary directory, from one open instead of one per question.
#[cfg(windows)]
fn dir_id(p:&Path)->Result<String>{let(id,dir)=identity(p)?;ensure!(dir,"unexpected file type");Ok(id)}
#[cfg(not(windows))]
fn dir_id(p:&Path)->Result<String>{ordinary(p,true)?;id(p)}
#[cfg(windows)]
fn identity(p:&Path)->Result<(String,bool)>{
 use std::os::windows::{fs::OpenOptionsExt,io::AsRawHandle};use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION,FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT};
 let f=fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
 let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
 if unsafe{GetFileInformationByHandle(f.as_raw_handle() as _,&mut info)}==0{return Err(std::io::Error::last_os_error().into())}
 ensure!(info.dwFileAttributes&0x400==0,"reparse point");
 Ok((format!("{:x}:{:x}:{:x}",info.dwVolumeSerialNumber,info.nFileIndexHigh,info.nFileIndexLow),info.dwFileAttributes&0x10!=0))
}
#[cfg(unix)]fn id(p:&Path)->Result<String>{use std::os::unix::fs::MetadataExt;let m=fs::symlink_metadata(p)?;ensure!(!m.file_type().is_symlink(),"symlink");Ok(format!("{}:{}",m.dev(),m.ino()))}
#[cfg(not(any(unix,windows)))]fn id(_:&Path)->Result<String>{anyhow::bail!("file identity unavailable")}
fn read_bytes(p:&Path,cap:usize)->Result<Vec<u8>>{let m=ordinary(p,false)?;ensure!(m.len()<=cap as u64,"metadata limit");let mut b=Vec::new();File::open(p)?.take(cap as u64+1).read_to_end(&mut b)?;ensure!(b.len()<=cap,"metadata limit");Ok(b)}
fn sync_parent(p:&Path)->Result<()>{#[cfg(unix)]{File::open(p)?.sync_all()?}#[cfg(not(unix))]let _=p;Ok(())}
fn digest_copy(source:&Path,cap:u64,to:&mut dyn Write)->Result<(String,u64)>{
 let meta=ordinary(source,false)?;ensure!(meta.len()<=cap,"object size");let before=id(source)?;let mut f=File::open(source)?;
 let(mut h,mut n,mut buf)=(blake3::Hasher::new(),0u64,[0;65536]);loop{let k=f.read(&mut buf)?;if k==0{break}n=n.checked_add(k as u64).context("size overflow")?;ensure!(n<=cap,"object size");to.write_all(&buf[..k])?;h.update(&buf[..k]);}
 ensure!(id(source)?==before&&n==meta.len(),"source changed");Ok((h.finalize().to_hex().to_string(),n))
}
#[cfg(windows)]
struct OwnedStageFile{path:PathBuf,file:Option<File>}
#[cfg(windows)]
impl OwnedStageFile{
 fn new_in(dir:&Path)->Result<Self>{
  let path=dir.join(format!(".staging-{}",uuid::Uuid::new_v4().simple()));
  let file=crate::managed_local_security::create_owned_staging_file(&path)?;
  Ok(Self{path,file:Some(file)})
 }
 fn path(&self)->&Path{&self.path}
 fn as_file(&self)->&File{self.file.as_ref().expect("owned stage handle")}
}
#[cfg(windows)]
impl Write for OwnedStageFile{
 fn write(&mut self,buf:&[u8])->std::io::Result<usize>{self.file.as_mut().expect("owned stage handle").write(buf)}
 fn flush(&mut self)->std::io::Result<()>{self.file.as_mut().expect("owned stage handle").flush()}
}
#[cfg(windows)]
impl Drop for OwnedStageFile{
 fn drop(&mut self){drop(self.file.take());let _=fs::remove_file(&self.path);}
}
fn create_verified(dst:&Path,source:&Path,hash:&str,size:u64,cap:u64,guard:impl Fn()->Result<()>)->Result<()>{
 create_verified_with(dst,hash,size,cap,guard,|stage|digest_copy(source,size,stage))
}
fn create_verified_with(dst:&Path,hash:&str,size:u64,cap:u64,guard:impl Fn()->Result<()>,produce:impl FnOnce(&mut dyn Write)->Result<(String,u64)>)->Result<()>{
 ensure!(opaque(hash)&&size<=cap,"invalid immutable reference");guard()?;let parent=dst.parent().context("parent")?;
 #[cfg(windows)] let mut stage=OwnedStageFile::new_in(parent)?;
 #[cfg(not(windows))] let mut stage=tempfile::Builder::new().prefix(".staging-").tempfile_in(parent)?;
 ensure!(produce(&mut stage)?==(hash.to_owned(),size),"source integrity");stage.as_file().sync_all()?;
 ensure!(digest_copy(stage.path(),size,&mut std::io::sink())?==(hash.to_owned(),size),"stage integrity");guard()?;
 #[cfg(windows)] crate::managed_local_security::clear_owned_generated_temp_attribute(stage.as_file())?;
 match fs::hard_link(stage.path(),dst){Ok(())=>{},Err(e)if e.kind()==std::io::ErrorKind::AlreadyExists=>{},Err(e)=>return Err(e.into())}
 drop(stage);
 guard()?;ensure!(digest_copy(dst,size,&mut std::io::sink())?==(hash.to_owned(),size),"immutable collision");sync_parent(parent)
}
fn gen(dir:&Path,n:u64)->PathBuf{dir.join(format!("generation-{n:020}"))}
fn latest(dir:&Path)->Result<u64>{let(mut max,mut count)=(0,0u64);for e in fs::read_dir(dir)?{let e=e?;let name=e.file_name();let s=name.to_str().context("invalid generation entry")?;
 if s.starts_with(".staging-"){ordinary(&e.path(),false)?;continue}
 let n=s.strip_prefix("generation-").context("unexpected generation entry")?;ensure!(n.len()==20&&n.bytes().all(|b|b.is_ascii_digit()),"invalid generation name");
 let n=n.parse::<u64>()?;ensure!(n>0,"zero generation");ordinary(&e.path(),false)?;max=max.max(n);count+=1;}ensure!(max==count,"generation gap");Ok(max)}
fn publish(dir:&Path,expected:u64,sealed:&[u8],cap:usize,guard:impl Fn()->Result<()>)->Result<()>{
 ensure!(!sealed.is_empty()&&sealed.len()<=cap,"metadata size");guard()?;ensure!(latest(dir)?==expected,"generation conflict");
 #[cfg(windows)] let mut stage=OwnedStageFile::new_in(dir)?;
 #[cfg(not(windows))] let mut stage=tempfile::Builder::new().prefix(".staging-").tempfile_in(dir)?;
 stage.write_all(sealed)?;stage.as_file().sync_all()?;guard()?;
 fs::hard_link(stage.path(),gen(dir,expected.checked_add(1).context("generation overflow")?))?;drop(stage);sync_parent(dir)
}
pub struct LocalManagedRepository<'a,A:Authority>{root:PathBuf,identity:String,marker:Marker,dirs:[String;5],authority:&'a A}
impl<'a,A:Authority> LocalManagedRepository<'a,A>{
 pub fn initialize(path:&Path,binding:Binding,repo_id:&str,authority:&'a A)->Result<Self>{
  ensure!(opaque(repo_id),"invalid repository ID");let parent=path.parent().context("parent")?;ordinary(parent,true)?;let leaf=path.file_name().context("repository name")?;
  let path=parent.canonicalize()?.join(leaf);ensure!(authority.root(&binding,repo_id,&path)&&authority.local_atomic(&path),"repository not authorized or filesystem capability unverified");
  authority.create_repository_root(&path)?; for child in CHILDREN{fs::create_dir(path.join(child))?;}
  let marker=Marker{format:1,binding:binding.clone(),repo_id:repo_id.to_owned()};let bytes=serde_json::to_vec(&marker)?;
  let mut f=fs::OpenOptions::new().write(true).create_new(true).open(path.join("repository.json"))?;f.write_all(&bytes)?;f.sync_all()?;drop(f);
  sync_parent(&path)?;Self::open(&path,binding,repo_id,authority)
 }
 pub fn open(path:&Path,binding:Binding,repo_id:&str,authority:&'a A)->Result<Self>{
  ensure!(opaque(repo_id),"invalid repository ID");ordinary(path,true)?;let root=path.canonicalize()?;
  ensure!(authority.root(&binding,repo_id,&root)&&authority.local_atomic(&root),"repository not authorized or filesystem capability unverified");let marker:Marker=serde_json::from_slice(&read_bytes(&root.join("repository.json"),8192)?)?;
  ensure!(marker==(Marker{format:1,binding,repo_id:repo_id.to_owned()}),"repository identity mismatch");
  let identity=id(&root)?;let mut dirs=[String::new(),String::new(),String::new(),String::new(),String::new()];for (i,c) in CHILDREN.iter().enumerate(){let p=root.join(c);ordinary(&p,true)?;dirs[i]=id(&p)?;}
  let repo=Self{root,identity,marker,dirs,authority};repo.check()?;Ok(repo)
 }
 fn check(&self)->Result<()>{
  ensure!(self.authority.root(&self.marker.binding,&self.marker.repo_id,&self.root)&&self.authority.local_atomic(&self.root),"repository authorization or capability revoked");
  ensure!(self.root.canonicalize()?==self.root&&dir_id(&self.root)?==self.identity,"repository path or identity changed");
  let marker:Marker=serde_json::from_slice(&read_bytes(&self.root.join("repository.json"),8192)?)?;ensure!(marker==self.marker,"repository marker changed");
  for (i,c) in CHILDREN.iter().enumerate(){ensure!(dir_id(&self.root.join(c))?==self.dirs[i],"repository child changed");}Ok(())
 }
 pub fn logical<'r>(&'r self,logical_id:&str,path:&str,create:bool,max_object:u64)->Result<LocalLogical<'r,'a,A>>{
  self.logical_access(logical_id,logical_id,path,path,create,max_object,false)
 }
 fn logical_access<'r>(&'r self,logical_id:&str,storage_id:&str,path:&str,auth_path:&str,create:bool,max_object:u64,historical:bool)->Result<LocalLogical<'r,'a,A>>{
  TELEMETRY_ORIGINAL_OPENS.fetch_add(1,std::sync::atomic::Ordering::SeqCst);
  #[cfg(all(test,windows))]
  FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.set(v.get()+1));
  self.check()?;ensure!(opaque(logical_id)&&opaque(storage_id)&&valid_path(path)&&valid_path(auth_path)&&max_object>0&&(if historical{!create&&self.authority.history(&self.marker.binding,logical_id,auth_path)}else{self.authority.object(&self.marker.binding,logical_id,auth_path)}),"logical object not authorized");
  let root=self.root.join("logical").join(storage_id);
  if create{match fs::create_dir(&root){Ok(())=>{fs::create_dir(root.join("objects"))?;fs::create_dir(root.join("generations"))?;sync_parent(&root)?},Err(e)if e.kind()==std::io::ErrorKind::AlreadyExists=>{},Err(e)=>return Err(e.into())}}
  ordinary(&root,true)?;let di=[root.clone(),root.join("objects"),root.join("generations")];let mut ids=[String::new(),String::new(),String::new()];for (i,p) in di.iter().enumerate(){ordinary(p,true)?;ids[i]=id(p)?;}
  let s=LocalLogical{repo:self,logical_id:logical_id.to_owned(),path:path.to_owned(),auth_path:auth_path.to_owned(),historical,max_object,di,ids};s.check()?;Ok(s)
 }
 pub fn latest_pack(&self)->Result<u64>{self.pack_guard()?;latest(&self.root.join("pack-generations"))}
 /// Identity of a stored pack file, or None if it does not exist.
 #[cfg(windows)]
 pub(crate) fn preview_pack_file_id(&self,pack:&str)->Result<Option<String>>{
  ensure!(opaque(pack),"invalid pack ID");let path=self.root.join("packs").join(pack);
  match fs::symlink_metadata(&path){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(None),Err(e)=>Err(e.into()),Ok(_)=>crate::managed_local_security::identity(&path,false).map(Some)}
 }
 /// Permanently removes one Preview pack. The file is opened exclusively,
 /// compared with its name, length, identity and content, and removed through
 /// that handle. Anything unexpected, including a reader, keeps it.
 #[cfg(windows)]
 pub(crate) fn remove_preview_pack(&self,p:&PackInfo,file_id:&str,unchanged:impl Fn()->Result<()>)->Result<()>{
  use crate::managed_local_security as sec;
  self.pack_guard()?;
  ensure!(p.domain==crate::immutable_pack::Domain::Preview&&p.class.domain==p.domain&&p.class.binding_id==self.pack_binding()?&&opaque(&p.id),"only a preview pack of this repository can be removed");
  let path=self.root.join("packs").join(&p.id);let mut f=sec::open_move_locked(&path,false)?;
  sec::locked_path_matches(&f,&path)?;ensure!(sec::locked_id(&f)?==file_id&&f.metadata()?.len()==p.len,"preview pack identity changed");
  ensure!(crate::ordinary_file::copy_checked(&mut f,&mut std::io::sink(),p.len)?.digest==p.id,"preview pack content differs from its ID");
  unchanged()?;self.pack_guard()?;sec::delete_locked(&f)
 }
 /// Reads previews at the head. Another device may publish a newer generation
 /// during the read and later remove a pack only the older one names, so a
 /// failed read is repeated once if the head moved. A pack that is gone even
 /// then means the preview is absent, not that the repository is damaged.
 pub(crate) fn at_latest_pack<T>(&self,read:impl Fn(u64)->Result<T>)->Result<T>{
  let first=self.latest_pack()?;ensure!(first>0,"no current packed preview generation");
  let result=match read(first){
   Err(e)=>{let latest=self.latest_pack()?;if latest==first{Err(e)}else{read(latest)}}
   done=>done,
  };
  result.map_err(|e|if e.chain().any(|c|c.downcast_ref::<std::io::Error>().is_some_and(|io|io.kind()==std::io::ErrorKind::NotFound)){
   e.context("preview absent")
  }else{e})
 }
 /// Whether the stored pack still has exactly the bytes its ID names.
 pub(crate) fn pack_intact(&self,p:&PackInfo)->bool{
  opaque(&p.id)&&digest_copy(&self.root.join("packs").join(&p.id),p.len,&mut std::io::sink()).is_ok_and(|(id,len)|id==p.id&&len==p.len)
 }
 fn pack_guard(&self)->Result<()>{self.check()?;ensure!(self.authority.all_packs(&self.marker.binding),"root-wide packs unauthorized");Ok(())}
 fn pack_binding(&self)->Result<String>{crate::repository_key_codec::pack_binding(&self.marker.binding)}
}
pub struct LocalLogical<'r,'a,A:Authority>{repo:&'r LocalManagedRepository<'a,A>,logical_id:String,path:String,auth_path:String,historical:bool,max_object:u64,di:[PathBuf;3],ids:[String;3]}
impl<A:Authority> LocalLogical<'_,'_,A>{
 fn check(&self)->Result<()>{self.repo.check()?;ensure!((if self.historical{self.repo.authority.history(&self.repo.marker.binding,&self.logical_id,&self.auth_path)}else{self.repo.authority.object(&self.repo.marker.binding,&self.logical_id,&self.auth_path)}),"logical authorization revoked");for (i,p) in self.di.iter().enumerate(){ensure!(dir_id(p)?==self.ids[i],"logical directory changed");}Ok(())}
 fn ref_path(&self,r:&ObjectRef)->Result<PathBuf>{self.check()?;ensure!(opaque(&r.id)&&r.size<=self.max_object,"invalid object reference");Ok(self.di[1].join(&r.id))}
 pub fn latest_generation(&self)->Result<u64>{self.check()?;latest(&self.di[2])}
}
impl<A:Authority> StreamingObjectStore for LocalLogical<'_,'_,A>{
 fn permits(&self,b:&Binding,p:&str)->bool{b==&self.repo.marker.binding&&p==self.path&&self.check().is_ok()}
 fn conditional_publication(&self)->bool{!self.historical&&self.check().is_ok()}
 fn create_immutable_file(&self,r:&ObjectRef,source:&Path)->Result<()>{ensure!(!self.historical,"historical access is read only");let dst=self.ref_path(r)?;create_verified(&dst,source,&r.id,r.size,self.max_object,||self.check())}
 fn create_immutable_stable(&self,r:&ObjectRef,source:&crate::upload_source::StableUploadSource)->Result<()>{
  ensure!(!self.historical&&source.len()==r.size,"historical access or stable source size mismatch");let dst=self.ref_path(r)?;
  create_verified_with(&dst,&r.id,r.size,self.max_object,||{self.check()?;source.verify_unchanged()?;Ok(())},|stage|{
   let mut reader=source.open_reader()?;let mut output=stage;
   let identity=crate::ordinary_file::copy_checked(&mut reader,&mut output,r.size)?;
   drop(reader);source.verify_unchanged()?;Ok((identity.digest,identity.size))
  })
 }
 fn create_immutable_reader(&self,r:&ObjectRef,reader:&mut dyn Read)->Result<()>{
  ensure!(!self.historical,"historical access is read only");
  let dst=self.ref_path(r)?;
  let pull=|reader:&mut dyn Read,out:&mut dyn Write|->Result<()>{
   let mut source=reader;let mut output=out;
   let got=crate::ordinary_file::copy_checked(&mut source,&mut output,r.size)?;
   ensure!(got.digest==r.id&&got.size==r.size,"actual replay wire integrity");Ok(())
  };
  // Existing exact immutable candidate never warrants another full file.
  // Still consume the entire actual replay and authenticate its bytes.
  match fs::symlink_metadata(&dst){
   Ok(_)=>{pull(reader,&mut std::io::sink())?;self.check()?;ensure!(digest_copy(&dst,r.size,&mut std::io::sink())?==(r.id.clone(),r.size),"immutable replay collision");return Ok(())},
   Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into()),
  }
  #[cfg(windows)] {
   use crate::managed_local_security as sec;
   use std::io::{Seek,SeekFrom};
   // Existing native same-parent owned-stage and relative no-clobber
   // primitive: input is already a proof-bound replay, never a spool file.
   struct OwnedReplayStage{file:File,path:PathBuf,id:String,cleanup:bool}
   impl Drop for OwnedReplayStage{fn drop(&mut self){if self.cleanup&&sec::full_file_identity_handle(&self.file).is_ok_and(|id|id==self.id)&&sec::private_file_locked(&self.file).is_ok()&&sec::locked_path_matches(&self.file,&self.path).is_ok(){let _=sec::delete_locked(&self.file);}}}
   let parent=dst.parent().context("immutable replay parent")?;
   // Unknown earlier dispatch in this immutable proposal must not generate another complete candidate.
   let mut entries=0usize;for entry in fs::read_dir(parent)?{let entry=entry?;entries+=1;ensure!(entries<=4096&&!entry.file_name().to_string_lossy().starts_with(".staging-"),"unresolved immutable replay stage; retain without replay");}
   let parent_id=sec::identity(parent,true)?;
   let parent_handle=sec::wps_replace_directory_lease(parent)?;
   let parent_acl=sec::wps_replace_directory_acl(&parent_handle)?;
   let path=parent.join(format!(".staging-{}",uuid::Uuid::new_v4().simple()));
   let file=sec::open_move_locked(&path,true)?;
   let id=sec::full_file_identity_handle(&file)?;
   let mut stage=OwnedReplayStage{file,path,id,cleanup:true};
   sec::private_file_locked(&stage.file)?;sec::locked_path_matches(&stage.file,&stage.path)?;
   pull(reader,&mut stage.file)?;stage.file.sync_all()?;
   stage.file.seek(SeekFrom::Start(0))?;pull(&mut stage.file,&mut std::io::sink())?;
   self.check()?;sec::locked_path_matches(&stage.file,&stage.path)?;
   ensure!(sec::identity(parent,true)?==parent_id&&sec::full_file_identity_handle(&stage.file)?==stage.id,"immutable generation changed before publication");
   let acl=sec::acl_fingerprint_handle(&stage.file)?;let legacy=sec::locked_id(&stage.file)?;
   // At dispatch, stop automatic cleanup on uncertain namespace outcomes.
   stage.cleanup=false;
   if let Err(error)=sec::rename_into_verified_directory(&stage.file,&parent_handle,dst.file_name().context("immutable leaf")?,&legacy,&acl,&parent_id,Some(&parent_acl)){
    // A genuine name collision can discard this exact own stage only after
    // proving both locations and existing immutable bytes. Other/ambiguous
    // outcomes remain quarantined; a future invocation refuses another stage.
    if error.downcast_ref::<std::io::Error>().is_some_and(|e|e.kind()==std::io::ErrorKind::AlreadyExists)
      && sec::locked_path_matches(&stage.file,&stage.path).is_ok()
      && sec::full_file_identity_handle(&stage.file).is_ok_and(|actual|actual==stage.id)
      && digest_copy(&dst,r.size,&mut std::io::sink()).is_ok_and(|actual|actual==(r.id.clone(),r.size)){
     self.check()?;stage.cleanup=true;drop(stage);return sync_parent(parent);
    }
    return Err(error.context("immutable replay dispatch unresolved; retain stage"));
   }
   sec::locked_path_matches(&stage.file,&dst)?;
   ensure!(sec::full_file_identity_handle(&stage.file)?==stage.id&&sec::identity(parent,true)?==parent_id,"immutable published generation changed");
   stage.file.seek(SeekFrom::Start(0))?;pull(&mut stage.file,&mut std::io::sink())?;
   self.check()?;return sync_parent(parent)
  }
  #[cfg(not(windows))]{
   create_verified_with(&dst,&r.id,r.size,self.max_object,||self.check(),|stage|{
    pull(reader,stage)?;Ok((r.id.clone(),r.size))
   })
  }
 }
 fn create_immutable_prepared(&self,r:&ObjectRef,source:&Path,file:&File)->Result<()>{
  ensure!(!self.historical,"historical access is read only");let dst=self.ref_path(r)?;
  #[cfg(windows)] if source.parent()==Some(self.di[1].as_path()){
   use crate::managed_local_security as sec;
   let parent=crate::large_file_chunk_local::RootLease::open(&self.repo.root)?;
   sec::private_file_locked(file)?;sec::locked_path_matches(file,source)?;let identity=sec::locked_id(file)?;
   ensure!(digest_copy(source,r.size,&mut std::io::sink())?==(r.id.clone(),r.size),"prepared wire integrity");
   self.check()?;parent.verify()?;sec::locked_path_matches(file,source)?;sec::clear_owned_generated_temp_attribute(file)?;
   let linked=match sec::move_no_replace(source,&dst){Ok(())=>true,Err(e)if e.downcast_ref::<std::io::Error>().is_some_and(|io|io.kind()==std::io::ErrorKind::AlreadyExists)=>false,Err(e)=>return Err(e)};
   let actual=sec::open_regular_read(&dst)?;sec::private_file_locked(&actual)?;sec::locked_path_matches(&actual,&dst)?;
   if linked{ensure!(sec::locked_id(&actual)?==identity,"wire promotion identity mismatch");}
   ensure!(digest_copy(&dst,r.size,&mut std::io::sink())?==(r.id.clone(),r.size),"immutable collision");self.check()?;parent.verify()?;sec::locked_path_matches(&actual,&dst)?;
   return sync_parent(&self.di[1]);
  }
  self.create_immutable_file(r,source)
 }
 fn read_immutable(&self,r:&ObjectRef,out:&mut dyn Write)->Result<u64>{let p=self.ref_path(r)?;let(data,n)=digest_copy(&p,r.size,out)?;ensure!(data==r.id&&n==r.size,"immutable integrity");self.check()?;TELEMETRY_ORIGINAL_BYTES.fetch_add(n,std::sync::atomic::Ordering::SeqCst);Ok(n)}
 #[cfg(windows)]
 fn supports_held_immutable_read(&self)->bool{true}
 #[cfg(windows)]
 fn open_held_immutable_read(&self,r:&ObjectRef)->Result<File>{
  use std::os::windows::fs::OpenOptionsExt;
  use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT};
  use crate::managed_local_security as sec;
  let path=self.ref_path(r)?;let before=sec::identity(&path,false)?;
  let file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
  sec::private_file_locked(&file)?;sec::locked_path_matches(&file,&path)?;
  ensure!(sec::locked_id(&file)?==before&&file.metadata()?.len()==r.size,"local held immutable identity/extent");
  self.check()?;Ok(file)
 }
 fn decode_record_direct_to(&self,r:&crate::logical_object::Record,key:Option<&RcloneCrypt>,limits:Limits,out:&mut dyn Write)->Result<bool>{
  ensure!(self.permits(&r.binding,&r.logical_path),"direct wire verification scope revoked");
  let p=self.ref_path(&r.data)?;let original=id(&p)?;
  #[cfg(windows)] let file={
   use std::os::windows::fs::OpenOptionsExt;
   use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT};
   ordinary(&p,false)?;let file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&p)?;
   crate::managed_local_security::locked_path_matches(&file,&p)?;ensure!(file.metadata()?.len()==r.data.size,"direct immutable extent mismatch");file
  };
  #[cfg(windows)] let full_id=crate::managed_local_security::full_file_identity_handle(&file)?;
  #[cfg(not(windows))] let file=File::open(&p)?;
  let mut bytes=r.data.size;
  match r.layout{
   crate::logical_object::Layout::LegacySingle{..}=>crate::streaming_object::verify_legacy_wire_reader_to(&file,r,key,limits,out)?,
   crate::logical_object::Layout::CompatibleSingle=>crate::streaming_object::verify_single_wire_reader_to(&file,r,key,limits,out)?,
   crate::logical_object::Layout::CompatiblePair{..}=>{
    let reference=r.sidecar.as_ref().context("missing sidecar")?;let side=self.ref_path(reference)?;let side_id=id(&side)?;
    #[cfg(windows)] let side_file={
     use std::os::windows::fs::OpenOptionsExt;
     use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT};
     ordinary(&side,false)?;let file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&side)?;
     crate::managed_local_security::locked_path_matches(&file,&side)?;ensure!(file.metadata()?.len()==reference.size,"direct sidecar extent mismatch");file
    };
    #[cfg(windows)] let side_full_id=crate::managed_local_security::full_file_identity_handle(&side_file)?;
    #[cfg(not(windows))] let side_file=File::open(&side)?;
    crate::streaming_object::verify_pair_wire_readers_to(&file,&side_file,r,key,limits,out)?;
    ensure!(id(&side)?==side_id,"direct sidecar immutable readback replaced");
    #[cfg(windows)] {crate::managed_local_security::locked_path_matches(&side_file,&side)?;ensure!(crate::managed_local_security::full_file_identity_handle(&side_file)?==side_full_id,"direct sidecar full identity changed");}
    bytes=bytes.checked_add(reference.size).context("pair telemetry overflow")?;
   },
  }
  ensure!(id(&p)?==original,"direct immutable readback replaced");
  #[cfg(windows)] {crate::managed_local_security::locked_path_matches(&file,&p)?;ensure!(crate::managed_local_security::full_file_identity_handle(&file)?==full_id,"direct data full identity changed");}self.check()?;
  TELEMETRY_ORIGINAL_BYTES.fetch_add(bytes,std::sync::atomic::Ordering::SeqCst);Ok(true)
 }
 fn read_generation(&self,n:u64,limit:usize)->Result<Vec<u8>>{self.check()?;ensure!(n>0,"invalid generation");read_bytes(&gen(&self.di[2],n),limit.min(MANIFEST_MAX))}
 fn publish_generation(&self,expected:u64,sealed:&[u8])->Result<()>{ensure!(!self.historical,"historical access is read only");publish(&self.di[2],expected,sealed,MANIFEST_MAX,||self.check())}
}
impl<A:Authority> PackStore for LocalManagedRepository<'_,A>{
 fn verified_range_and_conditional_commit(&self)->bool{self.pack_guard().is_ok()}
 fn permits_binding(&self,b:&str)->bool{self.pack_guard().is_ok()&&self.pack_binding().is_ok_and(|v|v==b)}
 fn permits(&self,b:&str,d:&str)->bool{self.permits_binding(b)&&opaque(d)}
 fn may_rebuild_index(&self,c:&PackClass)->bool{c.directory_id.as_ref().is_some_and(|d|self.permits(&c.binding_id,d))}
 fn create_immutable(&self,p:&PackInfo,source:&Path)->Result<()>{ensure!(self.may_rebuild_index(&p.class)&&p.domain==p.class.domain&&opaque(&p.id)&&p.payload_len<=p.len,"pack unauthorized");create_verified(&self.root.join("packs").join(&p.id),source,&p.id,p.len,PACK_MAX,||self.pack_guard())}
 fn create_immutable_stage(&self,stage:&crate::immutable_pack::Stage)->Result<()>{
  let p=stage.info();
  ensure!(self.may_rebuild_index(&p.class)&&p.domain==p.class.domain&&opaque(&p.id)&&p.payload_len<=p.len&&p.len<=PACK_MAX,"pack unauthorized");
  #[cfg(windows)]{
   // Stage is an owned, sealed pack produced by PackBuilder; never apply this
   // to a user file or a caller-supplied path. Same repository stage/packs are
   // the same private NTFS volume, so rename existing bytes no-clobber.
   let source_dir=self.root.join("stage");
   if stage.path().parent()==Some(source_dir.as_path()){
    use crate::managed_local_security as sec;
    let parent=self.root.join("packs");let dst=parent.join(&p.id);
    let source_root=crate::large_file_chunk_local::RootLease::open(&source_dir)?;
    let dest_root=crate::large_file_chunk_local::RootLease::open(&self.root)?;
    let f=stage.file();sec::private_file_locked(f)?;sec::locked_path_matches(f,stage.path())?;
    let identity=sec::locked_id(f)?;
    ensure!(digest_copy(stage.path(),p.len,&mut std::io::sink())?==(p.id.clone(),p.len),"prepared pack integrity");
    self.pack_guard()?;source_root.verify()?;dest_root.verify()?;sec::locked_path_matches(f,stage.path())?;sec::clear_owned_generated_temp_attribute(f)?;
    let linked=match sec::move_no_replace(stage.path(),&dst){Ok(())=>true,Err(e)if e.downcast_ref::<std::io::Error>().is_some_and(|io|io.kind()==std::io::ErrorKind::AlreadyExists)=>false,Err(e)=>return Err(e)};
    // Independently reopen/read back the exact immutable destination, even if
    // it already existed or the atomic move succeeded. No second file is
    // written and no namespace is committed on a mismatched proof.
    let held=sec::open_regular_read(&dst)?;sec::private_file_locked(&held)?;sec::locked_path_matches(&held,&dst)?;
    if linked{ensure!(sec::locked_id(&held)?==identity,"published pack inode differs from stage");}
    ensure!(digest_copy(&dst,p.len,&mut std::io::sink())?==(p.id.clone(),p.len),"immutable pack collision");
    self.pack_guard()?;source_root.verify()?;dest_root.verify()?;sec::locked_path_matches(&held,&dst)?;
    return sync_parent(&parent)
   }
  }
  // External staging/volumes still need the actual final repository write;
  // retain the established verified adapter contract there.
  self.create_immutable(p,stage.path())
 }
 fn read_range(&self,p:&PackInfo,off:u64,len:u64)->Result<Vec<u8>>{
  TELEMETRY_PACK_RANGE_REQS.fetch_add(1,std::sync::atomic::Ordering::SeqCst);
  #[cfg(all(test,windows))]
  FIXTURE_PREVIEW_RANGE_ATTEMPTS.with(|v|v.set(v.get()+1));
  ensure!(self.may_rebuild_index(&p.class)&&p.domain==p.class.domain&&opaque(&p.id)&&p.len<=PACK_MAX&&len<=RANGE_MAX&&off.checked_add(len).is_some_and(|n|n<=p.len),"invalid pack range");
  let path=self.root.join("packs").join(&p.id);ordinary(&path,false)?;let before=id(&path)?;let mut f=File::open(&path)?;
  ensure!(f.metadata()?.len()==p.len,"pack size changed");f.seek(SeekFrom::Start(off))?;let mut b=vec![0;len as usize];f.read_exact(&mut b)?;ensure!(id(&path)?==before,"pack replaced");self.pack_guard()?;TELEMETRY_PACK_RANGE_BYTES.fetch_add(len,std::sync::atomic::Ordering::SeqCst);Ok(b)
 }
 fn publish_manifest(&self,expected:u64,sealed:&[u8])->Result<()>{publish(&self.root.join("pack-generations"),expected,sealed,MANIFEST_MAX,||self.pack_guard())}
 fn read_manifest(&self,n:u64)->Result<Vec<u8>>{self.pack_guard()?;ensure!(n>0,"invalid generation");let bytes=read_bytes(&gen(&self.root.join("pack-generations"),n),MANIFEST_MAX)?;TELEMETRY_MANIFEST_READS.fetch_add(1,std::sync::atomic::Ordering::SeqCst);TELEMETRY_MANIFEST_BYTES.fetch_add(bytes.len() as u64,std::sync::atomic::Ordering::SeqCst);Ok(bytes)}
}

 // The catalog uses the same shared master material with a distinct standard
 // scrypt/secretbox purpose, and every envelope is bound to repository+generation.
 use crate::{logical_object::{ManifestCodec,Manifest as LogicalManifest},streaming_object::{PreparedStream,VerifiedObject,Limits,publish_stream,read_committed_stream},repository_key_codec::PublicParameters};
 use wps365_sdk::transform::RcloneCrypt;
 use std::collections::{BTreeMap,BTreeSet};
 const CATALOG_MAX:usize=4*1024*1024;
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 pub struct Anchor{logical_id:String,proposal_id:String,storage_id:String,origin_path:String,logical_size:u64,logical_digest:String,manifest_digest:String}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 pub struct Live{path:String,anchor:Anchor}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 pub struct Deleted{last:Live,generation:u64}
 #[derive(Clone,Debug,PartialEq,Eq)]
 pub struct DeletedFileRestoreWitness{binding:Binding,repo_id:String,observed_generation:u64,logical_id:String,deleted:Deleted}
 impl DeletedFileRestoreWitness{
  pub fn logical_id(&self)->&str{&self.logical_id}
  pub fn original_path(&self)->&str{&self.deleted.last.path}
  pub fn deleted_generation(&self)->u64{self.deleted.generation}
  pub fn observed_generation(&self)->u64{self.observed_generation}
  pub fn logical_digest(&self)->&str{&self.deleted.last.anchor.logical_digest}
 }
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 pub struct Catalog{version:u32,binding:Binding,repo_id:String,generation:u64,files:BTreeMap<String,Live>,tombstones:BTreeMap<String,Deleted>,#[serde(default,skip_serializing_if="BTreeMap::is_empty")]dirs:BTreeMap<String,Directory>,#[serde(default,skip_serializing_if="BTreeMap::is_empty")]deleted_dirs:BTreeMap<String,DeletedDirectory>}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 pub struct Directory{path:String}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 pub struct DeletedDirectory{last:Directory,generation:u64}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 struct Receipt{version:u32,binding:Binding,repo_id:String,proposal_id:String,expected:u64,candidate:Live}
 #[derive(Serialize,Deserialize)]#[serde(deny_unknown_fields)]
 struct Envelope{version:u32,binding:Binding,repo_id:String,purpose:String,context:String,body:Vec<u8>}
 pub struct CatalogKey{binding:Binding,repo_id:String,key:RcloneCrypt}
 impl CatalogKey{
  pub fn new(master:&str,p:&PublicParameters,binding:&Binding,repo_id:&str)->Result<Self>{
   ensure!(!master.is_empty()&&master.len()<=1024&&p.scheme==1&&p.key_version>0&&p.salt!=[0;32]&&opaque(repo_id),"invalid catalog key parameters");
   let b=crate::repository_key_codec::pack_binding(binding)?;let salt=blake3::Hash::from_bytes(p.salt).to_hex();
   let domain=format!("CloudSync/internal-kdf/v1/salt/{salt}/repository/{b}/local-repository/{repo_id}/key/{}/purpose/manifest/catalog",p.key_version);
   Ok(Self{binding:binding.clone(),repo_id:repo_id.to_owned(),key:RcloneCrypt::new(master,Some(&domain))?})
  }
  pub(crate) fn seal<T:Serialize>(&self,purpose:&str,context:&str,value:&T)->Result<Vec<u8>>{
   let body=serde_json::to_vec(value)?;ensure!(body.len()<=CATALOG_MAX/5,"catalog body exceeds bound");
   let e=Envelope{version:1,binding:self.binding.clone(),repo_id:self.repo_id.clone(),purpose:purpose.to_owned(),context:context.to_owned(),body};
   let encoded=serde_json::to_vec(&e)?;ensure!(encoded.len()<=CATALOG_MAX,"catalog envelope exceeds bound");let mut wire=vec![];self.key.encrypt(&encoded[..],&mut wire)?;ensure!(wire.len()<=CATALOG_MAX+65536,"catalog sealed exceeds bound");Ok(wire)
  }
  pub(crate) fn open<T:serde::de::DeserializeOwned>(&self,purpose:&str,context:&str,wire:&[u8])->Result<T>{
   ensure!(wire.len()<=CATALOG_MAX+65536,"catalog sealed exceeds bound");
   struct Limited(Vec<u8>);impl Write for Limited{fn write(&mut self,b:&[u8])->std::io::Result<usize>{if self.0.len().checked_add(b.len()).is_none_or(|n|n>CATALOG_MAX){return Err(std::io::Error::other("catalog size"))}self.0.extend_from_slice(b);Ok(b.len())}fn flush(&mut self)->std::io::Result<()>{Ok(())}}
   let mut out=Limited(vec![]);self.key.decrypt(wire,&mut out)?;let e:Envelope=serde_json::from_slice(&out.0)?;
   ensure!(e.version==1&&e.binding==self.binding&&e.repo_id==self.repo_id&&e.purpose==purpose&&e.context==context,"wrong catalog domain/context");
   Ok(serde_json::from_slice(&e.body)?)
  }
 }
 fn store_id(logical:&str,proposal:&str)->String{blake3::hash(format!("CS/local-catalog-v1/{logical}/{proposal}").as_bytes()).to_hex().to_string()}
 fn digest_manifest(m:&LogicalManifest)->Result<String>{Ok(blake3::hash(&serde_json::to_vec(m)?).to_hex().to_string())}
 fn live_valid(id:&str,e:&Live)->bool{opaque(id)&&e.anchor.logical_id==id&&opaque(&e.anchor.proposal_id)&&e.anchor.storage_id==store_id(id,&e.anchor.proposal_id)&&valid_path(&e.path)&&valid_path(&e.anchor.origin_path)&&opaque(&e.anchor.logical_digest)&&opaque(&e.anchor.manifest_digest)}
 impl Catalog{
  pub fn generation(&self)->u64{self.generation}
  pub fn path(&self,id:&str)->Option<&str>{self.files.get(id).map(|e|e.path.as_str())}
  pub fn deleted(&self,id:&str)->bool{self.tombstones.contains_key(id)}
  pub fn directory_path(&self,id:&str)->Option<&str>{self.dirs.get(id).map(|d|d.path.as_str())}
  pub fn directory_deleted(&self,id:&str)->bool{self.deleted_dirs.contains_key(id)}
  pub fn format(&self)->u32{self.version}
  /// Exact witness from an authenticated catalog snapshot. Not an authorization.
  pub fn deleted_file_restore_witness(&self,id:&str)->Option<DeletedFileRestoreWitness>{
   self.tombstones.get(id).map(|deleted|DeletedFileRestoreWitness{binding:self.binding.clone(),repo_id:self.repo_id.clone(),
    observed_generation:self.generation,logical_id:id.to_owned(),deleted:deleted.clone()})
  }
  fn restored_file_snapshot(&self,witness:&DeletedFileRestoreWitness,marker:&Marker)->Result<Self>{
   self.validate(marker)?;
   ensure!(self.binding==witness.binding&&self.repo_id==witness.repo_id&&self.generation==witness.observed_generation,
    "restore witness stale or wrong repository");
   ensure!(self.tombstones.get(&witness.logical_id)==Some(&witness.deleted),"restore tombstone identity changed");
   let mut next=self.clone();let tombstone=next.tombstones.remove(&witness.logical_id).context("restore tombstone absent")?;
   ensure!(!next.files.contains_key(&witness.logical_id),"restore identity already live");
   next.files.insert(witness.logical_id.clone(),tombstone.last);
   next.generation=self.generation.checked_add(1).context("catalog overflow")?;
   next.validate(marker)?;Ok(next)
  }
  fn validate(&self,marker:&Marker)->Result<()>{
   ensure!((self.version==2||self.version==1&&self.dirs.is_empty()&&self.deleted_dirs.is_empty())&&self.binding==marker.binding&&self.repo_id==marker.repo_id&&self.files.len()+self.tombstones.len()+self.dirs.len()+self.deleted_dirs.len()<=8192,"catalog identity/size");
   let mut names=BTreeSet::new();for(id,e)in &self.files{ensure!(live_valid(id,e)&&!self.tombstones.contains_key(id)&&names.insert(e.path.to_lowercase()),"invalid or colliding catalog entry");}
   let mut directories=BTreeSet::new();for(id,d)in &self.dirs{ensure!(opaque(id)&&valid_path(&d.path)&&!self.files.contains_key(id)&&!self.tombstones.contains_key(id)&&!self.deleted_dirs.contains_key(id)&&directories.insert(d.path.to_lowercase())&&!names.contains(&d.path.to_lowercase()),"invalid or colliding explicit directory");}
   for p in names.iter().chain(directories.iter()){for(i,_)in p.match_indices('/'){ensure!(!names.contains(&p[..i]),"file/directory catalog collision");}}
   for(id,t)in &self.tombstones{ensure!(live_valid(id,&t.last)&&t.generation>0&&t.generation<=self.generation&&!self.deleted_dirs.contains_key(id),"invalid catalog tombstone");}
   for(id,t)in &self.deleted_dirs{ensure!(opaque(id)&&valid_path(&t.last.path)&&t.generation>0&&t.generation<=self.generation&&!self.files.contains_key(id)&&!self.dirs.contains_key(id),"invalid directory tombstone");}Ok(())
  }
 }
 #[cfg(test)]
 mod original_file_restore_contract_tests{
  use super::*;
  #[test]
  fn restore_original_tombstone_exact_anchor_refuses_stale_and_colliding_names()->Result<()>{
   let repo_id="a".repeat(64);let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
   let marker=Marker{format:1,binding:binding.clone(),repo_id:repo_id.clone()};
   let id="b".repeat(64);let proposal="c".repeat(64);
   let last=Live{path:"Docs/old.txt".into(),anchor:Anchor{logical_id:id.clone(),proposal_id:proposal.clone(),
    storage_id:store_id(&id,&proposal),origin_path:"Before/old.txt".into(),logical_size:3,
    logical_digest:blake3::hash(b"old").to_hex().to_string(),manifest_digest:"d".repeat(64)}};
   let mut original=Catalog{version:2,binding,repo_id,generation:4,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
   original.tombstones.insert(id.clone(),Deleted{last:last.clone(),generation:3});
   let witness=original.deleted_file_restore_witness(&id).unwrap();
   let restored=original.restored_file_snapshot(&witness,&marker)?;
   assert_eq!(restored.generation(),5);assert_eq!(restored.files.get(&id),Some(&last));
   assert!(original.deleted(&id)&&!restored.deleted(&id));
   assert!(restored.restored_file_snapshot(&witness,&marker).is_err());
   let mut stale=original.clone();stale.generation=5;assert!(stale.restored_file_snapshot(&witness,&marker).is_err());
   let mut changed=original.clone();changed.tombstones.get_mut(&id).unwrap().last.anchor.logical_size=4;
   assert!(changed.restored_file_snapshot(&witness,&marker).is_err());
   let mut occupied=original.clone();occupied.dirs.insert("e".repeat(64),Directory{path:"docs/OLD.TXT".into()});
   assert!(occupied.restored_file_snapshot(&witness,&marker).is_err());
   assert!(occupied.deleted(&id));assert_eq!(original.tombstones.get(&id).unwrap().last,last);
   Ok(())
  }
 }
 fn relative_suffix<'a>(p:&'a str,prefix:&str)->Option<&'a str>{
  // Windows case-insensitive catalogue uses Unicode lowercase identity. Require
  // exact path component spelling here; callers resolve a displayed path first.
  if p==prefix{Some("")}else{p.strip_prefix(prefix).filter(|s|s.starts_with('/'))}
 }
 #[derive(Debug,Clone,PartialEq,Eq)]
 pub enum PutOutcome{Committed{catalog_generation:u64,proposal_id:String},ConflictRetained{proposal_id:String,current_generation:u64}}
 impl<A:Authority> LocalManagedRepository<'_,A>{
  fn catalog_guard(&self,key:&CatalogKey)->Result<()> {self.check()?;ensure!(self.authority.catalog(&self.marker.binding)&&key.binding==self.marker.binding&&key.repo_id==self.marker.repo_id,"catalog scope not authorized");Ok(())}
  fn catalog_dir(&self)->PathBuf{self.root.join("catalog-generations")}
  pub fn catalog_latest(&self,key:&CatalogKey)->Result<u64>{self.catalog_guard(key)?;latest(&self.catalog_dir())}
  pub fn read_catalog(&self,n:u64,key:&CatalogKey)->Result<Catalog>{
   #[cfg(all(test,windows))]
   FIXTURE_CATALOG_READ_ATTEMPTS.with(|v|v.set(v.get()+1));
   self.catalog_guard(key)?;let c=if n==0{Catalog{version:1,binding:self.marker.binding.clone(),repo_id:self.marker.repo_id.clone(),generation:0,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()}}else{key.open("catalog",&n.to_string(),&read_bytes(&gen(&self.catalog_dir(),n),CATALOG_MAX+65536)?)?};
   ensure!(c.generation==n,"catalog generation mismatch");c.validate(&self.marker)?;self.catalog_guard(key)?;Ok(c)
  }
  fn commit_catalog(&self,expected:u64,new:&Catalog,key:&CatalogKey,path_guard:impl Fn()->Result<()>)->Result<()>{
   self.catalog_guard(key)?;path_guard()?;ensure!(new.generation==expected.checked_add(1).context("catalog overflow")?,"catalog generation");
   new.validate(&self.marker)?;let seal=key.seal("catalog",&new.generation.to_string(),new)?;
   match publish(&self.catalog_dir(),expected,&seal,CATALOG_MAX+65536,||{self.catalog_guard(key)?;path_guard()}){Ok(())=>Ok(()),Err(e)=>match self.read_catalog(new.generation,key){Ok(c)if c==*new=>Ok(()),_=>Err(e)}}
  }
  fn path_granted(&self,id:&str,path:&str)->bool{self.authority.object(&self.marker.binding,id,path)}
  fn receipt(&self,p:&str,key:&CatalogKey)->Result<Receipt>{
   self.catalog_guard(key)?;ensure!(opaque(p),"invalid proposal ID");let wire=read_bytes(&self.root.join("proposals").join(p),CATALOG_MAX+65536)?;
   let r:Receipt=key.open("proposal",p,&wire)?;ensure!(r.version==1&&r.binding==self.marker.binding&&r.repo_id==self.marker.repo_id&&r.proposal_id==p&&r.candidate.anchor.proposal_id==p&&live_valid(&r.candidate.anchor.logical_id,&r.candidate),"invalid proposal receipt");Ok(r)
  }
  fn publish_receipt(&self,r:&Receipt,key:&CatalogKey)->Result<()>{
   self.catalog_guard(key)?;let dir=self.root.join("proposals");let mut stage=tempfile::Builder::new().prefix(".staging-").tempfile_in(&dir)?;
   let wire=key.seal("proposal",&r.proposal_id,r)?;stage.write_all(&wire)?;stage.as_file().sync_all()?;self.catalog_guard(key)?;
   match fs::hard_link(stage.path(),dir.join(&r.proposal_id)){Ok(())=>sync_parent(&dir),Err(e)if e.kind()==std::io::ErrorKind::AlreadyExists=>{ensure!(self.receipt(&r.proposal_id,key)?==*r,"proposal ID conflict");Ok(())},Err(e)=>Err(e.into())}
  }
  /// Each candidate has a distinct immutable storage namespace. A catalog race
  /// never overwrites either candidate. Receipt is durable before visibility CAS.
  // Generated final wire bytes belong in the already authenticated candidate
  // object's own directory. The caller must admit the original source first;
  // an unsuccessful preparation never publishes a generation or receipt.
  pub(crate) fn catalog_wire_stage_dir(&self,id:&str,path:&str,proposal:&str,max_object:u64)->Result<PathBuf>{
   ensure!(opaque(id)&&opaque(proposal)&&valid_path(path)&&self.path_granted(id,path),"wire stage scope");
   let object=self.logical_access(id,&store_id(id,proposal),path,path,true,max_object,false)?;
   object.check()?;Ok(object.di[1].clone())
  }
  pub fn put_catalog(&self,expected:u64,id:&str,path:&str,proposal:&str,prepared:&PreparedStream,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<PutOutcome>{
   self.catalog_guard(key)?;ensure!(opaque(id)&&opaque(proposal)&&valid_path(path)&&self.path_granted(id,path),"put scope");
   let mut next=self.read_catalog(expected,key)?;ensure!(!next.tombstones.contains_key(id)&&!next.dirs.contains_key(id)&&!next.deleted_dirs.contains_key(id),"deleted or directory identity cannot be reused");
   if let Some(old)=next.files.get(id){ensure!(old.path==path,"put path differs from catalog");}
   prepared.verify_source()?;let r=prepared.record();ensure!(r.binding==self.marker.binding&&r.logical_path==path,"prepared object identity mismatch");
   let storage=store_id(id,proposal);let object=self.logical_access(id,&storage,path,path,true,limits.max_stored,false)?;
   let m=publish_stream(&object,prepared,0,content_key,mk,limits,stage)?;
   let live=Live{path:path.to_owned(),anchor:Anchor{logical_id:id.to_owned(),proposal_id:proposal.to_owned(),storage_id:storage,origin_path:path.to_owned(),logical_size:r.logical_size,logical_digest:r.logical_digest.clone(),manifest_digest:digest_manifest(&m)?}};
   let receipt=Receipt{version:1,binding:self.marker.binding.clone(),repo_id:self.marker.repo_id.clone(),proposal_id:proposal.to_owned(),expected,candidate:live.clone()};
   self.publish_receipt(&receipt,key)?;prepared.verify_source()?;next.files.insert(id.to_owned(),live);next.generation=expected.checked_add(1).context("catalog overflow")?;
   // Invalid path collisions keep the candidate receipt without exposing it.
   if next.validate(&self.marker).is_err(){return Ok(PutOutcome::ConflictRetained{proposal_id:proposal.to_owned(),current_generation:self.catalog_latest(key)?})}
   ensure!(self.path_granted(id,path),"put scope revoked");
   match self.commit_catalog(expected,&next,key,||{ensure!(self.path_granted(id,path),"put scope revoked");prepared.verify_source()?;Ok(())}){Ok(())=>Ok(PutOutcome::Committed{catalog_generation:next.generation,proposal_id:proposal.to_owned()}),Err(e)=>{let g=self.catalog_latest(key)?;if g>expected{Ok(PutOutcome::ConflictRetained{proposal_id:proposal.to_owned(),current_generation:g})}else{Err(e)}}}
  }
  /// Returns the committed snapshot; an exact replay may return an older
  /// generation. Use catalog_latest for current view, never revive tombstones.
  pub fn create_directory(&self,expected:u64,id:&str,path:&str,key:&CatalogKey)->Result<Catalog>{
   ensure!(opaque(id)&&valid_path(path)&&self.authority.directory(&self.marker.binding,id,path),"create directory scope");let mut next=self.read_catalog(expected,key)?;
   ensure!(!next.files.contains_key(id)&&!next.tombstones.contains_key(id)&&!next.dirs.contains_key(id)&&!next.deleted_dirs.contains_key(id),"directory ID already used");next.version=2;next.dirs.insert(id.to_owned(),Directory{path:path.to_owned()});next.generation=expected.checked_add(1).context("catalog overflow")?;self.commit_catalog(expected,&next,key,||{ensure!(self.authority.directory(&self.marker.binding,id,path),"create directory scope revoked");Ok(())})?;Ok(next)
  }
  pub fn rename_catalog(&self,expected:u64,from:&str,to:&str,key:&CatalogKey)->Result<Catalog>{
   ensure!(valid_path(from)&&valid_path(to)&&from!=to&&!to.to_lowercase().starts_with(&format!("{}/",from.to_lowercase())),"invalid rename");let mut next=self.read_catalog(expected,key)?;
   let mut changed=Vec::new();for (id,e) in &next.files{if let Some(s)=relative_suffix(&e.path,from){let target=format!("{to}{s}");ensure!(valid_path(&target)&&self.path_granted(id,&e.path)&&self.path_granted(id,&target),"rename scope");changed.push((id.clone(),e.path.clone(),target));}}
   let mut moved_dirs=Vec::new();for(id,d)in &next.dirs{if let Some(s)=relative_suffix(&d.path,from){let target=format!("{to}{s}");ensure!(valid_path(&target)&&self.authority.directory(&self.marker.binding,id,&d.path)&&self.authority.directory(&self.marker.binding,id,&target),"rename directory scope");moved_dirs.push((id.clone(),d.path.clone(),target));}}
   ensure!(!changed.is_empty()||!moved_dirs.is_empty(),"rename has no live entries");for (id,_,p) in &changed{next.files.get_mut(id).unwrap().path=p.clone();}for(id,_,p)in &moved_dirs{next.dirs.get_mut(id).unwrap().path=p.clone();}
   next.generation=expected.checked_add(1).context("catalog overflow")?;self.commit_catalog(expected,&next,key,||{for(id,old,new)in &changed{ensure!(self.path_granted(id,old)&&self.path_granted(id,new),"rename scope revoked");}for(id,old,new)in &moved_dirs{ensure!(self.authority.directory(&self.marker.binding,id,old)&&self.authority.directory(&self.marker.binding,id,new),"rename directory scope revoked");}Ok(())})?;Ok(next)
  }
  pub fn delete_catalog(&self,expected:u64,path:&str,key:&CatalogKey)->Result<Catalog>{
   ensure!(valid_path(path),"invalid delete");let mut next=self.read_catalog(expected,key)?;let mut removed=Vec::new();
   for(id,e)in &next.files{if relative_suffix(&e.path,path).is_some(){ensure!(self.path_granted(id,&e.path),"delete scope");removed.push((id.clone(),e.path.clone()));}}
   let mut removed_dirs=Vec::new();for(id,d)in &next.dirs{if relative_suffix(&d.path,path).is_some(){ensure!(self.authority.directory(&self.marker.binding,id,&d.path),"delete directory scope");removed_dirs.push((id.clone(),d.path.clone()));}}
   ensure!(!removed.is_empty()||!removed_dirs.is_empty(),"delete has no live entries");next.generation=expected.checked_add(1).context("catalog overflow")?;
   for(id,_)in &removed{let last=next.files.remove(id).unwrap();next.tombstones.insert(id.clone(),Deleted{last,generation:next.generation});}for(id,_)in &removed_dirs{let last=next.dirs.remove(id).unwrap();next.deleted_dirs.insert(id.clone(),DeletedDirectory{last,generation:next.generation});}
   self.commit_catalog(expected,&next,key,||{for(id,path)in &removed{ensure!(self.path_granted(id,path),"delete scope revoked");}for(id,path)in &removed_dirs{ensure!(self.authority.directory(&self.marker.binding,id,path),"delete directory scope revoked");}Ok(())})?;Ok(next)
  }
  /// Explicit file-only restore of the original logical ID and immutable
  /// storage/proposal anchor. No upload, new object, or automatic retry.
  /// Returned snapshot is the committed generation, not the later head.
  pub fn restore_deleted_file_catalog(&self,witness:&DeletedFileRestoreWitness,content_key:Option<&RcloneCrypt>,
   mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<Catalog>{
   self.catalog_guard(key)?;ensure!(mk.authenticated(),"restore requires authenticated manifest codec");
   let expected=witness.observed_generation;
   ensure!(self.catalog_latest(key)?==expected,"restore generation changed");
   let current=self.read_catalog(expected,key)?;
   let next=current.restored_file_snapshot(witness,&self.marker)?;
   let id=&witness.logical_id;let live=&witness.deleted.last;let path=&live.path;
   let check=||{
    ensure!(self.path_granted(id,path)&&self.authority.history(&self.marker.binding,id,path)&&
     self.authority.restore_deleted_file(&self.marker.binding,&self.marker.repo_id,id,path,witness.deleted.generation),
     "restore scope denied or revoked");Ok(())
   };
   check()?;
   let _=stage;self.read_live_into(live,true,content_key,mk,key,limits,&mut std::io::sink())?;
   ensure!(self.catalog_latest(key)?==expected,"restore generation changed during verification");
   self.commit_catalog(expected,&next,key,check)?;Ok(next)
  }
  fn read_live(&self,live:&Live,historical:bool,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<VerifiedObject>{
   self.catalog_guard(key)?;let a=&live.anchor;ensure!(live_valid(&a.logical_id,live),"invalid live anchor");
   let object=self.logical_access(&a.logical_id,&a.storage_id,&a.origin_path,&live.path,false,limits.max_stored,historical)?;
   let m=mk.open(&object.read_generation(1,MANIFEST_MAX)?,1)?;ensure!(m.generation==1&&m.record.logical_path==a.origin_path&&m.record.binding==self.marker.binding&&m.record.logical_size==a.logical_size&&m.record.logical_digest==a.logical_digest&&digest_manifest(&m)?==a.manifest_digest,"catalog anchor integrity");
   let v=read_committed_stream(&object,&self.marker.binding,&a.origin_path,1,content_key,mk,limits,stage)?;
   ensure!(v.len()==a.logical_size&&blake3::Hash::from_bytes(v.digest()).to_hex().as_str()==a.logical_digest,"catalog logical integrity");object.check()?;self.catalog_guard(key)?;Ok(v)
  }
  pub fn read_current(&self,id:&str,path:&str,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<VerifiedObject>{
   let g=self.catalog_latest(key)?;let c=self.read_catalog(g,key)?;let live=c.files.get(id).context("no current file")?;ensure!(live.path==path,"current path mismatch");
   let v=self.read_live(live,false,content_key,mk,key,limits,stage)?;ensure!(self.catalog_latest(key)?==g&&self.path_granted(id,path),"catalog changed during current read");Ok(v)
  }
   /// Decode to the already owned final publication stage. No intermediate
   /// decoded file is created. Caller checks that stage independently before
   /// publishing it; this method preserves the exact catalog/manifest fences.
   pub(crate) fn read_current_into(&self,id:&str,path:&str,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,out:&mut dyn Write)->Result<wps365_sdk::transform::ExpectedLogical>{
    let g=self.catalog_latest(key)?;let c=self.read_catalog(g,key)?;let live=c.files.get(id).context("no current file")?;ensure!(live.path==path,"current path mismatch");
    let verified=self.read_live_into(live,false,content_key,mk,key,limits,out)?;
    ensure!(self.catalog_latest(key)?==g&&self.path_granted(id,path),"catalog changed during direct read");Ok(verified)
   }
   fn read_live_into(&self,live:&Live,historical:bool,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,out:&mut dyn Write)->Result<wps365_sdk::transform::ExpectedLogical>{
    ensure!(mk.authenticated(),"direct read requires authenticated manifest codec");
    self.catalog_guard(key)?;let a=&live.anchor;ensure!(live_valid(&a.logical_id,live),"invalid live anchor");
    let object=self.logical_access(&a.logical_id,&a.storage_id,&a.origin_path,&live.path,false,limits.max_stored,historical)?;
    let m=mk.open(&object.read_generation(1,MANIFEST_MAX)?,1)?;ensure!(m.generation==1&&m.record.logical_path==a.origin_path&&m.record.binding==self.marker.binding&&m.record.logical_size==a.logical_size&&m.record.logical_digest==a.logical_digest&&digest_manifest(&m)?==a.manifest_digest,"catalog anchor integrity");
    let verified=crate::streaming_object::decode_record_to_owned_output(&object,&m.record,content_key,limits,out)?;
    ensure!(verified.len==a.logical_size&&blake3::Hash::from_bytes(verified.blake3).to_hex().as_str()==a.logical_digest,"catalog logical integrity");
    object.check()?;self.catalog_guard(key)?;Ok(verified)
   }
   pub(crate) fn read_history_into(&self,g:u64,id:&str,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,out:&mut dyn Write)->Result<wps365_sdk::transform::ExpectedLogical>{
    let c=self.read_catalog(g,key)?;let live=c.files.get(id).context("no historical file")?;self.read_live_into(live,true,content_key,mk,key,limits,out)
   }
   pub(crate) fn read_proposal_into(&self,p:&str,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,out:&mut dyn Write)->Result<wps365_sdk::transform::ExpectedLogical>{
    let r=self.receipt(p,key)?;self.read_live_into(&r.candidate,true,content_key,mk,key,limits,out)
   }
  pub fn read_history(&self,g:u64,id:&str,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<VerifiedObject>{
   let c=self.read_catalog(g,key)?;let live=c.files.get(id).context("no historical file")?;self.read_live(live,true,content_key,mk,key,limits,stage)
  }
  pub fn read_proposal(&self,p:&str,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<VerifiedObject>{
   let r=self.receipt(p,key)?;self.read_live(&r.candidate,true,content_key,mk,key,limits,stage)
  }
 }

 #[derive(Clone,Debug,Serialize)]
 pub struct CatalogFileInfo{pub id:String,pub path:String,pub size:u64,pub digest:String}
 #[derive(Clone,Debug,Serialize)]
 pub struct CatalogDirectoryInfo{pub id:String,pub path:String}
 impl Catalog{
  pub fn files(&self)->Vec<CatalogFileInfo>{self.files.iter().map(|(id,f)|CatalogFileInfo{id:id.clone(),path:f.path.clone(),size:f.anchor.logical_size,digest:f.anchor.logical_digest.clone()}).collect()}
  pub fn directories(&self)->Vec<CatalogDirectoryInfo>{self.dirs.iter().map(|(id,d)|CatalogDirectoryInfo{id:id.clone(),path:d.path.clone()}).collect()}
  pub fn file_by_path(&self,path:&str)->Option<CatalogFileInfo>{self.files().into_iter().find(|f|f.path.to_lowercase()==path.to_lowercase())}
  pub fn dir_by_path(&self,path:&str)->Option<CatalogDirectoryInfo>{self.directories().into_iter().find(|d|d.path.to_lowercase()==path.to_lowercase())}
 }

// Read-only metadata projection of an authenticated *current* catalog item.
// This is deliberately not a preview ticket, a write grant, or a new wire schema.
// The legacy authenticated catalog does not persist source time or renderer policy.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct AuthenticatedRendererPolicyMetadata {
    generation:u64, revision:u64, digest:String, renderer_version:u32, key_version:u32,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct AuthenticatedCatalogPreviewMetadata {
    catalog_generation:u64, repo_id:String, binding_id:String, logical_id:String,
    content_version:String, relative_path:String, directory_id:String, parent_id:String,
    size:u64, digest:String,
    source_modified_ns:Option<u64>,
    renderer_policy:Option<AuthenticatedRendererPolicyMetadata>,
}
impl AuthenticatedCatalogPreviewMetadata {
    pub(crate) fn generation(&self)->u64{self.catalog_generation}
    pub(crate) fn logical_id(&self)->&str{&self.logical_id}
    pub(crate) fn content_version(&self)->&str{&self.content_version}
    pub(crate) fn path(&self)->&str{&self.relative_path}
    pub(crate) fn directory_id(&self)->&str{&self.directory_id}
    pub(crate) fn parent_id(&self)->&str{&self.parent_id}
    pub(crate) fn size(&self)->u64{self.size}
    pub(crate) fn digest(&self)->&str{&self.digest}
    pub(crate) fn source_modified_ns(&self)->Option<u64>{self.source_modified_ns}
    pub(crate) fn renderer_policy(&self)->Option<&AuthenticatedRendererPolicyMetadata>{self.renderer_policy.as_ref()}
}
impl<A:Authority> LocalManagedRepository<'_,A>{
    // Immutable companion to an authenticated preview pack entry. No changes
    // to the legacy catalog wire type, and no opening of a logical object.
    pub(crate) fn preview_stamp(&self,key:&CatalogKey,context:&str)->Result<Option<(u64,String)>>{
        ensure!(opaque(context),"invalid preview stamp context");
        self.catalog_guard(key)?;self.pack_guard()?;
        let path=self.root.join(format!("preview-stamp-{context}"));
        if fs::symlink_metadata(&path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound){return Ok(None)}
        let stamp=key.open("preview-stamp-v1",context,&read_bytes(&path,16384)?)?;
        self.catalog_guard(key)?;self.pack_guard()?;Ok(Some(stamp))
    }
    pub(crate) fn publish_preview_stamp(&self,key:&CatalogKey,context:&str,stamp:&(u64,String))->Result<()>{
        ensure!(opaque(context)&&opaque(&stamp.1),"invalid preview stamp");
        self.catalog_guard(key)?;self.pack_guard()?;
        let data=key.seal("preview-stamp-v1",context,stamp)?;
        ensure!(data.len()<=16384,"preview stamp exceeds bound");
        let mut stage=tempfile::Builder::new().prefix(".staging-preview-").tempfile_in(&self.root)?;
        stage.write_all(&data)?;stage.as_file().sync_all()?;
        self.catalog_guard(key)?;self.pack_guard()?;
        fs::hard_link(stage.path(),self.root.join(format!("preview-stamp-{context}")))?;
        sync_parent(&self.root)?;
        ensure!(self.preview_stamp(key,context)?.as_ref()==Some(stamp),"preview stamp readback changed");
        Ok(())
    }
    /// Project exact item identity only from the already authenticated catalog.
    /// Missing old fields stay None; no caller can fill them through this API.
    // Virtual root placement identities are not Catalog directory rows or paths.
    // They are exclusively ordinary image pack identities, separate domains,
    // authenticated against the same immutable repository and catalog binding.
    fn preview_virtual_root_ids(&self)->Result<(String,String)>{
        let binding=self.pack_binding()?;
        let derive=|domain:&[u8]|{let mut h=blake3::Hasher::new();h.update(domain);h.update(binding.as_bytes());h.update(self.marker.repo_id.as_bytes());h.finalize().to_hex().to_string()};
        Ok((derive(b"CloudSync/preview-placement/root/v1\0"),derive(b"CloudSync/preview-placement/outside-root/v1\0")))
    }
    fn preview_root_ids_available(catalog:&Catalog,root:&str,outside:&str)->bool{
        let occupied=|id:&str|catalog.files.contains_key(id)||catalog.tombstones.contains_key(id)||catalog.dirs.contains_key(id)||catalog.deleted_dirs.contains_key(id);
        root!=outside&&!occupied(root)&&!occupied(outside)
    }
    // Existing native worker schema requires actual typed directories; never
    // substitute a virtual ID into its owner approval. Only ordinary PNG/JPEG.
    fn virtual_root_image(path:&str)->bool{Path::new(path).extension().and_then(|s|s.to_str()).is_some_and(|e|["png","jpg","jpeg"].iter().any(|x|e.eq_ignore_ascii_case(x)))}
    fn preview_placement_allowed(&self,catalog:&Catalog,id:&str,path:&str,directory_id:&str,parent_id:&str)->Result<bool>{
        if id==directory_id||id==parent_id||directory_id==parent_id||!self.path_granted(id,path){return Ok(false)}
        let actual_directory=|id:&str,path:&str|catalog.version==2&&catalog.directory_path(id)==Some(path)&&!catalog.directory_deleted(id)&&self.authority.directory(&self.marker.binding,id,path);
        match PreviewDirectoryRelationship::of(path){
            PreviewDirectoryRelationship::RootFile|PreviewDirectoryRelationship::Shallow{..}=>{
                if !Self::virtual_root_image(path){return Ok(false)}
                let (root,outside)=self.preview_virtual_root_ids()?;
                if !Self::preview_root_ids_available(catalog,&root,&outside)||!self.authority.preview_root(&self.marker.binding,&self.marker.repo_id){return Ok(false)}
                Ok(match PreviewDirectoryRelationship::of(path){
                    PreviewDirectoryRelationship::RootFile=>directory_id==root&&parent_id==outside,
                    PreviewDirectoryRelationship::Shallow{directory}=>parent_id==root&&actual_directory(directory_id,directory),
                    PreviewDirectoryRelationship::Deep{..}=>false,
                })
            }
            PreviewDirectoryRelationship::Deep{directory,parent}=>{
                // No actual directory may alias the reserved virtual labels in
                // a preview placement, even when legacy deep catalog rows exist.
                let (root,outside)=self.preview_virtual_root_ids()?;
                Ok(directory_id!=root&&directory_id!=outside&&parent_id!=root&&parent_id!=outside&&actual_directory(directory_id,directory)&&actual_directory(parent_id,parent))
            }
        }
    }
    fn project_preview_placement<'c>(&self,catalog:&'c Catalog,id:&str,path:&str,lookup:impl Fn(&str)->Option<&'c str>)->Result<Option<(String,String)>>{
        let (directory_id,parent_id)=match PreviewDirectoryRelationship::of(path){
            PreviewDirectoryRelationship::RootFile=>self.preview_virtual_root_ids()?,
            PreviewDirectoryRelationship::Shallow{directory}=>{
                if catalog.version!=2{return Ok(None)}
                let Some(directory_id)=lookup(directory) else{return Ok(None)};
                (directory_id.to_owned(),self.preview_virtual_root_ids()?.0)
            }
            PreviewDirectoryRelationship::Deep{directory,parent}=>{
                if catalog.version!=2{return Ok(None)}
                let (Some(directory_id),Some(parent_id))=(lookup(directory),lookup(parent))else{return Ok(None)};
                (directory_id.to_owned(),parent_id.to_owned())
            }
        };
        Ok(self.preview_placement_allowed(catalog,id,path,&directory_id,&parent_id)?.then_some((directory_id,parent_id)))
    }
    pub(crate) fn current_preview_catalog_metadata(&self,key:&CatalogKey,expected:u64,path:&str)->Result<Option<AuthenticatedCatalogPreviewMetadata>> {
        ensure!(expected>0&&valid_path(path),"invalid catalog metadata observation");
        ensure!(self.catalog_latest(key)?==expected,"catalog metadata generation changed");
        let catalog=self.read_catalog(expected,key)?;
        let projection=(|| -> Result<Option<AuthenticatedCatalogPreviewMetadata>> {
            let Some((id,file))=catalog.files.iter().find(|(_,x)|x.path==path) else{return Ok(None)};
            let Some((directory_id,parent_id))=self.project_preview_placement(&catalog,id,path,|name|catalog.dirs.iter().find(|(_,d)|d.path==name).map(|(id,_)|id.as_str()))? else{return Ok(None)};
            Ok(Some(AuthenticatedCatalogPreviewMetadata{catalog_generation:expected,
                repo_id:self.marker.repo_id.clone(),binding_id:self.pack_binding()?,logical_id:id.clone(),
                content_version:file.anchor.proposal_id.clone(),relative_path:path.into(),
                directory_id,parent_id,size:file.anchor.logical_size,
                digest:file.anchor.logical_digest.clone(),source_modified_ns:None,renderer_policy:None}))
        })()?;
        self.catalog_guard(key)?;
        ensure!(self.catalog_latest(key)?==expected,"catalog metadata observation changed");
        if let Some(item)=&projection{
            ensure!(self.preview_placement_allowed(&catalog,item.logical_id(),path,item.directory_id(),item.parent_id())?,"catalog metadata authority changed");
        }
        Ok(projection)
    }
    /// Request-local bulk metadata projection; scratch results must be discarded
    /// on error. Placement and per-item authority match the single path.
    pub(crate) fn for_each_current_preview_catalog_metadata(
        &self,key:&CatalogKey,expected:u64,mut selected:impl FnMut(&str)->bool,
        mut visit:impl FnMut(&AuthenticatedCatalogPreviewMetadata)->Result<()>,
    )->Result<()> {
        ensure!(expected>0 && self.catalog_latest(key)?==expected,"catalog metadata generation changed");
        let catalog=self.read_catalog(expected,key)?;
        let dirs:BTreeMap<&str,&str>=catalog.dirs.iter().map(|(id,d)|(d.path.as_str(),id.as_str())).collect();
        let binding_id=self.pack_binding()?;
        for (id,file) in &catalog.files {
            let path=file.path.as_str();if !selected(path){continue}
            ensure!(valid_path(path),"invalid catalog metadata observation");
            self.catalog_guard(key)?;
            let Some((directory_id,parent_id))=self.project_preview_placement(&catalog,id,path,|name|dirs.get(name).copied())? else{continue};
            let item=AuthenticatedCatalogPreviewMetadata{catalog_generation:expected,
                repo_id:self.marker.repo_id.clone(),binding_id:binding_id.clone(),logical_id:id.clone(),
                content_version:file.anchor.proposal_id.clone(),relative_path:path.into(),
                directory_id,parent_id,size:file.anchor.logical_size,digest:file.anchor.logical_digest.clone(),
                source_modified_ns:None,renderer_policy:None};
            visit(&item)?;
            self.catalog_guard(key)?;
            ensure!(self.preview_placement_allowed(&catalog,id,path,item.directory_id(),item.parent_id())?,"catalog metadata authority changed");
        }
        self.catalog_guard(key)?;
        ensure!(self.catalog_latest(key)?==expected,"catalog metadata observation changed");
        Ok(())
    }
}
// Relationship is typed before deriving opaque pack placement IDs. Root and
// outside-root are virtual pack labels, never selectable/catalog directory rows.
enum PreviewDirectoryRelationship<'p>{RootFile,Shallow{directory:&'p str},Deep{directory:&'p str,parent:&'p str}}
impl<'p> PreviewDirectoryRelationship<'p>{
 fn of(path:&'p str)->Self{match path.rsplit_once('/'){
  None=>Self::RootFile,
  Some((directory,_))=>match directory.rsplit_once('/'){
   None=>Self::Shallow{directory},Some((parent,_))=>Self::Deep{directory,parent},
  }
 }}
}
 impl<A:Authority> LocalManagedRepository<'_,A>{
  /// An explicit new profile creates an authenticated empty genesis. An already
  /// initialized repository must open and authenticate its current generation.
  pub fn initialize_catalog(&self,key:&CatalogKey)->Result<Catalog>{
   ensure!(self.catalog_latest(key)?==0,"catalog already initialized");let mut c=self.read_catalog(0,key)?;c.generation=1;
   self.commit_catalog(0,&c,key,||Ok(()))?;Ok(c)
  }
 }

 impl<A:Authority> LocalManagedRepository<'_,A>{
  /// Recover an uploaded candidate from an authenticated immutable generation
  /// without re-encrypting (random Crypt nonce changes stored object IDs).
  /// The caller must have persisted the exact expected logical identity and
  /// proposal before the upload. A missing generation is not a committed value.
  pub fn recover_catalog_candidate(&self,expected:u64,id:&str,path:&str,proposal:&str,content:&wps365_sdk::transform::ExpectedLogical,recipe:&crate::processor_policy::ManagedWriteRecipe,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,key:&CatalogKey,limits:Limits,stage:&Path)->Result<Option<PutOutcome>>{
   self.catalog_guard(key)?;ensure!(opaque(id)&&opaque(proposal)&&valid_path(path)&&self.path_granted(id,path)&&mk.authenticated()&&content.len<=limits.max_logical,"candidate recovery scope");
   let mut next=self.read_catalog(expected,key)?;ensure!(!next.tombstones.contains_key(id)&&!next.dirs.contains_key(id)&&!next.deleted_dirs.contains_key(id),"deleted or directory identity cannot be recovered");
   if let Some(old)=next.files.get(id){ensure!(old.path==path,"candidate path differs from prior catalog");}
   let storage=store_id(id,proposal);let root=self.root.join("logical").join(&storage);
   match fs::symlink_metadata(&root){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into()),Ok(_)=>{}}
   let object=self.logical_access(id,&storage,path,path,false,limits.max_stored,false)?;let g=object.latest_generation()?;
   if g==0{return Ok(None)}ensure!(g==1,"unexpected recovery candidate generation");
   let m=mk.open(&object.read_generation(1,MANIFEST_MAX)?,1)?;let r=&m.record;let digest=blake3::Hash::from_bytes(content.blake3).to_hex().to_string();
   ensure!(m.generation==1&&r.binding==self.marker.binding&&r.logical_path==path&&r.logical_size==content.len&&r.logical_digest==digest,"candidate recovery identity mismatch");
   ensure!(recipe.matches_record(r),"candidate frozen write recipe mismatch; retain immutable candidate and outbox");
   // Exact current-compatible candidate readback goes to digest sink, never a discarded logical tempfile.
   ensure!(object.verify_published_record_direct(r,content_key,limits)?,"candidate direct verification unavailable; retain");let _=stage;
   let live=Live{path:path.to_owned(),anchor:Anchor{logical_id:id.to_owned(),proposal_id:proposal.to_owned(),storage_id:storage,origin_path:path.to_owned(),logical_size:r.logical_size,logical_digest:r.logical_digest.clone(),manifest_digest:digest_manifest(&m)?}};
   let receipt=Receipt{version:1,binding:self.marker.binding.clone(),repo_id:self.marker.repo_id.clone(),proposal_id:proposal.to_owned(),expected,candidate:live.clone()};self.publish_receipt(&receipt,key)?;
   next.files.insert(id.to_owned(),live);next.generation=expected.checked_add(1).context("catalog overflow")?;
   if next.validate(&self.marker).is_err(){return Ok(Some(PutOutcome::ConflictRetained{proposal_id:proposal.to_owned(),current_generation:self.catalog_latest(key)?}))}
   match self.commit_catalog(expected,&next,key,||{ensure!(self.path_granted(id,path),"candidate recovery scope revoked");Ok(())}){
    Ok(())=>Ok(Some(PutOutcome::Committed{catalog_generation:next.generation,proposal_id:proposal.to_owned()})),
    Err(e)=>{let g=self.catalog_latest(key)?;if g>expected{Ok(Some(PutOutcome::ConflictRetained{proposal_id:proposal.to_owned(),current_generation:g}))}else{Err(e)}}
   }
  }
  #[cfg(test)]
  pub fn fixture_candidate_only(&self,id:&str,path:&str,proposal:&str,prepared:&PreparedStream,content_key:Option<&RcloneCrypt>,mk:&impl ManifestCodec,limits:Limits,stage:&Path)->Result<()>{
   // Test-only synthetic interruption between authenticated content generation
   // and durable proposal receipt; repository namespace is never current.
   let storage=store_id(id,proposal);let object=self.logical_access(id,&storage,path,path,true,limits.max_stored,false)?;
   publish_stream(&object,prepared,0,content_key,mk,limits,stage)?;Ok(())
  }
 }

#[cfg(test)]
mod processor_activation_witness_tests {
 use super::*;
 use crate::processor_policy::{Effective,Policy,Rule,Kind,Patch,Compression,LocalProcessorPolicyStore,ManagedWriteRecipe};

 // This wire shape is deliberately test-only. It is not a Catalog field, an
 // authority grant, or an independently committed production activation.
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 struct ActivationWitness {
  schema:u32,binding:Binding,repo_id:String,control_generation:u64,
  catalog_generation:u64,policy_revision:u64,policy_digest:String,
 }
 fn validate(w:&ActivationWitness,b:&Binding,repo:&str,control:u64,catalog:u64,policy:&Policy)->Result<()>{
  ensure!(w.schema==1&&w.binding==*b&&w.repo_id==repo&&opaque(repo)&&w.control_generation==control&&control>0&&w.catalog_generation==catalog&&catalog>0,"fixture activation scope/epoch");
  ensure!(policy.binding()==b&&w.policy_revision>0&&policy.revision()==w.policy_revision&&opaque(&w.policy_digest)&&ManagedWriteRecipe::policy_digest(policy)?==w.policy_digest,"fixture activation revision/digest");
  Ok(())
 }

 #[test]
 fn authenticated_processor_activation_fixture_rejects_stale_scope_and_policy()->Result<()>{
  let repo="a".repeat(64);
  let b=Binding::new("managed-local",&repo,&repo).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let pp=PublicParameters{scheme:1,salt:[67;32],key_version:1};
  let key=CatalogKey::new("synthetic activation fixture only",&pp,&b,&repo)?;
  let storage=tempfile::tempdir()?;
  let policy_dir=storage.path().join("policy");
  let journal=storage.path().join("control");
  fs::create_dir(&policy_dir)?;fs::create_dir(&journal)?;
  let journal_id=id(&journal)?;
  let guard=||{ordinary(&journal,true)?;ensure!(id(&journal)?==journal_id,"fixture control directory identity");Ok(())};
  let ps=LocalProcessorPolicyStore::open(policy_dir,b.clone(),Effective::default())?;
  let desired=Policy::new(b.clone(),Effective::default(),vec![Rule{kind:Kind::Directory,path:"docs".into(),patch:Patch{content_crypt:Some(true),compress:Some(Compression::Gzip),..Patch::default()}}])?;
  let p1=ps.apply(0,Some(desired),true)?.unwrap();
  // Catalog generation 5 is an explicit independent fixture input. No
  // production catalog commit or cross-directory atomicity is asserted.
  let w=ActivationWitness{schema:1,binding:b.clone(),repo_id:repo.clone(),control_generation:1,catalog_generation:5,policy_revision:p1.revision(),policy_digest:ManagedWriteRecipe::policy_digest(&p1)?};
  assert_eq!(latest(&journal)?,0); // local policy save alone did not activate it.
  let wire=key.seal("processor-activation","1",&w)?;
  publish(&journal,0,&wire,CATALOG_MAX+65536,&guard)?;
  assert_eq!(latest(&journal)?,1);
  let durable=read_bytes(&gen(&journal,1),CATALOG_MAX+65536)?;
  assert_eq!(durable,wire);
  let observed:ActivationWitness=key.open("processor-activation","1",&durable)?;
  assert_eq!(observed,w);
  validate(&observed,&b,&repo,1,5,&p1)?;
  assert!(validate(&observed,&b,&repo,1,6,&p1).is_err());
  assert!(validate(&observed,&b,&repo,2,5,&p1).is_err());
  assert!(validate(&observed,&b,&"b".repeat(64),1,5,&p1).is_err());
  assert!(key.open::<ActivationWitness>("catalog","1",&durable).is_err());
  assert!(key.open::<ActivationWitness>("processor-activation","2",&durable).is_err());
  let other_repo="b".repeat(64);
  let other=Binding::new("managed-local",&other_repo,&other_repo).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let other_key=CatalogKey::new("synthetic activation fixture only",&pp,&other,&other_repo)?;
  assert!(other_key.open::<ActivationWitness>("processor-activation","1",&durable).is_err());
  assert!(validate(&observed,&other,&repo,1,5,&p1).is_err());
  let mut bad=observed.clone();bad.policy_digest="0".repeat(64);
  assert!(validate(&bad,&b,&repo,1,5,&p1).is_err());
  let p2=ps.apply(p1.revision(),Some(Policy::new(b.clone(),Effective::default(),vec![])?),true)?.unwrap();
  assert!(validate(&observed,&b,&repo,1,5,&p2).is_err());
  assert!(publish(&journal,0,&wire,CATALOG_MAX+65536,&guard).is_err());
  assert_eq!(latest(&journal)?,1);
  assert_eq!(read_bytes(&gen(&journal,1),CATALOG_MAX+65536)?,durable);
  // The existing Catalog schema must not silently ignore new activation state.
  let legacy=Catalog{version:1,binding:b.clone(),repo_id:repo.clone(),generation:5,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
  let mut v=serde_json::to_value(&legacy)?;
  v.as_object_mut().unwrap().insert("processor_activation".into(),serde_json::to_value(&w)?);
  assert!(serde_json::from_value::<Catalog>(v).is_err());
  Ok(())
 }
}

#[cfg(test)]
mod processor_activation_wire_budget_tests {
 use super::*;
 use crate::processor_policy::{Effective,Policy,Rule,Kind,Patch,Compression,LocalProcessorPolicyStore,ManagedWriteRecipe};

 // A reference-shaped fixture, not a registered production format or grant.
 // A real activation would also require an independently authenticated,
 // durably stored policy object and an atomic authorized catalog commit.
 #[derive(Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 struct PolicyPointerFixture {
  schema:u32,binding:Binding,repo_id:String,revision:u64,digest:String,canonical_bytes:u64,
 }

 #[test]
 fn locally_valid_large_processor_policy_exceeds_catalog_inline_budget()->Result<()>{
  let repo="c".repeat(64);
  let b=Binding::new("managed-local",&repo,&repo).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let params=PublicParameters{scheme:1,salt:[72;32],key_version:1};
  let key=CatalogKey::new("synthetic policy budget fixture only",&params,&b,&repo)?;
  // Pick a valid canonical policy strictly between the actual catalog
  // envelope body limit and the existing independent policy save limit.
  let mut selected=None;
  for count in (2000..=4096).step_by(128){
   let rules=(0..count).map(|i|Rule{kind:Kind::File,path:format!("docs/{i:04}-{}.txt","a".repeat(120)),patch:Patch{compress:Some(Compression::Gzip),..Patch::default()}}).collect();
   let candidate=Policy::new(b.clone(),Effective::default(),rules)?;
   let n=serde_json::to_vec(&candidate)?.len();
   if n>CATALOG_MAX/5+1024&&n<1024*1024-1024{selected=Some(candidate);break}
  }
  let desired=selected.context("fixture policy did not fit the strict independent budget")?;
  let dir=tempfile::tempdir()?;
  let ps=LocalProcessorPolicyStore::open(dir.path().to_path_buf(),b.clone(),Effective::default())?;
  let saved=ps.apply(0,Some(desired),true)?.context("fixture policy missing")?;
  let loaded=ps.load()?;assert_eq!(loaded,saved);
  let canonical=serde_json::to_vec(&loaded)?;
  assert!(canonical.len()>CATALOG_MAX/5&&canonical.len()<=1024*1024);
  // The real existing catalog codec must reject the inline body before
  // encryption, not silently trim its rules or weaken the envelope bound.
  let err=key.seal("processor-activation-inline-fixture","1",&loaded).unwrap_err();
  assert!(format!("{err:#}").contains("catalog body exceeds bound"));
  let pointer=PolicyPointerFixture{schema:1,binding:b.clone(),repo_id:repo.clone(),revision:loaded.revision(),digest:ManagedWriteRecipe::policy_digest(&loaded)?,canonical_bytes:canonical.len() as u64};
  assert_eq!(pointer.digest,blake3::hash(&canonical).to_hex().to_string());
  let wire=key.seal("processor-activation-pointer-fixture","1",&pointer)?;
  let reopened:PolicyPointerFixture=key.open("processor-activation-pointer-fixture","1",&wire)?;
  assert_eq!(reopened,pointer);assert_eq!(reopened.binding,b);assert_eq!(reopened.repo_id,repo);
  let mut invalid=serde_json::to_value(&pointer)?;invalid.as_object_mut().unwrap().remove("digest");
  assert!(serde_json::from_value::<PolicyPointerFixture>(invalid).is_err());
  let mut invalid=serde_json::to_value(&pointer)?;invalid.as_object_mut().unwrap().insert("extra".into(),serde_json::Value::Null);
  assert!(serde_json::from_value::<PolicyPointerFixture>(invalid).is_err());
  assert_eq!(ps.load()?,saved);
  Ok(())
 }
}

#[cfg(test)]
mod packed_anchor_v2_contract_tests {
 use super::*;
 use crate::immutable_pack::{self,Domain,Format,Entry,Identity,Placement,Manifest,PackInfo,PackClass};
 // Detached normative test contract only. Never included in Catalog, Live,
 // Receipt, read/recovery dispatch, or physical GC; not proof of activation.
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 enum Layout{PackedDataV2}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 struct PackedAnchorV2{
  layout:Layout,binding_id:String,repo_id:String,logical_id:String,proposal_id:String,origin_path:String,
  directory_id:String,parent_id:String,content_version:String,logical_revision:u64,
  introduced_catalog_generation:u64,pack_manifest_generation:u64,pack_id:String,offset:u64,stored_len:u64,
  stored_digest:String,logical_size:u64,logical_digest:String,policy_revision:u64,
  format:Format,encrypted:bool,#[serde(deserialize_with="explicit_key_version")]key_version:Option<u32>,temperature:u8,
 }
 fn explicit_key_version<'de,D:serde::Deserializer<'de>>(d:D)->std::result::Result<Option<u32>,D::Error>{Option::<u32>::deserialize(d)}
 impl PackedAnchorV2{
  fn validate(&self)->Result<()>{
   ensure!([&self.binding_id,&self.repo_id,&self.logical_id,&self.proposal_id,&self.directory_id,&self.parent_id,
    &self.content_version,&self.pack_id,&self.stored_digest,&self.logical_digest].into_iter().all(|s|opaque(s)),"invalid identity");
   ensure!(valid_path(&self.origin_path)&&self.logical_revision>0&&self.introduced_catalog_generation>0&&self.pack_manifest_generation>0&&self.policy_revision>0,"invalid version");
   ensure!(self.stored_len>0&&self.logical_size<=immutable_pack::MAX_RECORD as u64&&self.offset.checked_add(self.stored_len).is_some(),"invalid record extent");
   ensure!(if self.encrypted{self.key_version.is_some_and(|v|v>0)}else{self.key_version.is_none()},"invalid content key mode");Ok(())
  }
  // Only for normative tests against the *existing* actual Manifest shape.
  // The supplied origin and catalog generation are only fixture expectations.
  // Neither current rename semantics nor historical reachability is verified here.
  // Production must independently authenticate the catalog anchor, selected
  // generation, pack manifest and record, then recheck live path/history scope.
  fn matches_selected_descriptor(&self,binding_id:&str,repo_id:&str,logical_id:&str,proposal_id:&str,expected_origin:&str,catalog_generation:u64,manifest:&Manifest)->Result<()>{
   self.validate()?;
   ensure!(self.binding_id==binding_id&&self.repo_id==repo_id&&self.logical_id==logical_id&&self.proposal_id==proposal_id&&self.origin_path==expected_origin&&valid_path(expected_origin)&&catalog_generation>=self.introduced_catalog_generation,"selected anchor scope mismatch");
   ensure!(manifest.binding_id==self.binding_id&&manifest.generation==self.pack_manifest_generation,"exact pack generation required");
   let k=format!("data:{}",self.logical_id);
   ensure!(!manifest.tombstones.contains_key(&k),"selected pack entry tombstoned");
   let e=manifest.entries.get(&k).context("selected pack entry absent")?;
   let i=&e.identity;
   ensure!(i.domain==Domain::Data&&i.binding_id==self.binding_id&&i.logical_id==self.logical_id&&i.directory_id==self.directory_id&&i.source_version==self.content_version&&i.logical_revision==self.logical_revision&&i.policy_revision==self.policy_revision&&i.format==self.format&&i.encrypted==self.encrypted&&i.key_version==self.key_version&&i.plain_len==self.logical_size&&i.plain_digest==self.logical_digest,"record identity mismatch");
   ensure!(e.placement.parent_id==self.parent_id&&e.placement.temperature==self.temperature&&e.pack_id==self.pack_id&&e.offset==self.offset&&e.stored_len==self.stored_len&&e.stored_digest==self.stored_digest,"record location mismatch");
   let p=manifest.packs.get(&self.pack_id).context("selected pack absent")?;
   ensure!(p.id==self.pack_id&&p.domain==Domain::Data&&p.class.domain==Domain::Data&&p.class.binding_id==self.binding_id&&p.class.parent_id==self.parent_id&&p.class.directory_id.as_ref()==Some(&self.directory_id)&&p.class.policy_revision==self.policy_revision&&p.class.encrypted==self.encrypted&&p.class.key_version==self.key_version&&p.class.temperature==self.temperature&&p.payload_len<=p.len&&p.len<=32*1024*1024&&self.offset.checked_add(self.stored_len).is_some_and(|end|end<=p.payload_len),"pack class or extent mismatch");
   Ok(())
  }
 }
 fn v2()->PackedAnchorV2{
  PackedAnchorV2{layout:Layout::PackedDataV2,binding_id:"a".repeat(64),repo_id:"b".repeat(64),logical_id:"c".repeat(64),proposal_id:"d".repeat(64),origin_path:"docs/synthetic.bin".into(),directory_id:"e".repeat(64),parent_id:"f".repeat(64),content_version:"1".repeat(64),logical_revision:2,introduced_catalog_generation:3,pack_manifest_generation:4,pack_id:"2".repeat(64),offset:0,stored_len:31,stored_digest:"3".repeat(64),logical_size:7,logical_digest:"4".repeat(64),policy_revision:1,format:Format::Raw,encrypted:true,key_version:Some(1),temperature:1}
 }
 // A plain fixture descriptor is never an authenticated catalog or authorization witness.
 fn manifest(a:&PackedAnchorV2)->Manifest{
  let entry=Entry{identity:Identity{logical_id:a.logical_id.clone(),source_version:a.content_version.clone(),logical_revision:a.logical_revision,binding_id:a.binding_id.clone(),directory_id:a.directory_id.clone(),policy_revision:a.policy_revision,domain:Domain::Data,format:a.format,encrypted:a.encrypted,key_version:a.key_version,plain_len:a.logical_size,plain_digest:a.logical_digest.clone()},placement:Placement{parent_id:a.parent_id.clone(),temperature:a.temperature},pack_id:a.pack_id.clone(),offset:a.offset,stored_len:a.stored_len,stored_digest:a.stored_digest.clone()};
  let info=PackInfo{domain:Domain::Data,class:PackClass{domain:Domain::Data,binding_id:a.binding_id.clone(),parent_id:a.parent_id.clone(),directory_id:Some(a.directory_id.clone()),policy_revision:a.policy_revision,key_version:a.key_version,encrypted:a.encrypted,temperature:a.temperature},id:a.pack_id.clone(),len:1024,payload_len:a.stored_len};
  Manifest{generation:a.pack_manifest_generation,binding_id:a.binding_id.clone(),entries:BTreeMap::from([(format!("data:{}",a.logical_id),entry)]),packs:BTreeMap::from([(a.pack_id.clone(),info)]),tombstones:BTreeMap::new()}
 }
 #[test]fn packed_anchor_wire_is_separate_and_legacy_anchor_bytes_unchanged()->Result<()>{
  let a=v2();
  let old=Anchor{logical_id:a.logical_id.clone(),proposal_id:a.proposal_id.clone(),storage_id:"5".repeat(64),origin_path:a.origin_path.clone(),logical_size:a.logical_size,logical_digest:a.logical_digest.clone(),manifest_digest:"6".repeat(64)};
  let old_raw=format!(r#"{{"logical_id":"{}","proposal_id":"{}","storage_id":"{}","origin_path":"docs/synthetic.bin","logical_size":7,"logical_digest":"{}","manifest_digest":"{}"}}"#,old.logical_id,old.proposal_id,old.storage_id,old.logical_digest,old.manifest_digest);
  assert_eq!(serde_json::to_vec(&old)?,old_raw.as_bytes());assert_eq!(serde_json::from_str::<Anchor>(&old_raw)?,old);
  assert!(serde_json::from_str::<PackedAnchorV2>(&old_raw).is_err());
  let raw=serde_json::to_vec(&a)?;assert_eq!(serde_json::from_slice::<PackedAnchorV2>(&raw)?,a);
  assert!(serde_json::from_slice::<Anchor>(&raw).is_err());
  for field in ["layout","binding_id","repo_id","logical_id","proposal_id","origin_path","directory_id","parent_id","content_version","logical_revision","introduced_catalog_generation","pack_manifest_generation","pack_id","offset","stored_len","stored_digest","logical_size","logical_digest","policy_revision","format","encrypted","key_version","temperature"]{
   let mut x=serde_json::to_value(&a)?;x.as_object_mut().unwrap().remove(field);assert!(serde_json::from_value::<PackedAnchorV2>(x).is_err(),"{field}");
  }
  for (name,value) in [("layout",serde_json::json!("LegacyV1")),("storage_id",serde_json::json!("legacy")),("manifest_digest",serde_json::json!("legacy")),("extra",serde_json::json!(true))]{
   let mut x=serde_json::to_value(&a)?;x.as_object_mut().unwrap().insert(name.into(),value);assert!(serde_json::from_value::<PackedAnchorV2>(x).is_err(),"{name}");
  }
  // Explicit null is permitted only for clear records; the field is required.
  let mut clear=a.clone();clear.encrypted=false;clear.key_version=None;
  let wire=serde_json::to_vec(&clear)?;let parsed=serde_json::from_slice::<PackedAnchorV2>(&wire)?;parsed.validate()?;
  let mut x=serde_json::to_value(&clear)?;x.as_object_mut().unwrap().remove("key_version");assert!(serde_json::from_value::<PackedAnchorV2>(x).is_err());
  Ok(())
 }
 #[test]fn packed_anchor_selected_manifest_descriptor_rejections()->Result<()>{
  let a=v2();let m=manifest(&a);
  let matches=|v:&PackedAnchorV2,g:u64,x:&Manifest|v.matches_selected_descriptor(&a.binding_id,&a.repo_id,&a.logical_id,&a.proposal_id,&a.origin_path,g,x);
  matches(&a,3,&m)?;matches(&a,8,&m)?;assert!(matches(&a,2,&m).is_err());
  for g in [3,5]{let mut changed=m.clone();changed.generation=g;assert!(matches(&a,8,&changed).is_err());}
  let key=format!("data:{}",a.logical_id);
  let mut bad=m.clone();bad.entries.get_mut(&key).unwrap().identity.source_version="7".repeat(64);assert!(matches(&a,8,&bad).is_err());
  let mut bad=m.clone();bad.entries.get_mut(&key).unwrap().offset=1;assert!(matches(&a,8,&bad).is_err());
  let mut bad=m.clone();bad.entries.get_mut(&key).unwrap().identity.plain_digest="7".repeat(64);assert!(matches(&a,8,&bad).is_err());
  let mut bad=m.clone();bad.packs.get_mut(&a.pack_id).unwrap().class.directory_id=None;assert!(matches(&a,8,&bad).is_err());
  let mut bad=m.clone();bad.packs.get_mut(&a.pack_id).unwrap().payload_len=30;assert!(matches(&a,8,&bad).is_err());
  let mut bad=m.clone();bad.entries.remove(&key);assert!(matches(&a,8,&bad).is_err());
  let mut changed=a.clone();changed.proposal_id="7".repeat(64);assert!(matches(&changed,8,&m).is_err());
  let mut changed=a.clone();changed.key_version=None;assert!(matches(&changed,8,&m).is_err());
  let mut changed=a.clone();changed.key_version=Some(0);assert!(matches(&changed,8,&m).is_err());
  let mut changed=a.clone();changed.encrypted=false;assert!(matches(&changed,8,&m).is_err());
  let mut changed=a.clone();changed.origin_path="docs/other-valid.bin".into();assert!(changed.validate().is_ok());assert!(matches(&changed,8,&m).is_err());
  assert!(a.matches_selected_descriptor(&"7".repeat(64),&a.repo_id,&a.logical_id,&a.proposal_id,&a.origin_path,8,&m).is_err());
  assert!(a.matches_selected_descriptor(&a.binding_id,&a.repo_id,&"7".repeat(64),&a.proposal_id,&a.origin_path,8,&m).is_err());
  let mut bad=m.clone();bad.tombstones.insert(key.clone(),immutable_pack::Tombstone{logical_revision:a.logical_revision,source_version:a.content_version.clone()});assert!(matches(&a,8,&bad).is_err());
  Ok(())
 }
}


#[cfg(test)]
mod processor_activation_control_reference_contract_tests {
 use super::*;
 use crate::processor_policy::{Effective,Policy,ManagedWriteRecipe};

 // Pure fixture only: the expected values stand for independently obtained
 // authoritative evidence. This type does not authenticate, grant authority,
 // persist or publish anything, nor establish continuity beyond the one
 // exact activation anchor. No production wire schema is registered.
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 struct ExactOwnerScopeFixture{
   binding:Binding,repo_id:String,owner_scope_id:String,control_generation:u64,
   activation_catalog_generation:u64,activation_catalog_digest:String,
 }
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
 #[serde(deny_unknown_fields)]
 struct ControlReferenceFixture {
   schema:u32,scope:ExactOwnerScopeFixture,desired_policy_revision:u64,
   policy_digest:String,canonical_policy_bytes:u64,
 }
 fn check_reference(r:&ControlReferenceFixture,expected:&ExactOwnerScopeFixture,
                    expected_desired_revision:u64,expected_digest:&str,
                    expected_size:u64,body:&[u8])->Result<Policy>{
   const POLICY_BODY_MAX:usize=1024*1024; // existing independent desired-policy save/read bound
   ensure!(r.schema==1&&r.scope==*expected&&opaque(&expected.repo_id)&&opaque(&expected.owner_scope_id)
      &&expected.control_generation>0&&expected.activation_catalog_generation>0
      &&opaque(&expected.activation_catalog_digest),"fixture exact activation scope");
   ensure!(expected_desired_revision>0&&expected_desired_revision<u64::MAX&&r.desired_policy_revision==expected_desired_revision
      &&opaque(expected_digest)&&r.policy_digest==expected_digest
      &&expected_size>0&&expected_size<=POLICY_BODY_MAX as u64
      &&r.canonical_policy_bytes==expected_size&&body.len() as u64==expected_size,
      "fixture reference revision/digest/length");
   ensure!(blake3::hash(body).to_hex().as_str()==expected_digest,"fixture body digest");
   let policy:Policy=serde_json::from_slice(body)?;
   ensure!(policy.binding()==&expected.binding&&policy.revision()==expected_desired_revision,
      "fixture policy identity");
   ensure!(serde_json::to_vec(&policy)?==body&&ManagedWriteRecipe::policy_digest(&policy)?==expected_digest,
      "fixture canonical checked policy");
   Ok(policy)
 }
 #[test]
 fn pure_control_reference_requires_exact_expected_scope_and_canonical_policy()->Result<()>{
   let repo="a".repeat(64);
   let binding=Binding::new("managed-local",&repo,&repo)
       .map_err(|_|anyhow::anyhow!("synthetic binding"))?;
   let expected=ExactOwnerScopeFixture{binding:binding.clone(),repo_id:repo,
       owner_scope_id:"b".repeat(64),control_generation:2,
       activation_catalog_generation:7,activation_catalog_digest:"c".repeat(64)};
   // A serialized in-memory desired revision, not a saved or active policy.
   let mut json=serde_json::to_value(Policy::new(binding,Effective::default(),vec![])?)?;
   json["revision"]=serde_json::json!(1);
   let policy:Policy=serde_json::from_value(json)?;
   let body=serde_json::to_vec(&policy)?;
   let digest=ManagedWriteRecipe::policy_digest(&policy)?;
   let bytes=body.len() as u64;
   let r=ControlReferenceFixture{schema:1,scope:expected.clone(),desired_policy_revision:1,
       policy_digest:digest.clone(),canonical_policy_bytes:bytes};
   assert_eq!(check_reference(&r,&expected,1,&digest,bytes,&body)?,policy);
   // The current pure recipe API stores desired revision + 1 in the Record.
   // It does not establish owner authorization: true below is fixture scope only.
   let recipe=ManagedWriteRecipe::freeze(&policy,&expected.binding,"docs/fixture.bin",true,true,1,1,&digest)?;
   assert_eq!(r.desired_policy_revision.checked_add(1),Some(recipe.policy_revision));
   assert_eq!(recipe.policy_revision,2);
   let mut wrong=r.clone();wrong.desired_policy_revision=recipe.policy_revision;
   assert!(check_reference(&wrong,&expected,1,&digest,bytes,&body).is_err());
   let mut overflow=r.clone();overflow.desired_policy_revision=u64::MAX;
   assert!(check_reference(&overflow,&expected,u64::MAX,&digest,bytes,&body).is_err());

   // Zero is only the separately trusted legacy genesis in the current route.
   let genesis=Policy::new(expected.binding.clone(),Effective::default(),vec![])?;
   let genesis_body=serde_json::to_vec(&genesis)?;
   let genesis_digest=ManagedWriteRecipe::policy_digest(&genesis)?;
   let legacy=ManagedWriteRecipe::freeze(&genesis,&expected.binding,"docs/fixture.bin",true,true,1,0,&genesis_digest)?;
   assert_eq!(genesis.revision(),0);assert_eq!(legacy.policy_revision,1);
   let zero=ControlReferenceFixture{schema:1,scope:expected.clone(),desired_policy_revision:0,
       policy_digest:genesis_digest.clone(),canonical_policy_bytes:genesis_body.len() as u64};
   assert!(check_reference(&zero,&expected,0,&genesis_digest,genesis_body.len() as u64,&genesis_body).is_err());
   let mut bad=r.clone();bad.schema=2;assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.scope.owner_scope_id="d".repeat(64);assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.scope.control_generation+=1;assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.scope.activation_catalog_generation+=1;assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.scope.activation_catalog_digest="e".repeat(64);assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.desired_policy_revision+=1;assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.policy_digest="f".repeat(64);assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   let mut bad=r.clone();bad.canonical_policy_bytes+=1;assert!(check_reference(&bad,&expected,1,&digest,bytes,&body).is_err());
   assert!(check_reference(&r,&expected,1,&digest,bytes,&body[..body.len()-1]).is_err());
   let mut changed=body.clone();changed[0]=b' ';assert!(check_reference(&r,&expected,1,&digest,bytes,&changed).is_err());
   let mut bad=r.clone();bad.canonical_policy_bytes=1024*1024+1;assert!(check_reference(&bad,&expected,1,&digest,bad.canonical_policy_bytes,&body).is_err());
   let mut unknown=serde_json::to_value(&r)?;unknown.as_object_mut().unwrap().insert("unsupported".into(),serde_json::Value::Null);
   assert!(serde_json::from_value::<ControlReferenceFixture>(unknown).is_err());
   let mut missing=serde_json::to_value(&r)?;missing.as_object_mut().unwrap().remove("policy_digest");
   assert!(serde_json::from_value::<ControlReferenceFixture>(missing).is_err());
   Ok(())
 }
}

#[cfg(test)]
mod preview_explicit_path_witness_contract_tests {
 use super::*;

 // Pure catalog-shape fixture: none of these values are authenticated
 // authority, a live catalog read, a preview ticket, or a source open.
 // In this narrow scenario an explicit containing directory and explicit
 // parent of that directory are required; no root identity is invented.
 fn check_explicit_path(c:&Catalog,marker:&Marker,expected_generation:u64,
    file_id:&str,exact_path:&str,directory_id:&str,parent_id:&str)->Result<Anchor>{
   c.validate(marker)?;
   ensure!(expected_generation>0&&c.generation==expected_generation&&c.version==2,
     "fixture current explicit catalog generation required");
   ensure!(opaque(file_id)&&opaque(directory_id)&&opaque(parent_id)&&directory_id!=parent_id,
     "fixture stable identities required");
   let f=c.files.get(file_id).context("fixture no current live file")?;
   ensure!(f.path==exact_path&&valid_path(exact_path),"fixture exact current spelling required");
   let (dir,_)=exact_path.rsplit_once('/').context("fixture no explicit containing directory")?;
   let (parent,_)=dir.rsplit_once('/').context("fixture no explicit parent of containing directory")?;
   ensure!(c.directory_path(directory_id)==Some(dir)&&c.directory_path(parent_id)==Some(parent)
       &&!c.directory_deleted(directory_id)&&!c.directory_deleted(parent_id),
       "fixture explicit directory identities do not match current exact paths");
   Ok(f.anchor.clone())
 }

 #[test]
 fn explicit_directory_and_exact_spelling_fixture_refuses_unknown_parent_and_replaced_id()->Result<()>{
   let repo_id="a".repeat(64);
   let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
   let marker=Marker{format:1,binding:binding.clone(),repo_id:repo_id.clone()};
   let file_id="b".repeat(64);let proposal_id="c".repeat(64);
   let directory_id="d".repeat(64);let parent_id="e".repeat(64);
   let path="Projects/Docs/Photo.PNG";
   let anchor=Anchor{logical_id:file_id.clone(),proposal_id:proposal_id.clone(),
     storage_id:store_id(&file_id,&proposal_id),origin_path:path.into(),
     logical_size:3,logical_digest:blake3::hash(b"abc").to_hex().to_string(),
     manifest_digest:"f".repeat(64)};
   let mut c=Catalog{version:2,binding,repo_id,generation:7,files:BTreeMap::new(),
     tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
   c.files.insert(file_id.clone(),Live{path:path.into(),anchor:anchor.clone()});
   c.dirs.insert(directory_id.clone(),Directory{path:"Projects/Docs".into()});
   c.dirs.insert(parent_id.clone(),Directory{path:"Projects".into()});
   assert_eq!(check_explicit_path(&c,&marker,7,&file_id,path,&directory_id,&parent_id)?,anchor);
   // Existing convenience lookup folds case; it is not exact current spelling.
   assert_eq!(c.file_by_path("projects/docs/photo.png").unwrap().path,path);
   assert!(check_explicit_path(&c,&marker,7,&file_id,"projects/docs/photo.png",&directory_id,&parent_id).is_err());
   assert!(check_explicit_path(&c,&marker,6,&file_id,path,&directory_id,&parent_id).is_err());
   let mut implicit=c.clone();implicit.dirs.remove(&directory_id);implicit.validate(&marker)?;
   assert!(check_explicit_path(&implicit,&marker,7,&file_id,path,&directory_id,&parent_id).is_err());
   let mut v1=c.clone();v1.version=1;v1.dirs.clear();v1.validate(&marker)?;
   assert!(check_explicit_path(&v1,&marker,7,&file_id,path,&directory_id,&parent_id).is_err());
   let mut root=c.clone();root.files.get_mut(&file_id).unwrap().path="Photo.PNG".into();root.validate(&marker)?;
   assert!(check_explicit_path(&root,&marker,7,&file_id,"Photo.PNG",&directory_id,&parent_id).is_err());
   let mut replaced=c.clone();let old=replaced.dirs.remove(&directory_id).unwrap();
   replaced.deleted_dirs.insert(directory_id.clone(),DeletedDirectory{last:old.clone(),generation:7});
   let new_id="1".repeat(64);replaced.dirs.insert(new_id.clone(),old);replaced.validate(&marker)?;
   assert!(check_explicit_path(&replaced,&marker,7,&file_id,path,&directory_id,&parent_id).is_err());
   assert_eq!(check_explicit_path(&replaced,&marker,7,&file_id,path,&new_id,&parent_id)?,anchor);
   let mut renamed=c.clone();renamed.generation=8;
   let new_path="Projects/Docs/Renamed.PNG";renamed.files.get_mut(&file_id).unwrap().path=new_path.into();
   assert!(check_explicit_path(&renamed,&marker,8,&file_id,path,&directory_id,&parent_id).is_err());
   assert_eq!(check_explicit_path(&renamed,&marker,8,&file_id,new_path,&directory_id,&parent_id)?,anchor);
   assert_eq!(renamed.files[&file_id].anchor.origin_path,path);
   let mut dead=c.clone();let old=dead.files.remove(&file_id).unwrap();dead.tombstones.insert(file_id.clone(),Deleted{last:old,generation:7});
   dead.validate(&marker)?;
   assert!(check_explicit_path(&dead,&marker,7,&file_id,path,&directory_id,&parent_id).is_err());
   Ok(())
 }
}

// Partial production seam. Only a trusted active owner implementation may
// supply a freshly authenticated item/policy observation. No default grant,
// provider implementation, or request-selected witness source is installed.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct ManagedPreviewScope{
 pub profile:crate::desktop_preview::ProfileBinding,
 pub owner_session:String,pub owner_epoch:String,pub owner_generation:u64,
 pub active_policy_generation:u64,pub active_policy_revision:u64,pub key_version:u32,
}
impl ManagedPreviewScope{
 pub(crate) fn valid(&self)->bool{
  !self.profile.profile.is_empty()&&!self.profile.root_identity.is_empty()&&
  opaque(&self.owner_session)&&opaque(&self.owner_epoch)&&self.owner_generation>0&&
  self.active_policy_generation>0&&self.active_policy_revision>0&&self.key_version>0
 }
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct ManagedPreviewWitness{
 pub scope:ManagedPreviewScope,pub repo_id:String,pub catalog_generation:u64,
 pub current:crate::preview_pack::CurrentPreview,
}
/// Current, separately authenticated shared publication authorization. The
/// complete item witness is local to this device; only the four portable
/// fields contribute to the pack identity. No local installation is granted.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct ManagedNativePreviewWorkerGrant{
 pub witness:ManagedPreviewWitness,pub active_policy_digest:String,
 pub shared_publication_scope:String,pub shared_publication_generation:u64,
 pub shared_policy_digest:String,pub package_digest:String,
}
impl ManagedNativePreviewWorkerGrant{
 fn portable_reference(&self,w:&ManagedPreviewWitness)->Result<[u8;32]>{
  ensure!(&self.witness==w&&w.scope.valid()&&opaque(&w.repo_id)&&w.catalog_generation>0&&
   w.current.self_hosted&&w.current.policy_revision==w.scope.active_policy_revision&&w.current.key_version==w.scope.key_version&&
   opaque(&self.active_policy_digest)&&opaque(&self.shared_publication_scope)&&self.shared_publication_generation>0&&
   opaque(&self.shared_policy_digest)&&opaque(&self.package_digest),"native preview shared owner grant mismatch");
  let ext=Path::new(&w.current.relative_path).extension().and_then(|e|e.to_str()).map(str::to_ascii_lowercase);
  ensure!(matches!(ext.as_deref(),Some("pdf"|"mp4"|"docx"|"xlsx"|"pptx")),"native preview shared grant extension mismatch");
  crate::preview_pack::native_shared_publication_reference(&self.shared_publication_scope,self.shared_publication_generation,&self.shared_policy_digest,&self.package_digest)
 }
}
pub(crate) trait AuthenticatedManagedPreviewWitness{
 fn current_native_worker_grant(&self,_w:&ManagedPreviewWitness)->Option<ManagedNativePreviewWorkerGrant>{None}
 // Trusted owner boundary, not a deserialized UI request. The provider must
 // establish current session/root/epoch/policy and actual source version.
 fn current_witness(&self,_scope:&ManagedPreviewScope,_path:&str)->Option<ManagedPreviewWitness>{None}
}
pub(crate) struct ManagedPreviewIndex<'r,'a,A:Authority,W:AuthenticatedManagedPreviewWitness>{
 repo:&'r LocalManagedRepository<'a,A>,key:&'r CatalogKey,
 expected:ManagedPreviewScope,witness:&'r W,catalog_generation:u64,
 // Generation files never change and every check compares the latest number,
 // so one authenticated read serves the whole lifetime of this index.
 catalog:Catalog,
}
impl<'r,'a,A:Authority,W:AuthenticatedManagedPreviewWitness> ManagedPreviewIndex<'r,'a,A,W>{
 pub(crate) fn new(repo:&'r LocalManagedRepository<'a,A>,key:&'r CatalogKey,
        expected:ManagedPreviewScope,witness:&'r W)->Result<Self>{
  ensure!(expected.valid(),"managed preview owner scope unavailable");
  repo.catalog_guard(key)?;repo.pack_guard()?;
  let catalog_generation=repo.catalog_latest(key)?;ensure!(catalog_generation>0,"managed preview catalog unavailable");
  let catalog=repo.read_catalog(catalog_generation,key)?;
  Ok(Self{repo,key,expected,witness,catalog_generation,catalog})
 }
 pub(crate) fn lists_file(&self,logical_id:&str)->bool{self.catalog.files.contains_key(logical_id)}
 fn verified_current(&self,profile:&crate::desktop_preview::ProfileBinding,path:&str)->Result<crate::preview_pack::CurrentPreview>{
  ensure!(profile==&self.expected.profile&&crate::desktop_preview::valid_path(path),"preview scope mismatch");
  let w=self.witness.current_witness(&self.expected,path).context("authenticated current item witness unavailable")?;
  ensure!(w.scope==self.expected&&w.repo_id==self.repo.marker.repo_id&&w.catalog_generation==self.catalog_generation,
    "managed preview owner or catalog witness mismatch");
  let c=&w.current;
  ensure!(c.profile==*profile&&c.relative_path==path&&c.binding_id==self.repo.pack_binding()?&&
   c.policy_revision==self.expected.active_policy_revision&&c.key_version==self.expected.key_version&&
   c.self_hosted&&c.renderer_version>0&&crate::desktop_preview::valid_version(&c.source),
   "managed preview policy or source witness mismatch");
  ensure!((crate::desktop_preview::MIN_EDGE..=crate::desktop_preview::MAX_EDGE).contains(&c.max_edge),
   "managed preview edge invalid");
  let n=self.repo.catalog_latest(self.key)?;
  ensure!(n==w.catalog_generation,"managed preview catalog observation stale");
  let catalog=&self.catalog;
  let file=catalog.files.get(&c.logical_id).context("current preview item unavailable")?;
  ensure!(file.path==path&&file.anchor.proposal_id==c.content_version&&
   file.anchor.logical_size==c.source.size&&file.anchor.logical_digest.eq_ignore_ascii_case(&c.source.hash),
   "managed preview content or current path mismatch");
  ensure!(self.repo.preview_placement_allowed(catalog,&c.logical_id,path,&c.directory_id,&c.parent_id)?,"managed preview item or directory authority unavailable");
  self.repo.catalog_guard(self.key)?;self.repo.pack_guard()?;
  ensure!(self.repo.catalog_latest(self.key)?==n&&
   self.witness.current_witness(&self.expected,path).as_ref()==Some(&w),
   "managed preview owner observation changed");
  ensure!(self.repo.preview_placement_allowed(catalog,&c.logical_id,path,&c.directory_id,&c.parent_id)?,"managed preview item or directory authority changed");
  Ok(w.current)
 }
 pub(crate) fn read_current_preview(&self,profile:&crate::desktop_preview::ProfileBinding,path:&str,
          codec:&impl crate::immutable_pack::RecordCodec)->Result<crate::desktop_preview::Preview>{
  let ticket=crate::preview_pack::capture(self,profile,path)?;
  let reference=crate::preview_pack::worker_reference(self,&ticket)?;
  // No logical object or original source opener is invoked in this path.
  self.repo.at_latest_pack(|generation|{
   let preview=crate::preview_pack::read_preview_with_worker_reference(self.repo,self,&ticket,generation,codec,reference)?;
   self.finish_current_preview(&ticket,generation,reference,preview)
  })
 }
 fn finish_current_preview(&self,ticket:&crate::preview_pack::PreviewTicket,generation:u64,
   reference:Option<[u8;32]>,preview:crate::desktop_preview::Preview)->Result<crate::desktop_preview::Preview>{
  ensure!(self.repo.latest_pack()?==generation,"preview pack generation changed");
  crate::preview_pack::recheck_worker(self,ticket,reference)?;
  ensure!(self.repo.latest_pack()?==generation,"preview pack generation changed during final authority observation");
  Ok(preview)
 }
}
impl<A:Authority,W:AuthenticatedManagedPreviewWitness> crate::preview_pack::AuthorizedPreviewIndex for ManagedPreviewIndex<'_,'_,A,W>{
 fn current_preview_worker_authority(&self,profile:&crate::desktop_preview::ProfileBinding,path:&str)->crate::preview_pack::PreviewWorkerAuthority{
  use crate::preview_pack::PreviewWorkerAuthority as WorkerAuthority;
  let Ok(current)=self.verified_current(profile,path) else{return WorkerAuthority::NotAuthorized};
  let ext=Path::new(path).extension().and_then(|e|e.to_str()).map(str::to_ascii_lowercase);
  match ext.as_deref(){
   Some("png"|"jpg"|"jpeg")=>WorkerAuthority::Ordinary,
   Some("pdf"|"mp4"|"docx"|"xlsx"|"pptx")=>{
    let Some(w)=self.witness.current_witness(&self.expected,path) else{return WorkerAuthority::NativeRequired(None)};
    if w.scope!=self.expected||w.repo_id!=self.repo.marker.repo_id||w.catalog_generation!=self.catalog_generation||w.current!=current{
     return WorkerAuthority::NativeRequired(None)
    }
    let grant=self.witness.current_native_worker_grant(&w);
    let reference=grant.as_ref().and_then(|g|g.portable_reference(&w).ok());
    if self.verified_current(profile,path).ok().as_ref()!=Some(&current)||
     self.witness.current_witness(&self.expected,path).as_ref()!=Some(&w)||
     self.witness.current_native_worker_grant(&w)!=grant{
     return WorkerAuthority::NativeRequired(None)
    }
    WorkerAuthority::NativeRequired(reference)
   }
   _=>WorkerAuthority::NotAuthorized,
  }
 }
 fn current(&self,profile:&crate::desktop_preview::ProfileBinding,path:&str)->Option<crate::preview_pack::CurrentPreview>{
  self.verified_current(profile,path).ok()
 }
}

// Private owner-bound HTTP source. The real owner must provide current
// authenticated witness/key/catalog authority; no configuration or UI path
// attaches this by default. Keep original bytes opener out of this interface.
pub(crate) struct ManagedThumbnailHttpRead{
 ticket:crate::preview_pack::PreviewTicket,generation:u64,manifest_digest:[u8;32],reference:Option<[u8;32]>,
 scope:ManagedPreviewScope,catalog_generation:u64,request:crate::desktop_preview::Request,preview:crate::desktop_preview::Preview,
}
pub(crate) trait ManagedThumbnailHttpSource:Send+Sync{
 fn profile(&self)->crate::desktop_preview::ProfileBinding;
 fn check_workspace(&self,w:&crate::model::Workspace)->Result<()>;
 fn read(&self,w:&crate::model::Workspace,q:&crate::desktop_preview::Request)->Result<ManagedThumbnailHttpRead>;
 fn finish(&self,w:&crate::model::Workspace,read:ManagedThumbnailHttpRead)->Result<crate::desktop_preview::Preview>;
}
// The authenticated session owner keeps this non-clone capability. Router clones
// keep only a deny-on-revocation source. Drop/logout never switches to another
// thumbnail source. In-flight operations retain their own reference until the
// observed final check; this is not an atomic backend lease.
type ThumbnailSlot=std::sync::Mutex<Option<std::sync::Arc<dyn ManagedThumbnailHttpSource>>>;
pub(crate) struct ManagedThumbnailOwnerLifetime{
 source:std::sync::Arc<ThumbnailSlot>,
}
pub struct ManagedThumbnailLogout(std::sync::Weak<ThumbnailSlot>);
impl ManagedThumbnailLogout{
 pub fn revoke(&self){
  if let Some(source)=self.0.upgrade(){
   let mut slot=source.lock().unwrap_or_else(|poison|poison.into_inner());
   let retired=slot.take();drop(slot);drop(retired);
  }
 }
}
impl ManagedThumbnailOwnerLifetime{
 pub(crate) fn logout_handle(&self)->ManagedThumbnailLogout{
  ManagedThumbnailLogout(std::sync::Arc::downgrade(&self.source))
 }
 pub(crate) fn revoke(&self){self.logout_handle().revoke();}
}
impl Drop for ManagedThumbnailOwnerLifetime{fn drop(&mut self){self.revoke();}}
struct RevocableManagedThumbnailSource{
 profile:crate::desktop_preview::ProfileBinding,
 source:std::sync::Arc<ThumbnailSlot>,
}
impl RevocableManagedThumbnailSource{
 fn current(&self)->Result<std::sync::Arc<dyn ManagedThumbnailHttpSource>>{
  self.source.lock().map_err(|_|anyhow::anyhow!("Managed owner lifecycle unavailable"))?
   .as_ref().cloned().context("Managed owner lifecycle revoked")
 }
 fn recheck(&self,expected:&std::sync::Arc<dyn ManagedThumbnailHttpSource>)->Result<()>{
  ensure!(std::sync::Arc::ptr_eq(&self.current()?,expected),"Managed owner lifecycle changed");Ok(())
 }
}
impl ManagedThumbnailHttpSource for RevocableManagedThumbnailSource{
 fn profile(&self)->crate::desktop_preview::ProfileBinding{self.profile.clone()}
 fn check_workspace(&self,w:&crate::model::Workspace)->Result<()>{
  let source=self.current()?;source.check_workspace(w)?;self.recheck(&source)
 }
 fn read(&self,w:&crate::model::Workspace,q:&crate::desktop_preview::Request)->Result<ManagedThumbnailHttpRead>{
  let source=self.current()?;let read=source.read(w,q)?;self.recheck(&source)?;Ok(read)
 }
 fn finish(&self,w:&crate::model::Workspace,read:ManagedThumbnailHttpRead)->Result<crate::desktop_preview::Preview>{
  let source=self.current()?;let preview=source.finish(w,read)?;self.recheck(&source)?;Ok(preview)
 }
}
impl<A:Authority+Send+'static,W:AuthenticatedManagedPreviewWitness+Send+'static> ManagedThumbnailHttpOwner<A,W>{
 // Consumes the already verified typed owner. There is no unauthenticated
 // config deserialization or path-to-authority conversion here.
 pub(crate) fn into_lifetime(self)->(std::sync::Arc<dyn ManagedThumbnailHttpSource>,ManagedThumbnailOwnerLifetime){
  let profile=self.profile();
  let inner:std::sync::Arc<dyn ManagedThumbnailHttpSource>=std::sync::Arc::new(self);
  let source=std::sync::Arc::new(std::sync::Mutex::new(Some(inner)));
  let gate=std::sync::Arc::new(RevocableManagedThumbnailSource{profile,source:source.clone()});
  (gate,ManagedThumbnailOwnerLifetime{source})
 }
}
struct ManagedHttpParts<A:Authority,W:AuthenticatedManagedPreviewWitness>{authority:A,witness:W,key:CatalogKey,codec:crate::repository_key_codec::KeySuite}
pub(crate) struct ManagedThumbnailHttpOwner<A:Authority,W:AuthenticatedManagedPreviewWitness>{
 workspace_root:PathBuf,workspace_identity:String,repo:PathBuf,binding:Binding,repo_id:String,
 scope:ManagedPreviewScope,parts:std::sync::Mutex<ManagedHttpParts<A,W>>,
}
impl<A:Authority+Send,W:AuthenticatedManagedPreviewWitness+Send> ManagedThumbnailHttpOwner<A,W>{
 pub(crate) fn new(w:&crate::model::Workspace,repo:PathBuf,binding:Binding,repo_id:String,scope:ManagedPreviewScope,
  authority:A,witness:W,key:CatalogKey,codec:crate::repository_key_codec::KeySuite)->Result<Self>{
  w.verify()?;let m=fs::metadata(&w.root)?;let workspace_identity=crate::model::file_key(&w.root,&m);
  ensure!(m.is_dir()&&!workspace_identity.is_empty()&&scope.valid(),"Managed thumbnail workspace unavailable");
  let r=LocalManagedRepository::open(&repo,binding.clone(),&repo_id,&authority)?;
  ManagedPreviewIndex::new(&r,&key,scope.clone(),&witness)?;
  drop(r);
  let owner=Self{workspace_root:w.root.clone(),workspace_identity,repo,binding,repo_id,scope,parts:std::sync::Mutex::new(ManagedHttpParts{authority,witness,key,codec})};
  owner.check_workspace(w)?;Ok(owner)
 }
}
impl<A:Authority+Send,W:AuthenticatedManagedPreviewWitness+Send> ManagedThumbnailHttpSource for ManagedThumbnailHttpOwner<A,W>{
 fn profile(&self)->crate::desktop_preview::ProfileBinding{self.scope.profile.clone()}
 fn check_workspace(&self,w:&crate::model::Workspace)->Result<()>{
  w.verify()?;ensure!(w.root==self.workspace_root,"Managed thumbnail workspace mismatch");
  let m=fs::metadata(&w.root)?;
  ensure!(m.is_dir()&&crate::model::file_key(&w.root,&m)==self.workspace_identity,"Managed thumbnail workspace identity changed");
  w.verify()?;Ok(())
 }
 fn read(&self,w:&crate::model::Workspace,q:&crate::desktop_preview::Request)->Result<ManagedThumbnailHttpRead>{
  self.check_workspace(w)?;
  ensure!(q.profile==self.scope.profile.profile&&crate::desktop_preview::valid_path(&q.path)&&crate::desktop_preview::valid_version(&q.version),"Managed thumbnail request mismatch");
  let p=self.parts.lock().map_err(|_|anyhow::anyhow!("Managed thumbnail owner unavailable"))?;
  let repo=LocalManagedRepository::open(&self.repo,self.binding.clone(),&self.repo_id,&p.authority)?;
  let index=ManagedPreviewIndex::new(&repo,&p.key,self.scope.clone(),&p.witness)?;
  let ticket=crate::preview_pack::capture(&index,&self.scope.profile,&q.path)?;
  ensure!(ticket.request()==*q,"Managed thumbnail version/edge mismatch");
  let reference=crate::preview_pack::worker_reference(&index,&ticket)?;
  let (generation,(preview,manifest_digest))=repo.at_latest_pack(|generation|Ok((generation,
   crate::preview_pack::read_preview_with_manifest_receipt(&repo,&index,&ticket,generation,&p.codec,reference)?)))?;
  self.check_workspace(w)?;
  Ok(ManagedThumbnailHttpRead{ticket,generation,manifest_digest,reference,scope:self.scope.clone(),catalog_generation:index.catalog_generation,request:q.clone(),preview})
 }
 fn finish(&self,w:&crate::model::Workspace,read:ManagedThumbnailHttpRead)->Result<crate::desktop_preview::Preview>{
  self.check_workspace(w)?;
  ensure!(read.scope==self.scope&&read.ticket.request()==read.request,"Managed thumbnail receipt scope changed");
  let p=self.parts.lock().map_err(|_|anyhow::anyhow!("Managed thumbnail owner unavailable"))?;
  let repo=LocalManagedRepository::open(&self.repo,self.binding.clone(),&self.repo_id,&p.authority)?;
  let index=ManagedPreviewIndex::new(&repo,&p.key,self.scope.clone(),&p.witness)?;
  ensure!(index.catalog_generation==read.catalog_generation,"Managed thumbnail catalog changed");
  // The receipt crosses an async route boundary. Re-authenticate the same
  // manifest with the current owner key, not a stale cached authentication.
  let verified=crate::immutable_pack::verify_manifest(&repo,&repo.pack_binding()?,read.generation,&p.codec)?;
  ensure!(verified.authenticated(crate::immutable_pack::Domain::Preview,self.scope.key_version),"Managed thumbnail key changed");
  ensure!(verified.sealed_digest()==read.manifest_digest,"Managed thumbnail sealed manifest identity changed");
  // Validate encoded content before the last authenticated owner observation.
  let dims=crate::desktop_preview::validate_image(&read.preview.bytes,&read.preview.mime,read.request.max_edge)
      .map_err(|_|anyhow::anyhow!("Managed thumbnail encoded image invalid"))?;
  ensure!(read.preview.source==crate::desktop_preview::Source::Cloud&&dims==(read.preview.width,read.preview.height)&&
      read.preview.version==read.request.version,"Managed thumbnail response identity changed");
  self.check_workspace(w)?;
  index.finish_current_preview(&read.ticket,read.generation,read.reference,read.preview)
 }
}

#[cfg(all(test,windows))]
pub(crate) mod managed_preview_auth_adapter_tests{
 use super::*;
 use crate::{desktop_preview::{ProfileBinding,Version},preview_pack::{AuthorizedPreviewIndex,CurrentPreview},managed_local_security as security,repository_key_codec::KeySuite};
 use std::cell::{Cell,RefCell};
 struct FixtureAuthority{binding:Binding,repo_id:String,path:PathBuf,enabled:Cell<bool>}
 impl Authority for FixtureAuthority{
  fn root(&self,b:&Binding,id:&str,p:&Path)->bool{self.enabled.get()&&b==&self.binding&&id==self.repo_id&&p==self.path&&
    (if p.exists(){security::private_dir(p).is_ok()}else{security::local_ntfs(p).is_ok()})}
  fn local_atomic(&self,p:&Path)->bool{self.enabled.get()&&p==self.path&&security::local_ntfs(p).is_ok()}
  fn create_repository_root(&self,p:&Path)->Result<()>{ensure!(p==self.path&&self.enabled.get()&&!p.exists(),"fixture repository exists");security::create_private(p)}
  fn object(&self,b:&Binding,id:&str,path:&str)->bool{self.enabled.get()&&b==&self.binding&&opaque(id)&&valid_path(path)}
  fn directory(&self,b:&Binding,id:&str,path:&str)->bool{self.object(b,id,path)}
  fn catalog(&self,b:&Binding)->bool{self.enabled.get()&&b==&self.binding}
  fn all_packs(&self,b:&Binding)->bool{self.catalog(b)}
 }
 #[test]
 fn current_preview_catalog_bulk_projection_matches_single_and_rechecks_live_authority()->Result<()>{
  struct ProjectionAuthority{base:FixtureAuthority,denied:Cell<Option<&'static str>>}
  impl Authority for ProjectionAuthority{
   fn root(&self,b:&Binding,id:&str,p:&Path)->bool{self.base.root(b,id,p)}
   fn local_atomic(&self,p:&Path)->bool{self.base.local_atomic(p)}
   fn create_repository_root(&self,p:&Path)->Result<()>{self.base.create_repository_root(p)}
   fn object(&self,b:&Binding,id:&str,p:&str)->bool{self.denied.get()!=Some(p)&&self.base.object(b,id,p)}
   fn directory(&self,b:&Binding,id:&str,p:&str)->bool{self.denied.get()!=Some(p)&&self.base.directory(b,id,p)}
   fn catalog(&self,b:&Binding)->bool{self.base.catalog(b)}
   fn all_packs(&self,b:&Binding)->bool{self.base.all_packs(b)}
  }
  let t=tempfile::tempdir()?;let root=t.path().canonicalize()?;security::local_ntfs(&root)?;
  let path=root.join("repo");let repo_id=blake3::hash(b"synthetic bulk preview catalog projection").to_hex().to_string();
  let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let authority=ProjectionAuthority{base:FixtureAuthority{binding:binding.clone(),repo_id:repo_id.clone(),path:path.clone(),enabled:Cell::new(true)},denied:Cell::new(None)};
  let repo=LocalManagedRepository::initialize(&path,binding.clone(),&repo_id,&authority)?;
  let parameters=PublicParameters{scheme:1,salt:[53;32],key_version:1};
  let key=CatalogKey::new("synthetic metadata-only fixture",&parameters,&binding,&repo_id)?;
  let mut catalog=Catalog{version:2,binding,repo_id,generation:1,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
  for (logical,relative) in [("1","Projects/Docs/a.png"),("2","Projects/Docs/b.pdf"),("3","top.png"),("4","Projects/NoDirectory/c.png")]{
   let id=logical.repeat(64);let proposal="c".repeat(64);
   catalog.files.insert(id.clone(),Live{path:relative.into(),anchor:Anchor{logical_id:id.clone(),proposal_id:proposal.clone(),storage_id:store_id(&id,&proposal),origin_path:relative.into(),logical_size:3,logical_digest:blake3::hash(b"abc").to_hex().to_string(),manifest_digest:"f".repeat(64)}});
  }
  catalog.dirs.insert("d".repeat(64),Directory{path:"Projects/Docs".into()});
  catalog.dirs.insert("e".repeat(64),Directory{path:"Projects".into()});
  repo.commit_catalog(0,&catalog,&key,||Ok(()))?;
  let paths=["Projects/Docs/a.png","Projects/Docs/b.pdf"];
  let expected=paths.iter().map(|path|repo.current_preview_catalog_metadata(&key,1,path)?.context("fixture single metadata missing")).collect::<Result<Vec<_>>>()?;
  assert!(repo.current_preview_catalog_metadata(&key,1,"top.png")?.is_none());
  assert!(repo.current_preview_catalog_metadata(&key,1,"Projects/NoDirectory/c.png")?.is_none());
  FIXTURE_CATALOG_READ_ATTEMPTS.with(|v|v.set(0));
  FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.set(0));
  let mut got=Vec::new();repo.for_each_current_preview_catalog_metadata(&key,1,|_|true,|m|{got.push(m.clone());Ok(())})?;
  assert_eq!(got,expected);assert_eq!(FIXTURE_CATALOG_READ_ATTEMPTS.with(|v|v.get()),1);
  assert_eq!(FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.get()),0);
  let mut filtered=Vec::new();repo.for_each_current_preview_catalog_metadata(&key,1,|p|p.ends_with(".pdf"),|m|{filtered.push(m.clone());Ok(())})?;
  assert_eq!(filtered,vec![expected[1].clone()]);
  authority.denied.set(Some("Projects/Docs"));
  repo.for_each_current_preview_catalog_metadata(&key,1,|_|true,|_|anyhow::bail!("denied directory visited"))?;
  authority.denied.set(None);
  let mut revoked_visits=0;
  assert!(repo.for_each_current_preview_catalog_metadata(&key,1,|_|true,|m|{
   revoked_visits+=1;assert_eq!(m.path(),paths[0]);authority.denied.set(Some("Projects/Docs/a.png"));Ok(())
  }).is_err());assert_eq!(revoked_visits,1);authority.denied.set(None);
  let mut stale_visits=0;
  assert!(repo.for_each_current_preview_catalog_metadata(&key,2,|_|true,|_|{stale_visits+=1;Ok(())}).is_err());
  assert_eq!(stale_visits,0);
  let mut changed=catalog.clone();changed.generation=2;
  assert!(repo.for_each_current_preview_catalog_metadata(&key,1,|p|p==paths[0],|_|{
   repo.commit_catalog(1,&changed,&key,||Ok(()))?;Ok(())
  }).is_err());
  assert_eq!(repo.catalog_latest(&key)?,2);
  Ok(())
 }
 #[test]
 fn current_preview_root_shallow_placement_requires_explicit_live_root_grant()->Result<()>{
  struct RootAuthority{base:FixtureAuthority,root_enabled:Cell<bool>,denied:Cell<Option<&'static str>>}
  impl Authority for RootAuthority{
   fn root(&self,b:&Binding,id:&str,p:&Path)->bool{self.base.root(b,id,p)}
   fn local_atomic(&self,p:&Path)->bool{self.base.local_atomic(p)}
   fn create_repository_root(&self,p:&Path)->Result<()>{self.base.create_repository_root(p)}
   fn object(&self,b:&Binding,id:&str,p:&str)->bool{self.denied.get()!=Some(p)&&self.base.object(b,id,p)}
   fn directory(&self,b:&Binding,id:&str,p:&str)->bool{self.denied.get()!=Some(p)&&self.base.directory(b,id,p)}
   fn catalog(&self,b:&Binding)->bool{self.base.catalog(b)}
   fn all_packs(&self,b:&Binding)->bool{self.base.all_packs(b)}
   fn preview_root(&self,b:&Binding,id:&str)->bool{self.root_enabled.get()&&self.base.root(b,id,&self.base.path)&&self.base.catalog(b)&&self.base.all_packs(b)}
  }
  let t=tempfile::tempdir()?;let root=t.path().canonicalize()?;security::local_ntfs(&root)?;
  let path=root.join("repo");let repo_id=blake3::hash(b"synthetic root preview placement").to_hex().to_string();
  let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let authority=RootAuthority{base:FixtureAuthority{binding:binding.clone(),repo_id:repo_id.clone(),path:path.clone(),enabled:Cell::new(true)},root_enabled:Cell::new(false),denied:Cell::new(None)};
  let repo=LocalManagedRepository::initialize(&path,binding.clone(),&repo_id,&authority)?;
  let key=CatalogKey::new("synthetic virtual root preview metadata",&PublicParameters{scheme:1,salt:[61;32],key_version:1},&binding,&repo_id)?;
  let mut catalog=Catalog{version:1,binding,repo_id,generation:1,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
  let add=|catalog:&mut Catalog,logical:&str,relative:&str|{let id=logical.repeat(64);let proposal="c".repeat(64);catalog.files.insert(id.clone(),Live{path:relative.into(),anchor:Anchor{logical_id:id.clone(),proposal_id:proposal.clone(),storage_id:store_id(&id,&proposal),origin_path:relative.into(),logical_size:3,logical_digest:blake3::hash(b"abc").to_hex().to_string(),manifest_digest:"f".repeat(64)}});};
  add(&mut catalog,"1","top.png");repo.commit_catalog(0,&catalog,&key,||Ok(()))?;
  assert!(repo.current_preview_catalog_metadata(&key,1,"top.png")?.is_none());
  authority.root_enabled.set(true);let top=repo.current_preview_catalog_metadata(&key,1,"top.png")?.context("root v1 metadata missing")?;
  let (root_id,outside)=repo.preview_virtual_root_ids()?;assert_eq!(top.directory_id(),root_id);assert_eq!(top.parent_id(),outside);assert_ne!(root_id,outside);assert!(catalog.dirs.is_empty());
  assert!(!repo.preview_placement_allowed(&catalog,top.logical_id(),"top.png",&outside,&root_id)?);assert!(!repo.preview_placement_allowed(&catalog,top.logical_id(),"top.png",&root_id,&"0".repeat(64))?);
  let mut next=catalog.clone();next.version=2;next.generation=2;
  for (id,p) in [("2","Photos/leaf.jpg"),("3","Missing/leaf.png"),("4","Photos/Sub/deep.png"),("5","top.pdf")]{add(&mut next,id,p)}
  let photos="d".repeat(64);let sub="e".repeat(64);next.dirs.insert(photos.clone(),Directory{path:"Photos".into()});next.dirs.insert(sub.clone(),Directory{path:"Photos/Sub".into()});repo.commit_catalog(1,&next,&key,||Ok(()))?;
  let top2=repo.current_preview_catalog_metadata(&key,2,"top.png")?.unwrap();assert_eq!(top2.directory_id(),root_id);assert_eq!(top2.parent_id(),outside);
  let shallow=repo.current_preview_catalog_metadata(&key,2,"Photos/leaf.jpg")?.unwrap();assert_eq!(shallow.directory_id(),photos);assert_eq!(shallow.parent_id(),root_id);
  let deep=repo.current_preview_catalog_metadata(&key,2,"Photos/Sub/deep.png")?.unwrap();assert_eq!(deep.directory_id(),sub);assert_eq!(deep.parent_id(),photos);
  assert!(repo.current_preview_catalog_metadata(&key,2,"Missing/leaf.png")?.is_none());assert!(repo.current_preview_catalog_metadata(&key,2,"top.pdf")?.is_none());
  let mut got=Vec::new();repo.for_each_current_preview_catalog_metadata(&key,2,|_|true,|m|{got.push(m.clone());Ok(())})?;assert_eq!(got,vec![top2,shallow,deep.clone()]);
  authority.denied.set(Some("Photos"));assert!(repo.current_preview_catalog_metadata(&key,2,"Photos/leaf.jpg")?.is_none());authority.denied.set(None);
  authority.root_enabled.set(false);assert!(repo.current_preview_catalog_metadata(&key,2,"top.png")?.is_none());assert!(repo.current_preview_catalog_metadata(&key,2,"Photos/leaf.jpg")?.is_none());assert_eq!(repo.current_preview_catalog_metadata(&key,2,"Photos/Sub/deep.png")?,Some(deep));
  authority.root_enabled.set(true);let mut visits=0;assert!(repo.for_each_current_preview_catalog_metadata(&key,2,|p|p=="top.png",|_|{visits+=1;authority.root_enabled.set(false);Ok(())}).is_err());assert_eq!(visits,1);authority.root_enabled.set(true);
  let mut collision=next.clone();collision.generation=3;collision.dirs.insert(root_id.clone(),Directory{path:"Collision".into()});collision.dirs.insert(outside.clone(),Directory{path:"Collision/Sub".into()});add(&mut collision,"6","Collision/Sub/leaf.png");repo.commit_catalog(2,&collision,&key,||Ok(()))?;
  assert!(repo.current_preview_catalog_metadata(&key,3,"top.png")?.is_none());assert!(repo.current_preview_catalog_metadata(&key,3,"Photos/leaf.jpg")?.is_none());assert!(repo.current_preview_catalog_metadata(&key,3,"Photos/Sub/deep.png")?.is_some());assert!(repo.current_preview_catalog_metadata(&key,3,"Collision/Sub/leaf.png")?.is_none());
  Ok(())
 }
 struct FixtureWitness(RefCell<Option<ManagedPreviewWitness>>);
 impl AuthenticatedManagedPreviewWitness for FixtureWitness{
  fn current_witness(&self,_:&ManagedPreviewScope,_:&str)->Option<ManagedPreviewWitness>{self.0.borrow().clone()}
 }
 struct DeniedWitness;
 impl AuthenticatedManagedPreviewWitness for DeniedWitness{}
 #[cfg(feature="resident-preview-worker")]
 #[allow(dead_code)]
 pub(crate) fn qualified_managed_native_media_cold_read(
  owner:&impl crate::preview_pack::TrustedNativeWorkerProvision,
  qualified_parent:&Path,mp4:Option<Vec<u8>>)->Result<()> {
  use crate::preview_pack::{self,TrustedRenderer,HydratedSource,NativeRenderer,PreviewWorkerAuthority,PreviewTicket};
  use crate::immutable_pack::Domain;
  use protocol_digest::{Digest,Sha256};
  use std::io::Cursor;
  // Detached helper only: no caller, no ignored runtime selector, no owner issuance.
  // The external owner must establish actual executable/profile/fixture authority independently.
  ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"fixture explicit USN policy unavailable");
  security::private_dir(qualified_parent)?;security::local_ntfs(qualified_parent)?;
  let renderer=NativeRenderer::from_owner(owner)?;
  ensure!(renderer.needs_readonly_stage(),"actual native renderer required");
  let initial=owner.current_native_worker_reference().context("fixture owner reference unavailable")?;
  let shared=initial.shared_publication_reference()?;
  ensure!(renderer.native_worker_publication_reference().map(|r|r.shared)==Some(shared),"fixture shared publication mismatch");
  let pdf=mp4.is_none();
  let (path,bytes,expected_sha)=if let Some(mp4)=mp4{
   ("Projects/Videos/first.mp4",mp4,"42a1493f6de538d6608dc31e80d4bb40296c44441e10fe1e1833414bebe1a69f")
  }else{
   ("Projects/Docs/first.pdf",preview_pack::synthetic_two_page_pdf_for_cold_test(),"9ef421b83791fe63ff1b02d71e019f4e365f19f0ff4db81f82d0ee59e9e1e2eb")
  };
  ensure!(bytes.len()==if pdf{699}else{1803},"fixture original size mismatch");
  ensure!(::hex::encode(Sha256::digest(&bytes))==expected_sha,"fixture original hash mismatch");
  // Keep failed private fixture and evidence; never auto-remove on uncertain child cleanup.
  let root=qualified_parent.join("managed-repo-run");security::create_private(&root)?;let root=root.canonicalize()?;
  security::private_dir(&root)?;security::local_ntfs(&root)?;
  let repo_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
  let repo_id=blake3::hash(format!("synthetic managed actual native cold fixture:{}:{}",initial.shared_publication_scope,path).as_bytes()).to_hex().to_string();
  let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let authority=FixtureAuthority{binding:binding.clone(),repo_id:repo_id.clone(),path:repo_path.clone(),enabled:Cell::new(true)};
  let repo=LocalManagedRepository::initialize(&repo_path,binding.clone(),&repo_id,&authority)?;
  let params=PublicParameters{scheme:1,salt:[61;32],key_version:1};
  let key=CatalogKey::new("synthetic managed actual native fixture only",&params,&binding,&repo_id)?;
  let codec=KeySuite::new("synthetic managed actual native fixture only",&params,&binding)?;
  let logical=blake3::hash(path.as_bytes()).to_hex().to_string();let proposal="c".repeat(64);let directory="d".repeat(64);let parent="e".repeat(64);
  let digest=blake3::hash(&bytes).to_hex().to_string();
  let mut catalog=Catalog{version:2,binding:binding.clone(),repo_id:repo_id.clone(),generation:1,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
  catalog.files.insert(logical.clone(),Live{path:path.into(),anchor:Anchor{logical_id:logical.clone(),proposal_id:proposal.clone(),storage_id:store_id(&logical,&proposal),origin_path:path.into(),logical_size:bytes.len() as u64,logical_digest:digest.clone(),manifest_digest:"f".repeat(64)}});
  let (dir,_)=path.rsplit_once('/').context("fixture directory")?;
  catalog.dirs.insert(directory.clone(),Directory{path:dir.into()});catalog.dirs.insert(parent.clone(),Directory{path:"Projects".into()});
  repo.commit_catalog(0,&catalog,&key,||Ok(()))?;
  let scope=ManagedPreviewScope{profile:ProfileBinding{profile:"actual-native-a".into(),root_identity:"fixture-a-root".into()},owner_session:"1".repeat(64),owner_epoch:"2".repeat(64),owner_generation:1,active_policy_generation:1,active_policy_revision:1,key_version:1};
  let current=CurrentPreview{profile:scope.profile.clone(),relative_path:path.into(),binding_id:repo.pack_binding()?,logical_id:logical.clone(),directory_id:directory,parent_id:parent,content_version:proposal,
   source:Version{modified:"1".into(),size:bytes.len() as u64,hash:digest},policy_revision:1,key_version:1,renderer_version:1,max_edge:64,self_hosted:true};
  let w=ManagedPreviewWitness{scope:scope.clone(),repo_id:repo_id.clone(),catalog_generation:1,current};
  let grant=ManagedNativePreviewWorkerGrant{witness:w.clone(),active_policy_digest:"3".repeat(64),shared_publication_scope:initial.shared_publication_scope.clone(),shared_publication_generation:initial.shared_publication_generation,shared_policy_digest:initial.shared_policy_digest.clone(),package_digest:initial.package_digest.clone()};
  ensure!(grant.portable_reference(&w)?==shared,"managed fixture portable grant mismatch");
  struct Witness{w:ManagedPreviewWitness,g:RefCell<Option<ManagedNativePreviewWorkerGrant>>}
  impl AuthenticatedManagedPreviewWitness for Witness{
   fn current_witness(&self,s:&ManagedPreviewScope,path:&str)->Option<ManagedPreviewWitness>{if &self.w.scope==s&&self.w.current.relative_path==path{Some(self.w.clone())}else{None}}
   fn current_native_worker_grant(&self,w:&ManagedPreviewWitness)->Option<ManagedNativePreviewWorkerGrant>{if &self.w==w{self.g.borrow().clone()}else{None}}
  }
  // No production local authorization added: A-only wrapper delegates current + shared to real managed index.
  struct AIndex<'a,I,O>{managed:&'a I,owner:&'a O,profile:&'a ProfileBinding,path:&'a str}
  impl<I:AuthorizedPreviewIndex,O:preview_pack::TrustedNativeWorkerProvision> AuthorizedPreviewIndex for AIndex<'_,I,O>{
   fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{self.managed.current(p,path)}
   fn current_preview_worker_authority(&self,p:&ProfileBinding,path:&str)->PreviewWorkerAuthority{self.managed.current_preview_worker_authority(p,path)}
   fn current_native_worker_local_reference(&self,p:&ProfileBinding,path:&str)->Option<[u8;32]>{
    if p!=self.profile||path!=self.path{return None}
    self.managed.current(p,path)?;
    let PreviewWorkerAuthority::NativeRequired(Some(shared))=self.managed.current_preview_worker_authority(p,path) else{return None};
    let reference=self.owner.current_native_worker_reference()?;
    if reference.shared_publication_reference().ok()?!=shared{return None}
    reference.local_publication_reference().ok()
   }
  }
  struct OwnSource{bytes:Vec<u8>,opens:Cell<usize>}
  impl HydratedSource for OwnSource{
   fn open_complete_local(&self,_:&PreviewTicket)->Result<Box<dyn Read>>{
    self.opens.set(self.opens.get()+1);Ok(Box::new(Cursor::new(self.bytes.clone())))
   }
  }
  let wa=Witness{w:w.clone(),g:RefCell::new(Some(grant.clone()))};
  let a=ManagedPreviewIndex::new(&repo,&key,scope.clone(),&wa)?;
  ensure!(a.current_native_worker_local_reference(&scope.profile,path).is_none(),"production adapter unexpectedly has native local authority");
  let ia=AIndex{managed:&a,owner,profile:&scope.profile,path};
  let source=OwnSource{bytes,opens:Cell::new(0)};
  let ticket=preview_pack::capture(&ia,&scope.profile,path)?;
  // The ordinary managed adapter cannot publish native and must refuse before source opens.
  ensure!(preview_pack::render_verified(&a,&ticket,&source,&renderer,1024*1024,&stage).is_err()&&source.opens.get()==0,"native local authority bypassed");
  let rendered=preview_pack::render_verified(&ia,&ticket,&source,&renderer,1024*1024,&stage)?;
  ensure!(source.opens.get()==1,"fixture original open count mismatch");
  let actual=rendered.preview();preview_pack::verify_managed_native_fixture_pixels(&actual.bytes,pdf)?;
  let rendered_sha=Sha256::digest(&actual.bytes);let dimensions=(actual.width,actual.height);
  let published=preview_pack::publish_preview(&repo,&ia,&ticket,&rendered,0,&codec,&stage)?;
  ensure!(published.still_current&&published.manifest.generation==1&&published.manifest.entries.len()==1&&published.manifest.entries.values().all(|e|e.identity.encrypted&&e.identity.domain==Domain::Preview),"encrypted native publishing failed");
  ensure!(fs::read_dir(repo_path.join("logical"))?.next().is_none(),"fixture unexpectedly stored original");
  // Device B is local-repo surrogate only, no renderer/source/PNG bytes provided.
  drop(rendered);drop(ticket);drop(source);drop(ia);drop(a);drop(renderer);drop(repo);
  let remote=LocalManagedRepository::open(&repo_path,binding.clone(),&repo_id,&authority)?;
  let reader_key=CatalogKey::new("synthetic managed actual native fixture only",&params,&binding,&repo_id)?;
  let reader_codec=KeySuite::new("synthetic managed actual native fixture only",&params,&binding)?;
  let mut wb=w;wb.scope.profile=ProfileBinding{profile:"actual-native-b".into(),root_identity:"fixture-b-root".into()};wb.scope.owner_session="7".repeat(64);wb.scope.owner_epoch="8".repeat(64);wb.current.profile=wb.scope.profile.clone();
  let mut gb=grant;gb.witness=wb.clone();
  let witness_b=Witness{w:wb.clone(),g:RefCell::new(Some(gb.clone()))};
  let b=ManagedPreviewIndex::new(&remote,&reader_key,wb.scope.clone(),&witness_b)?;
  ensure!(b.current_native_worker_local_reference(&wb.scope.profile,path).is_none(),"B unexpectedly has local renderer authority");
  FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.set(0));FIXTURE_PREVIEW_RANGE_ATTEMPTS.with(|v|v.set(0));
  let got=b.read_current_preview(&wb.scope.profile,path,&reader_codec)?;
  ensure!(got.source==crate::desktop_preview::Source::Cloud&&(got.width,got.height)==dimensions&&Sha256::digest(&got.bytes)==rendered_sha,"managed cold native output differs");
  preview_pack::verify_managed_native_fixture_pixels(&got.bytes,pdf)?;
  ensure!(FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.get())==0&&FIXTURE_PREVIEW_RANGE_ATTEMPTS.with(|v|v.get())>0,"cold original/range access violated");
  *witness_b.g.borrow_mut()=None;ensure!(b.read_current_preview(&wb.scope.profile,path,&reader_codec).is_err(),"revoked B shared grant accepted");
  let mut stale=gb.clone();stale.shared_publication_generation=stale.shared_publication_generation.checked_add(1).context("fixture generation overflow")?;
  *witness_b.g.borrow_mut()=Some(stale);ensure!(b.read_current_preview(&wb.scope.profile,path,&reader_codec).is_err(),"changed B shared generation accepted");
  *witness_b.g.borrow_mut()=Some(gb);ensure!(b.read_current_preview(&scope.profile,path,&reader_codec).is_err(),"wrong B profile accepted");
  ensure!(FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.get())==0&&fs::read_dir(repo_path.join("logical"))?.next().is_none(),"cold read touched original");
  println!("native_managed_fixture media={} png_sha256={} width={} height={} original_reads={} range_attempts={} encrypted_pack=1 negatives=3 local_surrogate=1",if pdf{"pdf"}else{"mp4"},::hex::encode(rendered_sha),dimensions.0,dimensions.1,FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.get()),FIXTURE_PREVIEW_RANGE_ATTEMPTS.with(|v|v.get()));
  Ok(())
 }
 #[test]
 fn managed_thumbnail_owner_actual_loopback_source_has_zero_original_access()->Result<()>{managed_thumbnail_http_fixture(false)}
 #[test]
 fn managed_thumbnail_owner_lifetime_revocation_closes_actual_route()->Result<()>{managed_thumbnail_http_fixture(true)}
 include!("managed_preview_multi_item_fixture.rs");
 fn managed_thumbnail_http_fixture(lifecycle_only:bool)->Result<()>{
  use crate::{preview_pack,immutable_pack::{self,Domain,Manifest,PackBuilder,GroupMode}};
  use protocol_digest::{Digest,Sha256};
  assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
  let t=tempfile::tempdir()?;let root=t.path().canonicalize()?;security::local_ntfs(&root)?;
  let repo_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
  let repo_id=blake3::hash(b"synthetic native pdf cold reference repo").to_hex().to_string();
  let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let authority=FixtureAuthority{binding:binding.clone(),repo_id:repo_id.clone(),path:repo_path.clone(),enabled:Cell::new(true)};
  let repo=LocalManagedRepository::initialize(&repo_path,binding.clone(),&repo_id,&authority)?;
  let params=PublicParameters{scheme:1,salt:[59;32],key_version:1};
  let key=CatalogKey::new("synthetic native cold fixture only",&params,&binding,&repo_id)?;
  let codec=KeySuite::new("synthetic native cold fixture only",&params,&binding)?;
  let pdf=preview_pack::synthetic_two_page_pdf_for_cold_test();
  assert_eq!(pdf.len(),699);assert_eq!(::hex::encode(Sha256::digest(&pdf)),"9ef421b83791fe63ff1b02d71e019f4e365f19f0ff4db81f82d0ee59e9e1e2eb");
  let png:Vec<u8>=vec![137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82,0,0,0,64,0,0,0,48,8,2,0,0,0,46,41,235,72,0,0,0,67,73,68,65,84,120,218,237,207,177,9,0,0,12,195,176,252,255,116,250,66,151,108,2,207,6,165,201,180,241,190,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,248,118,177,13,244,166,200,2,187,209,0,0,0,0,73,69,78,68,174,66,96,130];
  assert_eq!(png.len(),124);assert_eq!(::hex::encode(Sha256::digest(&png)),"1653d1ebd44c841b98082822340355fa1bcdd8fdc5b7937f0ff8ec206329f3d7");
  let path="Projects/Docs/reference.pdf";let logical="b".repeat(64);let proposal="c".repeat(64);let directory="d".repeat(64);let parent="e".repeat(64);
  let digest=blake3::hash(&pdf).to_hex().to_string();
  let mut catalog=Catalog{version:2,binding:binding.clone(),repo_id:repo_id.clone(),generation:1,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
  catalog.files.insert(logical.clone(),Live{path:path.into(),anchor:Anchor{logical_id:logical.clone(),proposal_id:proposal.clone(),storage_id:store_id(&logical,&proposal),origin_path:path.into(),logical_size:pdf.len() as u64,logical_digest:digest.clone(),manifest_digest:"f".repeat(64)}});
  catalog.dirs.insert(directory.clone(),Directory{path:"Projects/Docs".into()});catalog.dirs.insert(parent.clone(),Directory{path:"Projects".into()});
  repo.commit_catalog(0,&catalog,&key,||Ok(()))?;
  let scope=ManagedPreviewScope{profile:ProfileBinding{profile:"fixture-device-a".into(),root_identity:"fixture-root-a".into()},owner_session:"1".repeat(64),owner_epoch:"2".repeat(64),owner_generation:1,active_policy_generation:1,active_policy_revision:1,key_version:1};
  let current=CurrentPreview{profile:scope.profile.clone(),relative_path:path.into(),binding_id:repo.pack_binding()?,logical_id:logical.clone(),directory_id:directory,parent_id:parent,content_version:proposal,
   source:Version{modified:"1".into(),size:pdf.len() as u64,hash:digest},policy_revision:1,key_version:1,renderer_version:1,max_edge:64,self_hosted:true};
  let w=ManagedPreviewWitness{scope:scope.clone(),repo_id:repo_id.clone(),catalog_generation:1,current:current.clone()};
  let grant=ManagedNativePreviewWorkerGrant{witness:w.clone(),active_policy_digest:"3".repeat(64),shared_publication_scope:"4".repeat(64),shared_publication_generation:1,shared_policy_digest:"5".repeat(64),package_digest:"6".repeat(64)};
  struct ColdWitness{w:ManagedPreviewWitness,g:RefCell<Option<ManagedNativePreviewWorkerGrant>>}
  impl AuthenticatedManagedPreviewWitness for ColdWitness{
   fn current_witness(&self,scope:&ManagedPreviewScope,path:&str)->Option<ManagedPreviewWitness>{if &self.w.scope==scope&&self.w.current.relative_path==path{Some(self.w.clone())}else{None}}
   fn current_native_worker_grant(&self,w:&ManagedPreviewWitness)->Option<ManagedNativePreviewWorkerGrant>{if &self.w==w{self.g.borrow().clone()}else{None}}
  }
  let owner_a=ColdWitness{w:w.clone(),g:RefCell::new(Some(grant.clone()))};
  let a=ManagedPreviewIndex::new(&repo,&key,scope.clone(),&owner_a)?;
  let ticket=preview_pack::capture(&a,&scope.profile,path)?;
  // Seed reference bytes directly, not a renderer result. Original unavailable.
  let encoded=preview_pack::seed_native_reference_preview_for_cold_test(&a,&ticket,&png,&codec)?;
  let (packs,entries)=PackBuilder::new(stage,immutable_pack::DEFAULT_PREVIEW_SOFT)?.build(Domain::Preview,&[encoded],GroupMode::Directory,&codec)?;
  let zero=Manifest{generation:0,binding_id:current.binding_id.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
  let first=immutable_pack::append_generation(&repo,&zero,&packs,entries,&codec)?;
  assert_eq!(first.generation,1);assert_eq!(first.entries.len(),1);assert!(first.entries.values().all(|e|e.identity.encrypted));
  assert!(fs::read_dir(repo_path.join("logical"))?.next().is_none());drop(a);drop(repo);drop(pdf);
   use std::sync::{Arc,Mutex,atomic::{AtomicUsize,Ordering}};
   let reader_key=CatalogKey::new("synthetic native cold fixture only",&params,&binding,&repo_id)?;
   let reader_codec=KeySuite::new("synthetic native cold fixture only",&params,&binding)?;
   let mut w_b=w;w_b.scope.profile=ProfileBinding{profile:"fixture-device-b".into(),root_identity:"fixture-root-b".into()};
   w_b.scope.owner_session="7".repeat(64);w_b.current.profile=w_b.scope.profile.clone();
   let mut grant_b=grant;grant_b.witness=w_b.clone();
   let grant_state=Arc::new(Mutex::new(Some(grant_b.clone())));
   let witness_state=Arc::new(Mutex::new(w_b.clone()));
   struct HttpWitness{w:Arc<Mutex<ManagedPreviewWitness>>,g:Arc<Mutex<Option<ManagedNativePreviewWorkerGrant>>>}
   impl AuthenticatedManagedPreviewWitness for HttpWitness{
    fn current_witness(&self,scope:&ManagedPreviewScope,path:&str)->Option<ManagedPreviewWitness>{
     let w=self.w.lock().ok()?;(&w.scope==scope&&w.current.relative_path==path).then(||w.clone())
    }
    fn current_native_worker_grant(&self,w:&ManagedPreviewWitness)->Option<ManagedNativePreviewWorkerGrant>{
     if *self.w.lock().ok()?!=*w{return None} self.g.lock().ok()?.clone()
    }
   }
   let files=root.join("receiver-files");security::create_private(&files)?;
   let state=root.join("receiver-index");security::create_private(&state)?;
   let token="synthetic-managed-thumbnail-http-fixture-only";
   let server=crate::server::Server::open(&files,&state,token.into())?;
   let entry=crate::model::Entry{kind:"file".into(),hash:w_b.current.source.hash.clone(),size:w_b.current.source.size,modified:1,..Default::default()};
   server.db.lock().unwrap().observe_scan(BTreeMap::from([(path.into(),entry)]))?;
   ensure!(!server.w.path(path)?.exists(),"fixture original source must not exist");
   let owner=ManagedThumbnailHttpOwner::new(&server.w,repo_path.clone(),binding.clone(),repo_id.clone(),w_b.scope.clone(),
    authority,HttpWitness{w:witness_state.clone(),g:grant_state.clone()},reader_key,reader_codec)?;
   if lifecycle_only{
    let (server,lifetime)=server.with_live_managed_thumbnail_owner(owner)?;
    let source=server.managed_preview_source().context("fixture live attached owner")?;
    let request=crate::desktop_preview::Request{profile:w_b.scope.profile.profile.clone(),path:path.into(),version:w_b.current.source.clone(),max_edge:64};
    let pending=source.read(&server.w,&request)?;
    let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    return runtime.block_on(async{
     let listener=tokio::net::TcpListener::bind(("127.0.0.1",0)).await?;
     let endpoint=format!("http://{}",listener.local_addr()?);
     let (stop,done)=tokio::sync::oneshot::channel::<()>();
     let router=server.router();
     let task=tokio::spawn(async move{axum::serve(listener,router).with_graceful_shutdown(async{let _=done.await;}).await});
     let outcome:Result<()>=async{
      let http=reqwest::Client::builder().no_proxy().timeout(std::time::Duration::from_secs(120)).build()?;
      let query=vec![("path",path.to_owned()),("modified","1".into()),("size",w_b.current.source.size.to_string()),("hash",w_b.current.source.hash.clone()),("max_edge","64".into())];
      let url=format!("{endpoint}/v1/thumbnail");
      let positive=http.get(&url).query(&query).bearer_auth(token).send().await?.error_for_status()?;
      ensure!(positive.headers().get("x-cloudsync-thumbnail-source").and_then(|v|v.to_str().ok())==Some("managed")&&positive.bytes().await?.as_ref()==png.as_slice(),"lifecycle positive packed reference differs");
      let logout=lifetime.logout_handle();
      logout.revoke();logout.revoke();
      ensure!(source.check_workspace(&server.w).is_err(),"live host ignored logout");
      drop(lifetime);
      logout.revoke();
      ensure!(source.check_workspace(&server.w).is_err()&&source.finish(&server.w,pending).is_err()&&source.read(&server.w,&request).is_err(),"revoked lifecycle allowed stale source operation");
      let denied=http.get(&url).query(&query).bearer_auth(token).send().await?;
      ensure!(denied.status().as_u16()==404&&denied.headers().get("x-cloudsync-thumbnail-source").is_none(),"revoked route returned or fell back to another source");
      ensure!(fs::read_dir(repo_path.join("logical"))?.next().is_none()&&!server.w.path(path)?.exists(),"lifecycle fixture original present");
      Ok(())
     }.await;
     let _=stop.send(());task.await??;outcome
    });
   }
   struct CheckedSource{
    inner:ManagedThumbnailHttpOwner<FixtureAuthority,HttpWitness>,
    calls:AtomicUsize,original:AtomicUsize,ranges:AtomicUsize,race:AtomicUsize,
    grant:Arc<Mutex<Option<ManagedNativePreviewWorkerGrant>>>,
   }
   impl ManagedThumbnailHttpSource for CheckedSource{
    fn profile(&self)->ProfileBinding{self.inner.profile()}
    fn check_workspace(&self,w:&crate::model::Workspace)->Result<()>{self.inner.check_workspace(w)}
    fn read(&self,w:&crate::model::Workspace,req:&crate::desktop_preview::Request)->Result<ManagedThumbnailHttpRead>{
     self.calls.fetch_add(1,Ordering::SeqCst);
     FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.set(0));FIXTURE_PREVIEW_RANGE_ATTEMPTS.with(|v|v.set(0));
     let actual=self.inner.read(w,req);
     self.original.fetch_add(FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.get()),Ordering::SeqCst);
     self.ranges.fetch_add(FIXTURE_PREVIEW_RANGE_ATTEMPTS.with(|v|v.get()),Ordering::SeqCst);
     let mut read=actual?;
     match self.race.swap(0,Ordering::SeqCst){
      1=>{*self.grant.lock().unwrap()=None;}
      2=>{
       let p=self.inner.parts.lock().unwrap();
       let repo=LocalManagedRepository::open(&self.inner.repo,self.inner.binding.clone(),&self.inner.repo_id,&p.authority)?;
       let head=repo.latest_pack()?;let old=immutable_pack::load_manifest(&repo,&repo.pack_binding()?,head,&p.codec)?;
       immutable_pack::append_generation(&repo,&old,&[],Vec::new(),&p.codec)?;
      }
      // Inject a distinct receipt for the same generation without rewriting
      // any fixture's immutable manifest or pack.
      3=>{read.manifest_digest[0]^=1;}
      _=>{}
     }
     Ok(read)
    }
    fn finish(&self,w:&crate::model::Workspace,read:ManagedThumbnailHttpRead)->Result<crate::desktop_preview::Preview>{
     FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.set(0));
     let result=self.inner.finish(w,read);
     self.original.fetch_add(FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.get()),Ordering::SeqCst);
     result
    }
   }
   let source=Arc::new(CheckedSource{inner:owner,calls:AtomicUsize::new(0),original:AtomicUsize::new(0),ranges:AtomicUsize::new(0),
    race:AtomicUsize::new(0),grant:grant_state.clone()});
   let server=server.with_test_managed_preview_owner(source.clone())?;
   ensure!(crate::server::check_thumbnail_source_attachment(false,false,true).is_ok()&&
      crate::server::check_thumbnail_source_attachment(false,true,false).is_ok()&&
      crate::server::check_thumbnail_source_attachment(false,true,true).is_err()&&
      crate::server::check_thumbnail_source_attachment(true,false,false).is_err(),"dual source attachment gate");
   let blocked=server.clone().with_wps_cloud_media(&root.join("nonexistent-forbidden-fixture-config.json")).err().context("must reject WPS after Managed")?;
   ensure!(blocked.to_string().contains("thumbnail source attachment conflicts"),"storage config touched before attachment rejection");
   let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
   runtime.block_on(async{
    let listener=tokio::net::TcpListener::bind(("127.0.0.1",0)).await?;
    let endpoint=format!("http://{}",listener.local_addr()?);
    let (stop,done)=tokio::sync::oneshot::channel::<()>();
    let router=server.router();
    let task=tokio::spawn(async move{axum::serve(listener,router).with_graceful_shutdown(async{let _=done.await;}).await});
    let outcome:Result<()>=async{
     let http=reqwest::Client::builder().no_proxy().timeout(std::time::Duration::from_secs(120)).build()?;
     let snapshot=http.get(format!("{endpoint}/v1/snapshot")).bearer_auth(token).send().await?.error_for_status()?.json::<serde_json::Value>().await?;
     let e=snapshot.get("entries").and_then(|m|m.get(path)).context("fixture snapshot row")?;
     ensure!(e.get("hash").and_then(|x|x.as_str())==Some(w_b.current.source.hash.as_str()),"fixture snapshot source mismatch");
     let query=vec![("path",path.to_owned()),("modified","1".into()),("size",w_b.current.source.size.to_string()),
      ("hash",w_b.current.source.hash.clone()),("max_edge","64".into())];
     let url=format!("{endpoint}/v1/thumbnail");
     let bad=http.get(&url).query(&query).bearer_auth("wrong-synthetic-token").send().await?;
     ensure!(bad.status().as_u16()==401&&source.calls.load(Ordering::SeqCst)==0,"unauthorized source invocation");
     let mut stale_query=query.clone();stale_query[1].1="2".into();
     let bad=http.get(&url).query(&stale_query).bearer_auth(token).send().await?;
     ensure!(!bad.status().is_success()&&source.calls.load(Ordering::SeqCst)==0,"stale request invoked source");
     let mut wrong_hash=query.clone();wrong_hash[3].1="f".repeat(64);
     let bad=http.get(&url).query(&wrong_hash).bearer_auth(token).send().await?;
     ensure!(!bad.status().is_success()&&source.calls.load(Ordering::SeqCst)==0,"wrong hash invoked source");
     let good=http.get(&url).query(&query).bearer_auth(token).send().await?.error_for_status()?;
     ensure!(good.headers().get("x-cloudsync-thumbnail-source").and_then(|v|v.to_str().ok())==Some("managed"),"wrong source label");
     ensure!(good.bytes().await?.as_ref()==png.as_slice(),"packed reference PNG differs");
     // Wrong profile can't be selected by HTTP query: mutate authoritative witness instead.
     let mut wrong=w_b.clone();wrong.scope.profile.profile="wrong-fixture".into();wrong.current.profile=wrong.scope.profile.clone();
     *witness_state.lock().unwrap()=wrong;
     ensure!(!http.get(&url).query(&query).bearer_auth(token).send().await?.status().is_success(),"wrong owner profile accepted");
     *witness_state.lock().unwrap()=w_b.clone();
     *grant_state.lock().unwrap()=None;
     ensure!(!http.get(&url).query(&query).bearer_auth(token).send().await?.status().is_success(),"revoked grant accepted");
     *grant_state.lock().unwrap()=Some(grant_b.clone());
     source.inner.parts.lock().unwrap().codec=KeySuite::new("synthetic wrong key only",&params,&binding)?;
     ensure!(!http.get(&url).query(&query).bearer_auth(token).send().await?.status().is_success(),"wrong manifest key accepted");
     source.inner.parts.lock().unwrap().codec=KeySuite::new("synthetic native cold fixture only",&params,&binding)?;
     source.race.store(1,Ordering::SeqCst);
     ensure!(!http.get(&url).query(&query).bearer_auth(token).send().await?.status().is_success(),"late revocation accepted");
     *grant_state.lock().unwrap()=Some(grant_b.clone());
     source.race.store(2,Ordering::SeqCst);
     ensure!(!http.get(&url).query(&query).bearer_auth(token).send().await?.status().is_success(),"late pack head change accepted");
     source.race.store(3,Ordering::SeqCst);
     let wrong_receipt=http.get(&url).query(&query).bearer_auth(token).send().await?;
     ensure!(wrong_receipt.status().as_u16()==404&&wrong_receipt.headers().get("x-cloudsync-thumbnail-source").is_none(),"different same-generation manifest receipt accepted");
     let good=http.get(&url).query(&query).bearer_auth(token).send().await?.error_for_status()?;
     ensure!(good.bytes().await?.as_ref()==png.as_slice(),"fresh current pack result differs");
     ensure!(source.original.load(Ordering::SeqCst)==0&&source.ranges.load(Ordering::SeqCst)>0&&
       fs::read_dir(repo_path.join("logical"))?.next().is_none()&&!server.w.path(path)?.exists(),"cold original/range access violated");
     Ok(())
    }.await;
    let _=stop.send(());task.await??;outcome
   })
 }
 #[test]
 fn managed_native_pdf_reference_cold_read_has_zero_original_access()->Result<()>{
  use crate::{preview_pack,immutable_pack::{self,Domain,Manifest,PackBuilder,GroupMode}};
  use protocol_digest::{Digest,Sha256};
  assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
  let t=tempfile::tempdir()?;let root=t.path().canonicalize()?;security::local_ntfs(&root)?;
  let repo_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
  let repo_id=blake3::hash(b"synthetic native pdf cold reference repo").to_hex().to_string();
  let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let authority=FixtureAuthority{binding:binding.clone(),repo_id:repo_id.clone(),path:repo_path.clone(),enabled:Cell::new(true)};
  let repo=LocalManagedRepository::initialize(&repo_path,binding.clone(),&repo_id,&authority)?;
  let params=PublicParameters{scheme:1,salt:[59;32],key_version:1};
  let key=CatalogKey::new("synthetic native cold fixture only",&params,&binding,&repo_id)?;
  let codec=KeySuite::new("synthetic native cold fixture only",&params,&binding)?;
  let pdf=preview_pack::synthetic_two_page_pdf_for_cold_test();
  assert_eq!(pdf.len(),699);assert_eq!(::hex::encode(Sha256::digest(&pdf)),"9ef421b83791fe63ff1b02d71e019f4e365f19f0ff4db81f82d0ee59e9e1e2eb");
  let png:Vec<u8>=vec![137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82,0,0,0,64,0,0,0,48,8,2,0,0,0,46,41,235,72,0,0,0,67,73,68,65,84,120,218,237,207,177,9,0,0,12,195,176,252,255,116,250,66,151,108,2,207,6,165,201,180,241,190,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,248,118,177,13,244,166,200,2,187,209,0,0,0,0,73,69,78,68,174,66,96,130];
  assert_eq!(png.len(),124);assert_eq!(::hex::encode(Sha256::digest(&png)),"1653d1ebd44c841b98082822340355fa1bcdd8fdc5b7937f0ff8ec206329f3d7");
  let path="Projects/Docs/reference.pdf";let logical="b".repeat(64);let proposal="c".repeat(64);let directory="d".repeat(64);let parent="e".repeat(64);
  let digest=blake3::hash(&pdf).to_hex().to_string();
  let mut catalog=Catalog{version:2,binding:binding.clone(),repo_id:repo_id.clone(),generation:1,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
  catalog.files.insert(logical.clone(),Live{path:path.into(),anchor:Anchor{logical_id:logical.clone(),proposal_id:proposal.clone(),storage_id:store_id(&logical,&proposal),origin_path:path.into(),logical_size:pdf.len() as u64,logical_digest:digest.clone(),manifest_digest:"f".repeat(64)}});
  catalog.dirs.insert(directory.clone(),Directory{path:"Projects/Docs".into()});catalog.dirs.insert(parent.clone(),Directory{path:"Projects".into()});
  repo.commit_catalog(0,&catalog,&key,||Ok(()))?;
  let scope=ManagedPreviewScope{profile:ProfileBinding{profile:"fixture-device-a".into(),root_identity:"fixture-root-a".into()},owner_session:"1".repeat(64),owner_epoch:"2".repeat(64),owner_generation:1,active_policy_generation:1,active_policy_revision:1,key_version:1};
  let current=CurrentPreview{profile:scope.profile.clone(),relative_path:path.into(),binding_id:repo.pack_binding()?,logical_id:logical.clone(),directory_id:directory,parent_id:parent,content_version:proposal,
   source:Version{modified:"1".into(),size:pdf.len() as u64,hash:digest},policy_revision:1,key_version:1,renderer_version:1,max_edge:64,self_hosted:true};
  let w=ManagedPreviewWitness{scope:scope.clone(),repo_id:repo_id.clone(),catalog_generation:1,current:current.clone()};
  let grant=ManagedNativePreviewWorkerGrant{witness:w.clone(),active_policy_digest:"3".repeat(64),shared_publication_scope:"4".repeat(64),shared_publication_generation:1,shared_policy_digest:"5".repeat(64),package_digest:"6".repeat(64)};
  struct ColdWitness{w:ManagedPreviewWitness,g:RefCell<Option<ManagedNativePreviewWorkerGrant>>}
  impl AuthenticatedManagedPreviewWitness for ColdWitness{
   fn current_witness(&self,scope:&ManagedPreviewScope,path:&str)->Option<ManagedPreviewWitness>{if &self.w.scope==scope&&self.w.current.relative_path==path{Some(self.w.clone())}else{None}}
   fn current_native_worker_grant(&self,w:&ManagedPreviewWitness)->Option<ManagedNativePreviewWorkerGrant>{if &self.w==w{self.g.borrow().clone()}else{None}}
  }
  let owner_a=ColdWitness{w:w.clone(),g:RefCell::new(Some(grant.clone()))};
  let a=ManagedPreviewIndex::new(&repo,&key,scope.clone(),&owner_a)?;
  let ticket=preview_pack::capture(&a,&scope.profile,path)?;
  // Seed reference bytes directly, not a renderer result. Original unavailable.
  let encoded=preview_pack::seed_native_reference_preview_for_cold_test(&a,&ticket,&png,&codec)?;
  let (packs,entries)=PackBuilder::new(stage,immutable_pack::DEFAULT_PREVIEW_SOFT)?.build(Domain::Preview,&[encoded],GroupMode::Directory,&codec)?;
  let zero=Manifest{generation:0,binding_id:current.binding_id.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
  let first=immutable_pack::append_generation(&repo,&zero,&packs,entries,&codec)?;
  assert_eq!(first.generation,1);assert_eq!(first.entries.len(),1);assert!(first.entries.values().all(|e|e.identity.encrypted));
  assert!(fs::read_dir(repo_path.join("logical"))?.next().is_none());drop(a);drop(repo);drop(pdf);
  let remote=LocalManagedRepository::open(&repo_path,binding.clone(),&repo_id,&authority)?;
  let reader_key=CatalogKey::new("synthetic native cold fixture only",&params,&binding,&repo_id)?;
  let reader_codec=KeySuite::new("synthetic native cold fixture only",&params,&binding)?;
  let mut w_b=w;w_b.scope.profile=ProfileBinding{profile:"fixture-device-b".into(),root_identity:"fixture-root-b".into()};
  w_b.scope.owner_session="7".repeat(64);w_b.current.profile=w_b.scope.profile.clone();
  let mut grant_b=grant;grant_b.witness=w_b.clone();
  let owner_b=ColdWitness{w:w_b.clone(),g:RefCell::new(Some(grant_b.clone()))};
  let b=ManagedPreviewIndex::new(&remote,&reader_key,w_b.scope.clone(),&owner_b)?;
  assert_eq!(b.current_native_worker_local_reference(&w_b.scope.profile,path),None);
  FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.set(0));FIXTURE_PREVIEW_RANGE_ATTEMPTS.with(|v|v.set(0));
  let read=b.read_current_preview(&w_b.scope.profile,path,&reader_codec)?;
  assert_eq!(read.bytes,png);assert_eq!((read.width,read.height),(64,48));assert_eq!(read.source,crate::desktop_preview::Source::Cloud);
  let img=image::load_from_memory(&read.bytes)?.to_rgb8();
  for (x,y,expected) in [(5,5,[255,0,0]),(60,5,[0,0,255]),(5,42,[255,0,0]),(60,42,[0,0,255])]{assert_eq!(img.get_pixel(x,y).0,expected);}
  assert_eq!(FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.get()),0);assert!(FIXTURE_PREVIEW_RANGE_ATTEMPTS.with(|v|v.get())>0);
  *owner_b.g.borrow_mut()=None;assert!(b.read_current_preview(&w_b.scope.profile,path,&reader_codec).is_err());
  let mut revoked=grant_b.clone();revoked.shared_publication_generation+=1;
  *owner_b.g.borrow_mut()=Some(revoked);assert!(b.read_current_preview(&w_b.scope.profile,path,&reader_codec).is_err());
  *owner_b.g.borrow_mut()=Some(grant_b.clone());assert_eq!(b.read_current_preview(&w_b.scope.profile,path,&reader_codec)?.bytes,png);
  // Same item, grant changes after authenticated read but before final observation.
  let t=preview_pack::capture(&b,&w_b.scope.profile,path)?;
  let fixed=preview_pack::worker_reference(&b,&t)?;
  let settled=preview_pack::read_preview_with_worker_reference(&remote,&b,&t,1,&reader_codec,fixed)?;
  *owner_b.g.borrow_mut()=None;
  preview_pack::recheck(&b,&t)?;
  assert!(b.finish_current_preview(&t,1,fixed,settled).is_err());
  *owner_b.g.borrow_mut()=Some(grant_b.clone());
  let settled=preview_pack::read_preview_with_worker_reference(&remote,&b,&t,1,&reader_codec,fixed)?;
  let mut newer=grant_b.clone();newer.shared_publication_generation+=1;
  *owner_b.g.borrow_mut()=Some(newer);
  preview_pack::recheck(&b,&t)?;
  assert!(b.finish_current_preview(&t,1,fixed,settled).is_err());
  assert!(preview_pack::read_preview_with_worker_reference(&remote,&b,&t,1,&reader_codec,fixed).is_err());
  *owner_b.g.borrow_mut()=Some(grant_b);
  assert_eq!(b.read_current_preview(&w_b.scope.profile,path,&reader_codec)?.bytes,png);
  // Actual authenticated head advance while the same preview bytes remain live.
  let settled=preview_pack::read_preview_with_worker_reference(&remote,&b,&t,1,&reader_codec,fixed)?;
  let second=immutable_pack::append_generation(&remote,&first,&[],Vec::new(),&reader_codec)?;
  assert_eq!(second.generation,2);assert_eq!(second.entries,first.entries);
  assert!(b.finish_current_preview(&t,1,fixed,settled).is_err());
  assert_eq!(b.read_current_preview(&w_b.scope.profile,path,&reader_codec)?.bytes,png);
  assert_eq!(FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.get()),0);
  assert!(fs::read_dir(repo_path.join("logical"))?.next().is_none());assert_eq!(remote.latest_pack()?,2);Ok(())
 }
 #[test]
 fn authenticated_local_catalog_preview_adapter_refuses_stale_scope_and_missing_pack()->Result<()>{
  assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
  let t=tempfile::tempdir()?;let root=t.path().canonicalize()?.join("repo");
  let repo_id="a".repeat(64);let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let authority=FixtureAuthority{binding:binding.clone(),repo_id:repo_id.clone(),path:root.clone(),enabled:Cell::new(true)};
  let repo=LocalManagedRepository::initialize(&root,binding.clone(),&repo_id,&authority)?;
  let parameters=PublicParameters{scheme:1,salt:[83;32],key_version:1};
  let key=CatalogKey::new("synthetic preview adapter fixture",&parameters,&binding,&repo_id)?;
  let codec=KeySuite::new("synthetic preview adapter fixture",&parameters,&binding)?;
  let file_id="b".repeat(64);let proposal="c".repeat(64);let directory="d".repeat(64);let parent="e".repeat(64);
  let path="Projects/Docs/Photo.PNG";
  let mut catalog=Catalog{version:2,binding:binding.clone(),repo_id:repo_id.clone(),generation:1,files:BTreeMap::new(),tombstones:BTreeMap::new(),dirs:BTreeMap::new(),deleted_dirs:BTreeMap::new()};
  let digest=blake3::hash(b"abc").to_hex().to_string();
  catalog.files.insert(file_id.clone(),Live{path:path.into(),anchor:Anchor{logical_id:file_id.clone(),proposal_id:proposal.clone(),storage_id:store_id(&file_id,&proposal),origin_path:path.into(),logical_size:3,logical_digest:digest.clone(),manifest_digest:"f".repeat(64)}});
  catalog.dirs.insert(directory.clone(),Directory{path:"Projects/Docs".into()});
  catalog.dirs.insert(parent.clone(),Directory{path:"Projects".into()});
  // Synthetic catalog metadata only. No logical source object is created.
  repo.commit_catalog(0,&catalog,&key,||Ok(()))?;
  let scope=ManagedPreviewScope{profile:ProfileBinding{profile:"fixture-profile".into(),root_identity:"fixture-root".into()},
    owner_session:"1".repeat(64),owner_epoch:"2".repeat(64),owner_generation:1,active_policy_generation:3,active_policy_revision:2,key_version:1};
  let current=CurrentPreview{profile:scope.profile.clone(),relative_path:path.into(),binding_id:repo.pack_binding()?,
    directory_id:directory,parent_id:parent,logical_id:file_id,content_version:proposal,
    source:Version{modified:"1".into(),size:3,hash:digest},policy_revision:2,key_version:1,renderer_version:1,
    max_edge:crate::desktop_preview::MIN_EDGE,self_hosted:true};
  let witness=ManagedPreviewWitness{scope:scope.clone(),repo_id,catalog_generation:1,current:current.clone()};
  let owner=FixtureWitness(RefCell::new(Some(witness.clone())));
  let index=ManagedPreviewIndex::new(&repo,&key,scope.clone(),&owner)?;
  assert_eq!(index.current(&scope.profile,path),Some(current.clone()));
  assert!(index.current(&scope.profile,"projects/docs/photo.png").is_none());
  // No packed preview exists, and no source object is available: fail closed.
  assert!(index.read_current_preview(&scope.profile,path,&codec).is_err());
  let mut bad=witness.clone();bad.current.source.size+=1;*owner.0.borrow_mut()=Some(bad);
  assert!(index.current(&scope.profile,path).is_none());
  let mut bad=witness.clone();bad.current.source.modified.clear();*owner.0.borrow_mut()=Some(bad);
  assert!(index.current(&scope.profile,path).is_none());
  let mut bad=witness.clone();bad.scope.owner_generation+=1;*owner.0.borrow_mut()=Some(bad);
  assert!(index.current(&scope.profile,path).is_none());
  let mut bad=witness.clone();bad.current.directory_id="3".repeat(64);*owner.0.borrow_mut()=Some(bad);
  assert!(index.current(&scope.profile,path).is_none());
  *owner.0.borrow_mut()=Some(witness);
  let mut next=catalog.clone();next.generation=2;
  repo.commit_catalog(1,&next,&key,||Ok(()))?;
  assert!(index.current(&scope.profile,path).is_none());
  let mut fresh=owner.0.borrow().clone().unwrap();fresh.catalog_generation=2;
  *owner.0.borrow_mut()=Some(fresh);
  assert!(index.current(&scope.profile,path).is_none()); // pinned adapter cannot silently rebind
  let refreshed=ManagedPreviewIndex::new(&repo,&key,scope.clone(),&owner)?;
  assert_eq!(refreshed.current(&scope.profile,path),Some(current));
  let denied=DeniedWitness;let deny=ManagedPreviewIndex::new(&repo,&key,scope.clone(),&denied)?;
  assert!(deny.current(&scope.profile,path).is_none());
  authority.enabled.set(false);
  assert!(index.current(&scope.profile,path).is_none());
  Ok(())
 }
}

// Typed bridge from the already authenticated Native client observation to the
// Managed catalog/preview authority. Native UUIDs are never relabelled as
// Managed logical IDs. Matching paths or content digests alone confer no grant.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct NativeManagedPreviewBinding{
 pub native_root_identity:String,
 pub native_query:crate::index::NativePreviewQuery,
 pub managed:ManagedPreviewWitness,
}
pub(crate) trait AuthenticatedNativeManagedPreviewBinding{
 fn current_native_worker_grant(&self,_client:&crate::client::Client,_w:&ManagedPreviewWitness)->Result<Option<ManagedNativePreviewWorkerGrant>>{Ok(None)}
 // The owner must authenticate the exact Native client/session and its separate
 // explicit ID/epoch mapping to the current Managed root/catalog/policy/key.
 // No implementation is installed by default, and no wire/UI record grants it.
 fn current_binding(&self,_client:&crate::client::Client,_scope:&ManagedPreviewScope,_path:&str)->Result<Option<NativeManagedPreviewBinding>>{Ok(None)}
}
fn checked_native_managed_binding(binding:&NativeManagedPreviewBinding,scope:&ManagedPreviewScope,path:&str,
 root_identity:&str,observed:&crate::index::NativeIndexedPreview)->Result<ManagedPreviewWitness>{
 ensure!(scope.valid()&&binding.managed.scope==*scope&&crate::desktop_preview::valid_path(path)&&
  !root_identity.is_empty()&&binding.native_root_identity==root_identity,
  "Native/Managed preview owner or root binding mismatch");
 observed.check(&binding.native_query)?;
 let q=&observed.query;let c=&binding.managed.current;
 ensure!(q.path==path&&c.relative_path==path&&c.profile==scope.profile&&
  binding.managed.catalog_generation>0&&opaque(&binding.managed.repo_id)&&
  opaque(&c.binding_id)&&opaque(&c.logical_id)&&opaque(&c.directory_id)&&opaque(&c.parent_id)&&opaque(&c.content_version)&&
  c.logical_id!=c.directory_id&&c.logical_id!=c.parent_id&&c.directory_id!=c.parent_id,
  "Native/Managed preview explicit item/path mapping unavailable");
 let native_version=crate::desktop_preview::Version{modified:q.modified.to_string(),size:q.size,hash:q.hash.clone()};
 ensure!(crate::desktop_preview::valid_version(&native_version)&&c.source==native_version&&
  c.policy_revision==scope.active_policy_revision&&c.key_version==scope.key_version&&c.self_hosted&&
  c.renderer_version>0&&(crate::desktop_preview::MIN_EDGE..=crate::desktop_preview::MAX_EDGE).contains(&c.max_edge),
  "Native/Managed preview source or active policy mismatch");
 // The owner-provided logical/directory/proposal IDs remain separate; the
 // existing ManagedPreviewIndex verifies them against the authenticated catalog.
 Ok(binding.managed.clone())
}
pub(crate) struct NativeManagedPreviewWitness<'a,O:AuthenticatedNativeManagedPreviewBinding>{
 client:&'a crate::client::Client,owner:&'a O,
}
impl<'a,O:AuthenticatedNativeManagedPreviewBinding> NativeManagedPreviewWitness<'a,O>{
 pub(crate) fn new(client:&'a crate::client::Client,owner:&'a O)->Self{Self{client,owner}}
 fn root_identity(&self)->Result<String>{
  self.client.w.verify()?;
  let m=std::fs::metadata(&self.client.w.root)?;
  let identity=crate::model::file_key(&self.client.w.root,&m);
  ensure!(m.is_dir()&&!identity.is_empty(),"Native preview root identity unavailable");
  self.client.w.verify()?;Ok(identity)
 }
 fn observe(&self,scope:&ManagedPreviewScope,path:&str)->Result<ManagedPreviewWitness>{
  ensure!(scope.valid()&&crate::desktop_preview::valid_path(path),"Native preview scope unavailable");
  // Read only the explicitly authorized mapping; no guessed IDs and no
  // remote metadata request at all if the owner grant is absent.
  let binding=self.owner.current_binding(self.client,scope,path)?.context("Native/Managed preview binding unavailable")?;
  let root=self.root_identity()?;
  ensure!(binding.managed.scope==*scope&&binding.managed.current.relative_path==path&&
   binding.native_query.path==path&&binding.native_root_identity==root,"Native/Managed preview binding not current");
  // This invokes the real Native client R3 authenticated metadata route,
  // checks verified local cursor/epoch/checkpoint and exact server response.
  // It has no original object read or hydration operation.
  let observation=self.client.native_preview_indexed_observation(path)?;
  let witness=checked_native_managed_binding(&binding,scope,path,&root,&observation)?;
  ensure!(self.root_identity()?==root&&self.owner.current_binding(self.client,scope,path)?.as_ref()==Some(&binding),
   "Native/Managed preview owner binding changed");
  Ok(witness)
 }
}
impl<O:AuthenticatedNativeManagedPreviewBinding> AuthenticatedManagedPreviewWitness for NativeManagedPreviewWitness<'_,O>{
 fn current_native_worker_grant(&self,w:&ManagedPreviewWitness)->Option<ManagedNativePreviewWorkerGrant>{
  let path=&w.current.relative_path;
  if self.observe(&w.scope,path).ok().as_ref()!=Some(w){return None}
  let grant=self.owner.current_native_worker_grant(self.client,w).ok()??;
  grant.portable_reference(w).ok()?;
  if self.observe(&w.scope,path).ok().as_ref()!=Some(w)||
   self.owner.current_native_worker_grant(self.client,w).ok()?.as_ref()!=Some(&grant){return None}
  Some(grant)
 }
 fn current_witness(&self,scope:&ManagedPreviewScope,path:&str)->Option<ManagedPreviewWitness>{self.observe(scope,path).ok()}
}
#[cfg(test)]
#[test]
fn explicit_native_managed_preview_binding_refuses_implicit_or_stale_identity(){
 use crate::{desktop_preview::{ProfileBinding,Version},preview_pack::CurrentPreview,index::{NativePreviewQuery,NativeIndexedPreview},model::Entry};
 let path="docs/sub/item.png";
 let bytes=b"synthetic preview source";let hash=blake3::hash(bytes).to_hex().to_string();
 let item=Entry{kind:"file".into(),hash:hash.clone(),size:bytes.len() as u64,revision:1,modified:7,object_id:"1".repeat(32),file_key:String::new()};
 let dir=Entry{kind:"dir".into(),revision:1,object_id:"2".repeat(32),..Entry::default()};
 let parent=Entry{kind:"dir".into(),revision:1,object_id:"3".repeat(32),..Entry::default()};
 let q=NativePreviewQuery{epoch:"4".repeat(32),seq:1,checkpoint:"5".repeat(64),path:path.into(),object_id:item.object_id.clone(),
  directory_id:dir.object_id.clone(),parent_id:parent.object_id.clone(),revision:1,hash:hash.clone(),size:item.size,modified:7};
 let observed=NativeIndexedPreview{query:q.clone(),item,directory:dir,parent};
 let scope=ManagedPreviewScope{profile:ProfileBinding{profile:"fixture-profile".into(),root_identity:"managed-fixture-root".into()},owner_session:"6".repeat(64),owner_epoch:"7".repeat(64),owner_generation:1,active_policy_generation:1,active_policy_revision:1,key_version:1};
 let current=CurrentPreview{profile:scope.profile.clone(),relative_path:path.into(),binding_id:"8".repeat(64),logical_id:"9".repeat(64),directory_id:"a".repeat(64),parent_id:"b".repeat(64),content_version:"c".repeat(64),
  source:Version{modified:"7".into(),size:bytes.len() as u64,hash},policy_revision:1,key_version:1,renderer_version:1,max_edge:crate::desktop_preview::MIN_EDGE,self_hosted:true};
 let binding=NativeManagedPreviewBinding{native_root_identity:"native-fixture-root".into(),native_query:q,managed:ManagedPreviewWitness{scope:scope.clone(),repo_id:"d".repeat(64),catalog_generation:1,current}};
 let good=checked_native_managed_binding(&binding,&scope,path,"native-fixture-root",&observed).unwrap();
 assert_eq!(good,binding.managed);
 assert_ne!(good.current.logical_id,observed.query.object_id);
 assert!(checked_native_managed_binding(&binding,&scope,path,"another-root",&observed).is_err());
 assert!(checked_native_managed_binding(&binding,&scope,"docs/sub/other.png","native-fixture-root",&observed).is_err());
 let mut wrong=observed.clone();wrong.query.epoch="e".repeat(32);assert!(checked_native_managed_binding(&binding,&scope,path,"native-fixture-root",&wrong).is_err());
 let mut wrong=observed.clone();wrong.item.object_id="f".repeat(32);assert!(checked_native_managed_binding(&binding,&scope,path,"native-fixture-root",&wrong).is_err());
 let mut wrong=binding.clone();wrong.managed.current.source.modified="07".into();assert!(checked_native_managed_binding(&wrong,&scope,path,"native-fixture-root",&observed).is_err());
 let mut wrong=binding.clone();wrong.managed.current.logical_id=observed.query.object_id.clone();assert!(checked_native_managed_binding(&wrong,&scope,path,"native-fixture-root",&observed).is_err());
 let mut stale=scope.clone();stale.active_policy_generation+=1;assert!(checked_native_managed_binding(&binding,&stale,path,"native-fixture-root",&observed).is_err());
  // Synthetic shared-authorization shape only; never install a grant.
  let mut w=good.clone();w.current.relative_path="docs/sub/item.pdf".into();
  let grant=ManagedNativePreviewWorkerGrant{witness:w.clone(),active_policy_digest:"1".repeat(64),
   shared_publication_scope:"2".repeat(64),shared_publication_generation:1,shared_policy_digest:"3".repeat(64),package_digest:"4".repeat(64)};
  let token=grant.portable_reference(&w).unwrap();
  #[cfg(all(windows,feature="resident-preview-worker"))]
  {
   // Synthetic shape only; no filesystem/worker/owner provision.
   let install=crate::preview_pack::NativeWorkerInstallReference{
    owner_incarnation:"8".repeat(64),package_digest:grant.package_digest.clone(),package_generation:1,
    shared_publication_scope:grant.shared_publication_scope.clone(),shared_publication_generation:grant.shared_publication_generation,
    shared_policy_digest:grant.shared_policy_digest.clone(),install_root:PathBuf::from(r"D:\synthetic-preview-owner-shape"),
    install_root_identity:"synthetic-root".into(),executable_id:[3;24],executable_len:1234,executable_blake3:[4;32],
    approved_sid:vec![1,2,0,0,0,0,0,15,2,0,0,0,8,0,0,0],deadline_ms:1000,memory_limit:64*1024*1024,max_source_bytes:1024,max_decoded_bytes:1024};
   assert_eq!(install.shared_publication_reference().unwrap(),token);
   let mut other=install.clone();other.install_root_identity="other-device-root".into();other.executable_id=[8;24];
   assert_ne!(other.local_publication_reference().unwrap(),install.local_publication_reference().unwrap());
   assert_eq!(other.shared_publication_reference().unwrap(),token);
   other.shared_publication_generation+=1;assert_ne!(other.shared_publication_reference().unwrap(),token);
  }
  assert!(grant.portable_reference(&good).is_err());
  let mut b_device=w.clone();b_device.scope.profile.profile="fixture-device-b".into();b_device.scope.profile.root_identity="fixture-root-b".into();
  b_device.current.profile=b_device.scope.profile.clone();b_device.scope.owner_session="5".repeat(64);
  assert!(grant.portable_reference(&b_device).is_err());
  let mut b_grant=grant.clone();b_grant.witness=b_device.clone();
  assert_eq!(b_grant.portable_reference(&b_device).unwrap(),token);
  let mut stale=w.clone();stale.scope.owner_epoch="6".repeat(64);assert!(grant.portable_reference(&stale).is_err());
  stale=w.clone();stale.catalog_generation+=1;assert!(grant.portable_reference(&stale).is_err());
  stale=w.clone();stale.current.content_version="7".repeat(64);assert!(grant.portable_reference(&stale).is_err());
  let mut revoked=grant.clone();revoked.shared_publication_generation=0;assert!(revoked.portable_reference(&w).is_err());
  revoked.shared_publication_generation=2;assert_ne!(revoked.portable_reference(&w).unwrap(),token);
  struct DefaultGrant;
  impl AuthenticatedManagedPreviewWitness for DefaultGrant{}
  assert!(DefaultGrant.current_native_worker_grant(&w).is_none());
}
// Explicit versioned owner record. This is a *separate* authenticated format,
// not a CatalogKey envelope or a grant derived from possession of a master key.
// The current repository has no authorized mapping-record directory or owner
// CAS head. Never create a new child in the existing five-child layout here.
const NATIVE_PREVIEW_OWNER_RECORD_MAX:usize=64*1024;
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeManagedBindingRecord{
 pub schema:u32,pub record_generation:u64,pub repo_id:String,pub catalog_generation:u64,
 pub profile:String,pub managed_root_identity:String,pub owner_session:String,pub owner_epoch:String,pub owner_generation:u64,
 pub active_policy_generation:u64,pub active_policy_revision:u64,pub active_policy_digest:String,pub self_hosted:bool,pub key_version:u32,
 pub native_root_identity:String,pub native_query:crate::index::NativePreviewQuery,
 pub binding_id:String,pub logical_id:String,pub directory_id:String,pub parent_id:String,pub content_version:String,
 pub renderer_version:u32,pub max_edge:u32,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct NativeManagedBindingRecordRef{
 pub generation:u64,pub active_policy_digest:String,pub sealed_len:u64,pub sealed_digest:String,
}
impl NativeManagedBindingRecordRef{
 fn valid(&self)->bool{self.generation>0&&opaque(&self.active_policy_digest)&&self.sealed_len>0&&self.sealed_len<=(NATIVE_PREVIEW_OWNER_RECORD_MAX+65536) as u64&&opaque(&self.sealed_digest)}
}
impl NativeManagedBindingRecord{
 fn to_binding(&self,key:&NativeManagedBindingRecordKey,scope:&ManagedPreviewScope,path:&str)->Result<NativeManagedPreviewBinding>{
  ensure!(self.schema==1&&self.record_generation>0&&self.catalog_generation>0&&self.repo_id==key.repo_id&&
   self.binding_id==key.binding_id&&self.key_version==key.key_version&&scope.valid()&&
   self.profile==scope.profile.profile&&self.managed_root_identity==scope.profile.root_identity&&
   self.owner_session==scope.owner_session&&self.owner_epoch==scope.owner_epoch&&self.owner_generation==scope.owner_generation&&
   self.active_policy_generation==scope.active_policy_generation&&self.active_policy_revision==scope.active_policy_revision&&opaque(&self.active_policy_digest)&&self.self_hosted&&self.key_version==scope.key_version,
   "Native preview owner record scope/generation mismatch");
  self.native_query.paths()?;
  ensure!(self.native_query.path==path&&!self.native_root_identity.is_empty()&&
   [&self.logical_id,&self.directory_id,&self.parent_id,&self.content_version].iter().all(|v|opaque(v))&&
   self.logical_id!=self.directory_id&&self.logical_id!=self.parent_id&&self.directory_id!=self.parent_id&&
   self.renderer_version>0&&(crate::desktop_preview::MIN_EDGE..=crate::desktop_preview::MAX_EDGE).contains(&self.max_edge),
   "Native preview owner record explicit mapping unavailable");
  let source=crate::desktop_preview::Version{modified:self.native_query.modified.to_string(),size:self.native_query.size,hash:self.native_query.hash.clone()};
  ensure!(crate::desktop_preview::valid_version(&source),"Native preview owner record source version unavailable");
  Ok(NativeManagedPreviewBinding{native_root_identity:self.native_root_identity.clone(),native_query:self.native_query.clone(),
   managed:ManagedPreviewWitness{scope:scope.clone(),repo_id:self.repo_id.clone(),catalog_generation:self.catalog_generation,
    current:crate::preview_pack::CurrentPreview{profile:scope.profile.clone(),relative_path:path.to_owned(),
     binding_id:self.binding_id.clone(),directory_id:self.directory_id.clone(),parent_id:self.parent_id.clone(),
     logical_id:self.logical_id.clone(),content_version:self.content_version.clone(),source,
     policy_revision:self.active_policy_revision,key_version:self.key_version,renderer_version:self.renderer_version,max_edge:self.max_edge,self_hosted:self.self_hosted}}})
 }
}
pub(crate) struct NativeManagedBindingRecordKey{
 binding_id:String,repo_id:String,key_version:u32,key:wps365_sdk::transform::RcloneCrypt,
}
struct NativeBindingBounded{bytes:Vec<u8>,max:usize}
impl Write for NativeBindingBounded{
 fn write(&mut self,b:&[u8])->std::io::Result<usize>{
  if self.bytes.len().checked_add(b.len()).is_none_or(|n|n>self.max){return Err(std::io::Error::other("Native preview owner record exceeds bound"))}
  self.bytes.extend_from_slice(b);Ok(b.len())
 }
 fn flush(&mut self)->std::io::Result<()>{Ok(())}
}
impl NativeManagedBindingRecordKey{
 pub(crate) fn new(master:&str,params:&crate::repository_key_codec::PublicParameters,binding:&Binding,repo_id:&str)->Result<Self>{
  ensure!(!master.is_empty()&&master.len()<=1024&&params.scheme==1&&params.key_version>0&&params.salt!=[0;32]&&opaque(repo_id),"invalid Native preview owner record key");
  let binding_id=crate::repository_key_codec::pack_binding(binding)?;
  let salt=blake3::Hash::from_bytes(params.salt).to_hex();
  let domain=format!("CloudSync/internal-kdf/v1/salt/{salt}/repository/{binding_id}/local-repository/{repo_id}/key/{}/purpose/native-managed-preview-owner-record/v1",params.key_version);
  Ok(Self{binding_id,repo_id:repo_id.to_owned(),key_version:params.key_version,key:wps365_sdk::transform::RcloneCrypt::new(master,Some(&domain))?})
 }
 // Sealing returns a candidate record/reference only. No file write, owner CAS,
 // provisioning or authority grant is performed by this method.
 pub(crate) fn seal_candidate(&self,record:&NativeManagedBindingRecord,scope:&ManagedPreviewScope,path:&str)->Result<(NativeManagedBindingRecordRef,Vec<u8>)>{
  record.to_binding(self,scope,path)?;
  let clear=serde_json::to_vec(record)?;ensure!(clear.len()<=NATIVE_PREVIEW_OWNER_RECORD_MAX,"Native preview owner record too large");
  let mut sealed=NativeBindingBounded{bytes:vec![],max:NATIVE_PREVIEW_OWNER_RECORD_MAX+65536};self.key.encrypt(&clear[..],&mut sealed)?;
  let r=NativeManagedBindingRecordRef{generation:record.record_generation,active_policy_digest:record.active_policy_digest.clone(),sealed_len:sealed.bytes.len() as u64,sealed_digest:blake3::hash(&sealed.bytes).to_hex().to_string()};
  ensure!(r.valid(),"Native preview owner record reference invalid");Ok((r,sealed.bytes))
 }
 fn open_current(&self,r:&NativeManagedBindingRecordRef,wire:&[u8],scope:&ManagedPreviewScope,path:&str)->Result<NativeManagedPreviewBinding>{
  ensure!(r.valid()&&wire.len() as u64==r.sealed_len&&blake3::hash(wire).to_hex().as_str()==r.sealed_digest,"Native preview owner record reference mismatch");
  let mut clear=NativeBindingBounded{bytes:vec![],max:NATIVE_PREVIEW_OWNER_RECORD_MAX};self.key.decrypt(wire,&mut clear)?;
  let record:NativeManagedBindingRecord=serde_json::from_slice(&clear.bytes)?;
  ensure!(record.record_generation==r.generation&&record.active_policy_digest==r.active_policy_digest&&serde_json::to_vec(&record)?==clear.bytes,"Native preview owner record generation or canonical body mismatch");
  record.to_binding(self,scope,path)
 }
}
// Trusted existing/future owner channel, not a local filename or UI request.
// The owner must authenticate the exact Native client, verify its active
// session/policy/catalog, and supply its *current* authoritative CAS reference.
// Bounded sealed bytes are streamed into a checked writer; no arbitrary path.
pub(crate) trait NativeManagedBindingRecordSource{
 // A separately authenticated current owner grant, not an inference from
 // possession of the sealed mapping or local worker install. Implementations
 // must check the exact client/session and authoritative current shared epoch.
 fn current_native_worker_grant(&self,_client:&crate::client::Client,_w:&ManagedPreviewWitness,_r:&NativeManagedBindingRecordRef)->Result<Option<ManagedNativePreviewWorkerGrant>>{Ok(None)}
 fn current_reference(&self,_client:&crate::client::Client,_scope:&ManagedPreviewScope,_path:&str)->Result<Option<NativeManagedBindingRecordRef>>{Ok(None)}
 fn read_sealed_record(&self,_client:&crate::client::Client,_r:&NativeManagedBindingRecordRef,_out:&mut dyn Write)->Result<()>{anyhow::bail!("Native preview owner record source unsupported")}
}
pub(crate) struct StoredNativeManagedBindingOwner<'a,S:NativeManagedBindingRecordSource>{key:&'a NativeManagedBindingRecordKey,source:&'a S}
impl<'a,S:NativeManagedBindingRecordSource> StoredNativeManagedBindingOwner<'a,S>{
 pub(crate) fn new(key:&'a NativeManagedBindingRecordKey,source:&'a S)->Self{Self{key,source}}
}
impl<S:NativeManagedBindingRecordSource> AuthenticatedNativeManagedPreviewBinding for StoredNativeManagedBindingOwner<'_,S>{
 fn current_native_worker_grant(&self,client:&crate::client::Client,w:&ManagedPreviewWitness)->Result<Option<ManagedNativePreviewWorkerGrant>>{
  let path=&w.current.relative_path;
  let Some(r)=self.source.current_reference(client,&w.scope,path)? else{return Ok(None)};
  ensure!(r.valid(),"Native preview owner reference invalid");
  let Some(binding)=self.current_binding(client,&w.scope,path)? else{return Ok(None)};
  ensure!(binding.managed==*w&&self.source.current_reference(client,&w.scope,path)?.as_ref()==Some(&r),"Native preview current mapping changed");
  let Some(grant)=self.source.current_native_worker_grant(client,w,&r)? else{return Ok(None)};
  ensure!(grant.active_policy_digest==r.active_policy_digest,"Native preview shared grant policy mismatch");
  grant.portable_reference(w)?;
  ensure!(self.source.current_reference(client,&w.scope,path)?.as_ref()==Some(&r)&&
   self.current_binding(client,&w.scope,path)?.as_ref()==Some(&binding)&&
   self.source.current_native_worker_grant(client,w,&r)?.as_ref()==Some(&grant),
   "Native preview owner mapping or shared grant changed");
  Ok(Some(grant))
 }
 fn current_binding(&self,client:&crate::client::Client,scope:&ManagedPreviewScope,path:&str)->Result<Option<NativeManagedPreviewBinding>>{
  ensure!(scope.valid()&&crate::desktop_preview::valid_path(path),"Native preview owner record scope invalid");
  let Some(r)=self.source.current_reference(client,scope,path)? else{return Ok(None)};
  ensure!(r.valid(),"Native preview owner reference invalid");
  let mut wire=NativeBindingBounded{bytes:vec![],max:r.sealed_len as usize};
  self.source.read_sealed_record(client,&r,&mut wire)?;
  let binding=self.key.open_current(&r,&wire.bytes,scope,path)?;
  ensure!(self.source.current_reference(client,scope,path)?.as_ref()==Some(&r),"Native preview owner reference changed");
  Ok(Some(binding))
 }
}
#[cfg(test)]
#[test]
fn native_managed_preview_owner_record_domain_scope_and_replay_refusal(){
 let binding=Binding::new("native","fixture-instance","fixture-root").unwrap();
 let repo_id="1".repeat(64);
 let params=crate::repository_key_codec::PublicParameters{scheme:1,salt:[7;32],key_version:1};
 let key=NativeManagedBindingRecordKey::new("synthetic-fixture-master-only",&params,&binding,&repo_id).unwrap();
 let wrong_key=NativeManagedBindingRecordKey::new("synthetic-other-fixture-master",&params,&binding,&repo_id).unwrap();
 let scope=ManagedPreviewScope{profile:crate::desktop_preview::ProfileBinding{profile:"fixture-profile".into(),root_identity:"managed-root".into()},
  owner_session:"2".repeat(64),owner_epoch:"3".repeat(64),owner_generation:4,active_policy_generation:5,active_policy_revision:6,key_version:1};
 let path="docs/sub/item.png";
 let q=crate::index::NativePreviewQuery{epoch:"4".repeat(32),seq:9,checkpoint:"5".repeat(64),path:path.into(),object_id:"6".repeat(32),
  directory_id:"7".repeat(32),parent_id:"8".repeat(32),revision:8,hash:"9".repeat(64),size:123,modified:7};
 let record=NativeManagedBindingRecord{schema:1,record_generation:1,repo_id,catalog_generation:2,profile:scope.profile.profile.clone(),
  managed_root_identity:scope.profile.root_identity.clone(),owner_session:scope.owner_session.clone(),owner_epoch:scope.owner_epoch.clone(),
  owner_generation:scope.owner_generation,active_policy_generation:scope.active_policy_generation,active_policy_revision:scope.active_policy_revision,active_policy_digest:"e".repeat(64),self_hosted:true,key_version:scope.key_version,
  native_root_identity:"native-root".into(),native_query:q,binding_id:key.binding_id.clone(),logical_id:"a".repeat(64),directory_id:"b".repeat(64),parent_id:"c".repeat(64),content_version:"d".repeat(64),renderer_version:1,max_edge:16};
 let (r,wire)=key.seal_candidate(&record,&scope,path).unwrap();
 let actual=key.open_current(&r,&wire,&scope,path).unwrap();assert_eq!(actual,record.to_binding(&key,&scope,path).unwrap());
 assert!(wrong_key.open_current(&r,&wire,&scope,path).is_err());
 let mut stale=r.clone();stale.generation+=1;assert!(key.open_current(&stale,&wire,&scope,path).is_err()); let mut wrong_policy=r.clone();wrong_policy.active_policy_digest="f".repeat(64);assert!(key.open_current(&wrong_policy,&wire,&scope,path).is_err()); let mut disabled=record.clone();disabled.self_hosted=false;assert!(key.seal_candidate(&disabled,&scope,path).is_err());
 let mut stale=scope.clone();stale.active_policy_generation+=1;assert!(key.open_current(&r,&wire,&stale,path).is_err());
 assert!(key.open_current(&r,&wire,&scope,"docs/sub/else.png").is_err());
 let mut changed=wire.clone();changed[0]^=1;assert!(key.open_current(&r,&changed,&scope,path).is_err());
 let catalog_key=CatalogKey::new("synthetic-fixture-master-only",&params,&binding,&key.repo_id).unwrap();
 let catalog_wire=catalog_key.seal("fixture","1",&record).unwrap();
 let catalog_ref=NativeManagedBindingRecordRef{generation:1,active_policy_digest:record.active_policy_digest.clone(),sealed_len:catalog_wire.len() as u64,sealed_digest:blake3::hash(&catalog_wire).to_hex().to_string()};
 assert!(key.open_current(&catalog_ref,&catalog_wire,&scope,path).is_err());
}
// In-process fixture-only counters, absent in the normal build.
#[cfg(all(test,windows))]
pub(crate) fn fixture_reset_preview_access_counts(){
 FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.set(0));
 FIXTURE_PREVIEW_RANGE_ATTEMPTS.with(|v|v.set(0));
 FIXTURE_CATALOG_READ_ATTEMPTS.with(|v|v.set(0));
}
#[cfg(all(test,windows))]
pub(crate) fn fixture_catalog_reads()->usize{FIXTURE_CATALOG_READ_ATTEMPTS.with(|v|v.get())}
#[cfg(all(test,windows))]
pub(crate) fn fixture_preview_access_counts()->(usize,usize){
 (FIXTURE_ORIGINAL_ACCESS_ATTEMPTS.with(|v|v.get()),FIXTURE_PREVIEW_RANGE_ATTEMPTS.with(|v|v.get()))
}

// Detached current-item processor observation. Metadata only; no hydration,
// original content read or glyph dispatch. Requires a separately authenticated
// durable per-path activation pointer, never synthesized from global settings.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum ProcessorCompressionObserved{Raw,Gzip,Zstd}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct ProcessorCurrentOutcome{
 pub catalog_generation:u64,pub catalog_digest:String,pub logical_id:String,
 pub path:String,pub proposal_id:String,pub manifest_digest:String,
 pub source_digest:String,pub source_size:u64,pub record_policy_revision:u64,
 pub content_encrypted:bool,pub compression:ProcessorCompressionObserved,
 // The stream manifest does not prove the separate preview worker state.
 // Name/pack are not inferred from wire extensions or desired configuration.
 pub name_encryption:Option<bool>,pub packed:Option<bool>,pub preview_ready:Option<bool>
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProcessorActivationPointer{
 schema:u32,binding:Binding,repo_id:String,owner_scope:String,owner_epoch:String,
 control_generation:u64,catalog_generation:u64,catalog_digest:String,
 policy_revision:u64,policy_digest:String,policy_bytes:u64
}
impl ProcessorActivationPointer{
 pub(crate) fn new(
  binding:Binding,repo_id:String,owner_scope:String,owner_epoch:String,
  control_generation:u64,catalog_generation:u64,catalog_digest:String,
  policy_revision:u64,policy_digest:String,policy_bytes:u64,
 )->Self{
  Self{schema:1,binding,repo_id,owner_scope,owner_epoch,control_generation,catalog_generation,catalog_digest,policy_revision,policy_digest,policy_bytes}
 }
 pub(crate) fn binding(&self)->&Binding{&self.binding}
 pub(crate) fn repo_id(&self)->&str{&self.repo_id}
 pub(crate) fn owner_scope(&self)->&str{&self.owner_scope}
 pub(crate) fn owner_epoch(&self)->&str{&self.owner_epoch}
 pub(crate) fn control_generation(&self)->u64{self.control_generation}
 pub(crate) fn catalog_generation(&self)->u64{self.catalog_generation}
 pub(crate) fn catalog_digest(&self)->&str{&self.catalog_digest}
 pub(crate) fn policy_revision(&self)->u64{self.policy_revision}
 pub(crate) fn policy_digest(&self)->&str{&self.policy_digest}
 pub(crate) fn policy_bytes(&self)->u64{self.policy_bytes}
}
pub(crate) fn catalog_canonical_digest(catalog:&Catalog)->Result<String>{
 Ok(blake3::hash(&serde_json::to_vec(catalog)?).to_hex().to_string())
}
pub(crate) fn latest_control_generation(dir:&Path)->Result<u64>{
 latest(dir)
}
pub(crate) fn read_control_generation(dir:&Path,n:u64)->Result<Vec<u8>>{
 read_bytes(&gen(dir,n),CATALOG_MAX+65536)
}
pub(crate) fn publish_control_generation(dir:&Path,expected:u64,sealed:&[u8],guard:impl Fn()->Result<()>)->Result<()>{
 publish(dir,expected,sealed,CATALOG_MAX+65536,guard)
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct ProcessorConfigWitness{
 pub current:ProcessorCurrentOutcome,pub config:crate::processor_policy::Effective,
 pub policy_revision:u64,pub policy_digest:String,pub control_generation:u64,
 pub owner_scope:String,pub owner_epoch:String,
 pub record_matches_active_revision:bool
}
// An actual owner must retrieve the latest authenticated durable activation
// pointer and its policy body from a qualified fresh owner control store. This
// trait is not implemented by legacy ManagedSession; absence is a HOLD.
pub(crate) trait DurableProcessorActivationOwner{
 fn current_activation(&self)->Option<ProcessorActivationPointer>;
 fn sealed_activation(&self,expected:&ProcessorActivationPointer)->Option<Vec<u8>>;
 fn canonical_policy_body(&self,expected:&ProcessorActivationPointer)->Option<Vec<u8>>;
}
impl<A:Authority> LocalManagedRepository<'_,A>{
 fn processor_observed_compression(layout:&crate::logical_object::Layout)->Result<ProcessorCompressionObserved>{
  use crate::logical_object::{Layout,StreamMode}; use ProcessorCompressionObserved::*;
  Ok(match layout{
   Layout::CompatibleSingle|Layout::CompatiblePair{actual_mode:0}|Layout::LegacySingle{mode:StreamMode::Raw}=>Raw,
   Layout::CompatiblePair{actual_mode:2}|Layout::LegacySingle{mode:StreamMode::Gzip}=>Gzip,
   Layout::CompatiblePair{actual_mode:4}|Layout::LegacySingle{mode:StreamMode::Zstd}=>Zstd,
   _=>anyhow::bail!("unsupported recorded processor mode")
  })
 }
 pub(crate) fn current_processor_outcome(&self,id:&str,path:&str,mk:&impl ManifestCodec,key:&CatalogKey)->Result<ProcessorCurrentOutcome>{
  self.catalog_guard(key)?;
  ensure!(opaque(id)&&valid_path(path)&&self.path_granted(id,path)&&mk.authenticated(),"processor current item not authorized");
  let g=self.catalog_latest(key)?;ensure!(g>0,"current catalog missing");
  let c=self.read_catalog(g,key)?;let live=c.files.get(id).context("no current file")?;
  ensure!(live.path==path&&live_valid(id,live),"current processor path mismatch");
  let a=&live.anchor;
  // Exact existing immutable namespace, never create or read immutable body.
  // max_object is unused by metadata-only generation read.
  let object=self.logical_access(id,&a.storage_id,&a.origin_path,path,false,1,false)?;
  ensure!(object.latest_generation()?==1,"processor immutable proposal generation changed");
  let m=mk.open(&object.read_generation(1,48*1024+1024)?,1)?;
  ensure!(m.generation==1&&m.record.version==1&&m.record.logical_path==a.origin_path&&
      m.record.binding==self.marker.binding&&m.record.logical_size==a.logical_size&&
      m.record.logical_digest==a.logical_digest&&digest_manifest(&m)?==a.manifest_digest&&
      crate::logical_object::recorded_content_key_version_valid(&m.record),"processor catalog anchor mismatch");
  // The pointer binds canonical authenticated catalog bytes as the current
  // generation. Its digest is not a pathname or a caller-controlled timestamp.
  let catalog_digest=blake3::hash(&serde_json::to_vec(&c)?).to_hex().to_string();
  let outcome=ProcessorCurrentOutcome{catalog_generation:g,catalog_digest,logical_id:id.into(),path:path.into(),
      proposal_id:a.proposal_id.clone(),manifest_digest:a.manifest_digest.clone(),source_digest:a.logical_digest.clone(),
      source_size:a.logical_size,record_policy_revision:m.record.policy_revision,content_encrypted:m.record.content_crypt,
      compression:Self::processor_observed_compression(&m.record.layout)?,
      name_encryption:None,packed:None,preview_ready:None};
  object.check()?;self.catalog_guard(key)?;
  ensure!(self.catalog_latest(key)?==g&&self.path_granted(id,path),"processor current source stale");
  Ok(outcome)
 }
 pub(crate) fn current_processor_config(&self,id:&str,path:&str,mk:&impl ManifestCodec,key:&CatalogKey,
     owner:&impl DurableProcessorActivationOwner,key_ready:bool)->Result<ProcessorConfigWitness>{
  use crate::processor_policy::{Policy,ManagedWriteRecipe};
  let current=self.current_processor_outcome(id,path,mk,key)?;
  let p=owner.current_activation().context("durable processor activation unavailable")?;
  ensure!(p.schema==1&&p.binding==self.marker.binding&&p.repo_id==self.marker.repo_id&&
    opaque(&p.owner_scope)&&opaque(&p.owner_epoch)&&p.control_generation>0&&
    p.catalog_generation==current.catalog_generation&&p.catalog_digest==current.catalog_digest&&
    p.policy_revision>0&&p.policy_revision<u64::MAX&&opaque(&p.policy_digest)&&
    p.policy_bytes>0&&p.policy_bytes<=1024*1024,"processor activation floor stale");
  let wire=owner.sealed_activation(&p).context("processor activation wire missing")?;
  let observed:ProcessorActivationPointer=key.open("processor-activation-v1",&p.control_generation.to_string(),&wire)?;
  ensure!(observed==p,"processor activation pointer mismatch");
  let body=owner.canonical_policy_body(&p).context("processor policy body missing")?;
  ensure!(body.len() as u64==p.policy_bytes&&blake3::hash(&body).to_hex().as_str()==p.policy_digest,"processor policy body digest");
  let policy:Policy=serde_json::from_slice(&body)?;
  ensure!(policy.binding()==&self.marker.binding&&policy.revision()==p.policy_revision&&
      serde_json::to_vec(&policy)?==body&&ManagedWriteRecipe::policy_digest(&policy)?==p.policy_digest,"processor policy identity");
  let config=policy.resolve(&self.marker.binding,path,self.path_granted(id,path),key_ready)?;
  // Desired current revision may have changed since this immutable version was
  // produced. A true revision match is not evidence of compress success.
  let matches=p.policy_revision.checked_add(1)==Some(current.record_policy_revision);
  ensure!(owner.current_activation()==Some(p.clone())&&
      self.current_processor_outcome(id,path,mk,key)?==current,"processor owner or item changed");
  Ok(ProcessorConfigWitness{current,config,policy_revision:p.policy_revision,policy_digest:p.policy_digest,
      control_generation:p.control_generation,owner_scope:p.owner_scope,owner_epoch:p.owner_epoch,record_matches_active_revision:matches})
 }
}

// Real read-only adapter for a separately provisioned *fresh* private owner
// control directory and LocalProcessorPolicyStore. No constructor for an
// arbitrary UI path, no directory creation, no writer or legacy migration.
// The authenticated owner must independently know the exact durable floor.
#[cfg(windows)]
pub(crate) trait ProcessorControlGrant{
 fn current_floor(&self)->Option<ProcessorActivationPointer>;
 fn permits_control(&self,dir:&Path,physical:&str,expected:&ProcessorActivationPointer)->bool;
}
#[cfg(windows)]
pub(crate) struct ProcessorControlReader<'a,G:ProcessorControlGrant>{
 dir:PathBuf,physical:String,key:&'a CatalogKey,
 policy:&'a crate::processor_policy::LocalProcessorPolicyStore,grant:&'a G
}
#[cfg(windows)]
impl<'a,G:ProcessorControlGrant> ProcessorControlReader<'a,G>{
 pub(crate) fn open(dir:PathBuf,key:&'a CatalogKey,
    policy:&'a crate::processor_policy::LocalProcessorPolicyStore,grant:&'a G)->Result<Self>{
  // The caller proves lexical canonical path and ancestor identity through
  // the same qualified owner; reject aliases instead of normalizing to them.
  ordinary(&dir,true)?;ensure!(dir.canonicalize()?==dir,"processor control not canonical");
  crate::managed_local_security::private_dir(&dir)?;
  // ProcessorControlGrant uses the canonical managed security FileID
  // representation. The repository-wide legacy `id()` is a different
  // persisted representation; do not change it or accept both spellings.
  let physical=crate::managed_local_security::identity(&dir,true)?;
  let reader=Self{dir,physical,key,policy,grant};
  let p=reader.current_activation().context("processor control floor unavailable")?;
  ensure!(reader.guard(&p).is_ok(),"processor control grant unavailable");Ok(reader)
 }
 fn guard(&self,p:&ProcessorActivationPointer)->Result<()>{
  let expected=self.grant.current_floor().context("processor owner revoked")?;
  ensure!(expected==*p&&p.schema==1&&p.control_generation>0&&p.binding==self.key.binding&&
     p.repo_id==self.key.repo_id&&opaque(&p.owner_scope)&&opaque(&p.owner_epoch)&&
     self.grant.permits_control(&self.dir,&self.physical,p),"processor control owner mismatch");
  ordinary(&self.dir,true)?;crate::managed_local_security::private_dir(&self.dir)?;
  ensure!(self.dir.canonicalize()?==self.dir&&crate::managed_local_security::identity(&self.dir,true)?==self.physical&&
     latest(&self.dir)?==p.control_generation,"processor control floor changed");Ok(())
 }
}
#[cfg(windows)]
impl<G:ProcessorControlGrant> DurableProcessorActivationOwner for ProcessorControlReader<'_,G>{
 fn current_activation(&self)->Option<ProcessorActivationPointer>{
  let p=self.grant.current_floor()?;self.guard(&p).ok()?;
  let wire=read_bytes(&gen(&self.dir,p.control_generation),CATALOG_MAX+65536).ok()?;
  let observed:ProcessorActivationPointer=self.key.open("processor-activation-v1",&p.control_generation.to_string(),&wire).ok()?;
  if observed!=p{return None}
  self.guard(&p).ok()?;Some(p)
 }
 fn sealed_activation(&self,p:&ProcessorActivationPointer)->Option<Vec<u8>>{
  self.guard(p).ok()?;
  let wire=read_bytes(&gen(&self.dir,p.control_generation),CATALOG_MAX+65536).ok()?;
  self.guard(p).ok()?;Some(wire)
 }
 fn canonical_policy_body(&self,p:&ProcessorActivationPointer)->Option<Vec<u8>>{
  self.guard(p).ok()?;
  let body=serde_json::to_vec(&self.policy.load().ok()?).ok()?;
  if body.len() as u64!=p.policy_bytes||body.len()>1024*1024{return None}
  self.guard(p).ok()?;Some(body)
 }
}
#[cfg(all(test,windows))]
mod processor_observation_control_fixture{
 use super::*;
 use std::cell::Cell;
 use crate::{managed_local_security as security,repository_key_codec::KeySuite,
   processor_policy::{Policy,Effective,Patch,Rule,Kind,Compression,LocalProcessorPolicyStore,ManagedWriteRecipe},
   logical_object::{Layout,StreamMode,PlainNaming},streaming_object::prepare_stream};
 use wps365_sdk::transform::ExpectedLogical;
 struct Own{b:Binding,repo:String,path:PathBuf,enabled:Cell<bool>}
 impl Authority for Own{
  fn root(&self,b:&Binding,r:&str,p:&Path)->bool{self.enabled.get()&&b==&self.b&&r==self.repo&&p==self.path&&
     if p.exists(){security::private_dir(p).is_ok()}else{security::local_ntfs(p).is_ok()}}
  fn local_atomic(&self,p:&Path)->bool{self.enabled.get()&&p==self.path&&security::local_ntfs(p).is_ok()}
  fn create_repository_root(&self,p:&Path)->Result<()>{ensure!(p==self.path&&!p.exists(),"fixture root mismatch");security::create_private(p)}
  fn object(&self,b:&Binding,id:&str,path:&str)->bool{self.enabled.get()&&b==&self.b&&opaque(id)&&valid_path(path)}
  fn catalog(&self,b:&Binding)->bool{self.enabled.get()&&b==&self.b}
 }
 struct Control<'a>{dir:PathBuf,physical:String,key:&'a CatalogKey,policy:&'a LocalProcessorPolicyStore,live:Cell<bool>}
 impl Control<'_>{
  fn guard(&self)->Result<()>{ensure!(self.live.get(),"fixture revoked");security::private_dir(&self.dir)?;
     ensure!(id(&self.dir)?==self.physical,"fixture control moved");Ok(())}
 }
 impl DurableProcessorActivationOwner for Control<'_>{
  fn current_activation(&self)->Option<ProcessorActivationPointer>{
   self.guard().ok()?;let n=latest(&self.dir).ok()?;if n==0{return None}
   let w=read_bytes(&gen(&self.dir,n),CATALOG_MAX+65536).ok()?;
   let p:ProcessorActivationPointer=self.key.open("processor-activation-v1",&n.to_string(),&w).ok()?;
   if p.control_generation!=n{return None}
   self.guard().ok()?;Some(p)
  }
  fn sealed_activation(&self,p:&ProcessorActivationPointer)->Option<Vec<u8>>{
   if self.current_activation().as_ref()!=Some(p){return None}
   read_bytes(&gen(&self.dir,p.control_generation),CATALOG_MAX+65536).ok()
  }
  fn canonical_policy_body(&self,p:&ProcessorActivationPointer)->Option<Vec<u8>>{
   if self.current_activation().as_ref()!=Some(p){return None}
   let policy=self.policy.load().ok()?;
   serde_json::to_vec(&policy).ok()
  }
 }
 #[test]
 fn current_processor_metadata_and_durable_policy_not_global_or_actual_success()->Result<()>{
  processor_observation_fixture(1,false)
 }
 #[test]
 fn current_processor_glyphs_require_live_activation_and_matching_record_revision()->Result<()>{
  processor_observation_fixture(2,true)
 }
 fn processor_observation_fixture(record_revision:u64,expect_revision_match:bool)->Result<()>{
  // Fixture root only: never a real registration or live profile.
  let t=tempfile::tempdir()?;let root=t.path().canonicalize()?;security::local_ntfs(&root)?;
  let repo_path=root.join("repo");let stage=root.join("stage");let control=root.join("control");let policy_path=root.join("policy");
  for p in [&stage,&control,&policy_path]{security::create_private(p)?;}
  let ri=blake3::hash(b"synthetic processor observation").to_hex().to_string();
  let b=Binding::new("managed-local",&ri,&ri).map_err(|_|anyhow::anyhow!("fixture binding"))?;
  let a=Own{b:b.clone(),repo:ri.clone(),path:repo_path.clone(),enabled:Cell::new(true)};
  let repo=LocalManagedRepository::initialize(&repo_path,b.clone(),&ri,&a)?;
  let pp=PublicParameters{scheme:1,salt:[49;32],key_version:1};
  let key=CatalogKey::new("synthetic processor fixture only",&pp,&b,&ri)?;
  let mk=KeySuite::new("synthetic processor fixture only",&pp,&b)?;
  let limits=Limits{max_logical:1024,max_stored:4096,max_metadata:4096};
  let path="docs/fixture.bin";let logical="b".repeat(64);let proposal="c".repeat(64);
  let bytes=b"abc";let expected=ExpectedLogical{len:3,blake3:*blake3::hash(bytes).as_bytes()};
  let prep=prepare_stream(b.clone(),path,std::io::Cursor::new(bytes),expected,StreamMode::Raw,
      PlainNaming::RcloneNoSuffix,false,None,None,record_revision,limits,&stage)?;
  assert!(matches!(repo.put_catalog(0,&logical,path,&proposal,&prep,None,&mk,&key,limits,&stage)?,
      PutOutcome::Committed{catalog_generation:1,..}));
  let actual=repo.current_processor_outcome(&logical,path,&mk,&key)?;
  assert_eq!(actual.compression,ProcessorCompressionObserved::Raw);
  assert!(!actual.content_encrypted);assert_eq!(actual.preview_ready,None);assert_eq!(actual.packed,None);
  assert_eq!(LocalManagedRepository::<Own>::processor_observed_compression(&Layout::CompatiblePair{actual_mode:0})?,ProcessorCompressionObserved::Raw);
  assert_eq!(LocalManagedRepository::<Own>::processor_observed_compression(&Layout::CompatiblePair{actual_mode:2})?,ProcessorCompressionObserved::Gzip);
  assert_eq!(LocalManagedRepository::<Own>::processor_observed_compression(&Layout::CompatiblePair{actual_mode:4})?,ProcessorCompressionObserved::Zstd);
  assert!(LocalManagedRepository::<Own>::processor_observed_compression(&Layout::CompatiblePair{actual_mode:99}).is_err());
  let store=LocalProcessorPolicyStore::open(policy_path,b.clone(),Effective::default())?;
  let owner=Control{physical:id(&control)?,dir:control,key:&key,policy:&store,live:Cell::new(true)};
  assert!(repo.current_processor_config(&logical,path,&mk,&key,&owner,true).is_err());
  let desired=Policy::new(b.clone(),Effective::default(),vec![Rule{kind:Kind::File,path:path.into(),
      patch:Patch{compress:Some(Compression::Zstd),..Patch::default()}}])?;
  let active=store.apply(0,Some(desired),true)?.context("fixture policy absent")?;
  assert_eq!(active.revision(),1);
  assert!(repo.current_processor_glyphs(&logical,path,&mk,&key,&owner,true).is_none());
  // Saving desired per-file policy is NOT activation.
  assert!(repo.current_processor_config(&logical,path,&mk,&key,&owner,true).is_err());
  let body=serde_json::to_vec(&active)?;
  let p=ProcessorActivationPointer{schema:1,binding:b.clone(),repo_id:ri,owner_scope:"d".repeat(64),
      owner_epoch:"e".repeat(64),control_generation:1,catalog_generation:actual.catalog_generation,
      catalog_digest:actual.catalog_digest.clone(),policy_revision:1,policy_digest:ManagedWriteRecipe::policy_digest(&active)?,
      policy_bytes:body.len() as u64};
  let sealed=key.seal("processor-activation-v1","1",&p)?;
  publish(&owner.dir,0,&sealed,CATALOG_MAX+65536,||owner.guard())?;
  struct Grant{p:ProcessorActivationPointer,dir:PathBuf,physical:String,live:Cell<bool>}
  impl ProcessorControlGrant for Grant{
   fn current_floor(&self)->Option<ProcessorActivationPointer>{self.live.get().then(||self.p.clone())}
   fn permits_control(&self,dir:&Path,physical:&str,p:&ProcessorActivationPointer)->bool{
    self.live.get()&&dir==self.dir&&physical==self.physical&&p==&self.p
   }
  }
  let grant=Grant{p:p.clone(),dir:owner.dir.clone(),physical:crate::managed_local_security::identity(&owner.dir,true)?,live:Cell::new(true)};
  let reader=ProcessorControlReader::open(owner.dir.clone(),&key,&store,&grant)?;
  let observed=repo.current_processor_config(&logical,path,&mk,&key,&reader,true)?;
  assert_eq!(observed.config.compress,Compression::Zstd);
  assert_eq!(observed.current.compression,ProcessorCompressionObserved::Raw);
  assert_eq!(observed.record_matches_active_revision,expect_revision_match);
  let glyphs=repo.current_processor_glyphs(&logical,path,&mk,&key,&reader,true);
  if expect_revision_match{
   // Enabled Zstd policy and effective encrypted self-hosted preview. The
   // actual immutable record is Raw; do not say compression succeeded.
   let ids=glyphs.context("qualified current config glyphs absent")?.into_iter().map(|g|(g.property_id,g.resource_id)).collect::<Vec<_>>();
   assert_eq!(ids,vec![(4,242),(6,244)]);
  }else{assert!(glyphs.is_none());}
  assert!(repo.current_processor_glyphs(&logical,path,&mk,&key,&reader,false).is_none());
  assert!(repo.current_processor_glyphs(&logical,"docs/other.bin",&mk,&key,&reader,true).is_none());
  assert!(repo.current_processor_config(&logical,"docs/other.bin",&mk,&key,&owner,true).is_err());
  grant.live.set(false);assert!(repo.current_processor_config(&logical,path,&mk,&key,&reader,true).is_err());
  assert!(repo.current_processor_glyphs(&logical,path,&mk,&key,&reader,true).is_none());
  owner.live.set(false);assert!(repo.current_processor_config(&logical,path,&mk,&key,&owner,true).is_err());
  owner.live.set(true);grant.live.set(true);
  let newer=Policy::new(b.clone(),Effective::default(),vec![])?;
  assert!(store.apply(1,Some(newer),true)?.is_some());
  assert!(repo.current_processor_config(&logical,path,&mk,&key,&reader,true).is_err());
  assert!(repo.current_processor_config(&logical,path,&mk,&key,&owner,true).is_err());
  a.enabled.set(false);assert!(repo.current_processor_outcome(&logical,path,&mk,&key).is_err());
  Ok(())
 }
}
impl<A:Authority> LocalManagedRepository<'_,A>{
 /// Current per-item policy badge mapping, only after the real metadata reader
 /// positively binds activation, current catalog/record and exact path grant.
 /// None means no display authorization; never clear or publish a stale vector.
 /// There is deliberately no WinRT/Explorer caller until owner+queue qualification.
 pub(crate) fn current_processor_glyphs(&self,id:&str,path:&str,mk:&impl ManifestCodec,key:&CatalogKey,
    owner:&impl DurableProcessorActivationOwner,key_ready:bool)->Option<Vec<crate::explorer_processor_policy_vector::ProcessorGlyph>>{
  Some(self.current_processor_policy_state(id,path,mk,key,owner,key_ready)?.glyphs())
 }
 /// Product-side typed status interface for a future single joint root queue.
 /// It does not accept a mask from UI and cannot synthesize an active pointer.
 pub(crate) fn current_processor_policy_state(&self,id:&str,path:&str,mk:&impl ManifestCodec,key:&CatalogKey,
    owner:&impl DurableProcessorActivationOwner,key_ready:bool)->Option<crate::explorer_processor_policy_vector::VerifiedPolicyGlyphState>{
  let witness=self.current_processor_config(id,path,mk,key,owner,key_ready).ok()?;
  crate::explorer_processor_policy_vector::verified_policy_state(witness,&self.marker.binding,key_ready)
 }
}
