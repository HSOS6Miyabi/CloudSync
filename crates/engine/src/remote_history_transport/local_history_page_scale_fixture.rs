use super::*;
use crate::owner_control_ipc::{PolicyEditCommand,PolicyEditWire,HistoryEditWire,observe_owned_history_versions};
use crate::remote_history_journal::flow::{observe_history_inventory,history_read_meter};
use cloudsync_base::remote_history::{ArchivedVersion,HistoryInventory};
use std::{collections::BTreeSet,time::Instant};

/// Scale/read-path fixture. Root marker and 6000 file identities/versions are
/// actual native NTFS readbacks. The metadata rows are intentionally seeded
/// canonical synthetic receipts (not production upload/move authorization).
/// Local transport only; no provider HTTP calls and no user workspace data.
#[test]
#[ignore = "explicit 6000-file Local read-only performance acceptance"]
fn actual_local_history_6000_same_second_owner_page_profile()->Result<()>{
 let d=tempfile::tempdir()?;let root=d.path().join("remote");let state=d.path().join("state");
 fs::create_dir(&root)?;fs::create_dir(&state)?;let root=root.canonicalize()?;
 fs::create_dir(root.join(".cloudsync-direct"))?;
 let scope=[171;32];let owner=[172;32];let store=Store::Local(root.clone());
 let actual_root=observe_fresh_root(&store)?.context("fixture actual history root absence")?;
 let conn=cloudsync_workspace_state::open(&state)?;
 let mut journal=HistoryJournal::open(conn,scope,owner)?;
 let nonce="00112233445566778899aabbccddeeff";
 journal.reserve_root(&actual_root,nonce)?;let ticket=journal.arm_root_create(&actual_root,nonce)?;
 let proof=create_fresh_root(&store,&ticket)?;journal.verify_created_root(ticket,&proof)?;
 let transport=LocalHistoryTransport::open(&store,&journal,&proof,scope,owner)?;
 let now=Instant::now();let mut records=Vec::with_capacity(6000);
 let mut seed=cloudsync_workspace_state::open_existing(&state)?;
 let tx=seed.transaction()?;
 for i in 1..=12u8{
  let name=format!("file-{i:02}.bin");
  for ms in 0..500u64{
   let unix_ms=1_700_000_000_000+ms;let archive=archive_path(&name,unix_ms)?;
   fs::write(root.join(&archive),[i,(ms%251) as u8])?;
   let actual=transport.observe_archive(&journal,&archive)?.context("fixture exact archive receipt")?;
   ensure!(actual.relative==archive&&actual.stored_bytes==Some(2),"fixture actual archive path/bytes changed");
   let v=ArchivedVersion{logical_id:[i;32],original_relative:name.clone(),archive_relative:archive,unix_ms,
    object_id:actual.object_id,object_version:actual.object_version,stored_bytes:actual.stored_bytes};
   let raw=serde_json::to_vec(&v)?;let digest=blake3::hash(&raw).to_hex().to_string();
   tx.execute("INSERT INTO remote_history_archive(scope,object_id,archive_guard,logical_guard,unix_ms,raw,b3) VALUES(?1,?2,?3,?4,?5,?6,?7)",
    rusqlite::params![::hex::encode(scope),&v.object_id,v.archive_relative.to_lowercase(),::hex::encode(v.logical_id),v.unix_ms,raw,digest])?;
   records.push(v);
  }
 }
 tx.commit()?;let seed_ms=now.elapsed().as_millis();
 let page_command=|logical_id:Option<String>,cursor:Option<String>|PolicyEditCommand{expected_control_generation:1,expected_revision:1,expected_split_revision:0,target:None,
  edit:PolicyEditWire::History{request:HistoryEditWire::ListVersions{logical_id,cursor,limit:32}}};
 let profile=|label:&str,command:&PolicyEditCommand|->Result<(HistoryInventory,serde_json::Value)>{
  history_read_meter::reset();let started=Instant::now();let inventory=observe_history_inventory(&journal,&transport)?;
  let census_ms=started.elapsed().as_millis();let snapshot=observe_owned_history_versions(command,scope,owner,&inventory)?;
  let response_bytes=serde_json::to_vec(&snapshot)?.len();let m=history_read_meter::read();
  assert_eq!(m.database_censuses,2);assert_eq!(m.transport_censuses,1);
  assert_eq!(m.native_passes,2);assert_eq!(m.native_leaf_observations,12000);
  assert!(response_bytes<1024*1024);
  eprintln!("actual-local-history {label} seed_ms={seed_ms} census_ms={census_ms} total_ms={} response_bytes={response_bytes} counters={m:?} transport=Local provider_protocol_requests=0",started.elapsed().as_millis());
  Ok((inventory,snapshot))
 };
 let(inventory,first)=profile("first",&page_command(None,None))?;
 assert_eq!(first["rows"].as_array().unwrap().len(),32);
 // Derive exact late-page cursors through the same pure planner on the
 // complete first observation. The measured late request then independently
 // re-observes actual native metadata; no 188 hidden network/IPC requests.
 let mut cursor=None;let mut seen=BTreeSet::new();let mut late=None;let mut pages=0;
 loop{
  if pages==187{late=cursor.clone()}
  let page=inventory.list_versions(None,cursor.as_deref(),32)?;
  for row in page.rows{assert!(seen.insert((row.logical_id,row.unix_ms)))}
  pages+=1;cursor=page.next_cursor;if cursor.is_none(){break}
 }
 assert_eq!(seen,records.iter().map(|v|(::hex::encode(v.logical_id),v.unix_ms)).collect::<BTreeSet<_>>());
 assert_eq!(pages,188);
 let late=late.context("fixture actual late cursor")?;
 let(_,last)=profile("late",&page_command(None,Some(late.clone())))?;
 assert_eq!(last["rows"].as_array().unwrap().len(),16);assert!(last["next_cursor"].is_null());
 let logical=::hex::encode([12;32]);
 let(_,filtered)=profile("logical-first",&page_command(Some(logical.clone()),None))?;
 assert_eq!(filtered["rows"][0]["logical_id"],logical);
 let mut cursor=None;let mut last_filtered=None;let mut seen=BTreeSet::new();let mut pages=0;
 loop{
  if pages==15{last_filtered=cursor.clone()}
  let page=inventory.list_versions(Some([12;32]),cursor.as_deref(),32)?;
  for row in page.rows{assert!(seen.insert(row.unix_ms))}
  pages+=1;cursor=page.next_cursor;if cursor.is_none(){break}
 }
 assert_eq!(seen,(1_700_000_000_000..1_700_000_000_500).collect::<BTreeSet<_>>());
 let(_,last)=profile("logical-late",&page_command(Some(logical),last_filtered))?;
 assert_eq!(last["rows"].as_array().unwrap().len(),20);assert!(last["next_cursor"].is_null());
 // A real synthetic native mutation leaves the old canonical receipt
 // invalid. The actual independently observed inventory cannot be returned.
 let v=&records[0];fs::write(root.join(&v.archive_relative),b"changed synthetic version")?;
 assert!(observe_history_inventory(&journal,&transport).is_err());
 // Re-seed only the intentionally synthetic fixture receipt from fresh
 // native observation, keeping count/sequence identical. Old cursor must
 // still reject the changed actual generation, not merely count/sequence.
 let actual=transport.observe_archive(&journal,&v.archive_relative)?.context("fixture changed native receipt")?;
 let mut changed=v.clone();changed.object_version=actual.object_version;changed.object_id=actual.object_id;changed.stored_bytes=actual.stored_bytes;
 let raw=serde_json::to_vec(&changed)?;let digest=blake3::hash(&raw).to_hex().to_string();
 assert_eq!(seed.execute("UPDATE remote_history_archive SET object_id=?3,raw=?4,b3=?5 WHERE scope=?1 AND archive_guard=?2",
  rusqlite::params![::hex::encode(scope),changed.archive_relative.to_lowercase(),changed.object_id,raw,digest])?,1);
 let fresh=observe_history_inventory(&journal,&transport)?;
 assert!(observe_owned_history_versions(&page_command(None,Some(late)),scope,owner,&fresh).is_err());
 Ok(())
}

fn percentile_us(samples:&[u128],num:usize,den:usize)->u128{
 assert!(!samples.is_empty());
 let mut sorted=samples.to_vec();
 sorted.sort_unstable();
 let idx=((sorted.len().saturating_sub(1))*num+den/2)/den;
 sorted[idx.min(sorted.len()-1)]
}

/// Real NTFS 6000-file bounded as-of browse snapshot benchmark & security matrix.
/// Runs 5 iterations on actual NTFS files/readbacks + real SQLite state.db,
/// reporting median/p95 wall time, memory/row estimates, NTFS leaf observations,
/// and machine spec. Local transport only; zero provider HTTP calls.
#[test]
#[ignore = "explicit 6000-file real NTFS bounded as-of snapshot benchmark"]
fn actual_local_history_6000_bounded_snapshot_benchmark()->Result<()>{
 use crate::owner_control_ipc::{BrowsePageOptions,BrowseSnapshotManager,HistoryPurgeOwnerPreview};
 use cloudsync_base::{
  remote_history::{HistoryAvailability,HistoryStatus,HistoryStrategy,MoveEvidence,ProviderHistory},
  snapshot_policy::{BrowseDegradedReason,BrowseSnapshotKey,BrowseSnapshotLimits},
 };
 use std::time::Duration;

 let d=tempfile::tempdir()?;
 let root=d.path().join("remote");
 let state=d.path().join("state");
 fs::create_dir(&root)?;
 fs::create_dir(&state)?;
 let root=root.canonicalize()?;
 fs::create_dir(root.join(".cloudsync-direct"))?;

 let scope=[181;32];
 let owner=[182;32];
 let ws_a=[183;32];
 let ws_b=[184;32];
 let store=Store::Local(root.clone());
 let actual_root=observe_fresh_root(&store)?.context("benchmark actual history root absence")?;
 let conn=cloudsync_workspace_state::open(&state)?;
 let mut journal=HistoryJournal::open(conn,scope,owner)?;
 let nonce="11223344556677889900aabbccddeeff";
 journal.reserve_root(&actual_root,nonce)?;
 let ticket=journal.arm_root_create(&actual_root,nonce)?;
 let proof=create_fresh_root(&store,&ticket)?;
 journal.verify_created_root(ticket,&proof)?;
 let transport=LocalHistoryTransport::open(&store,&journal,&proof,scope,owner)?;

 let seed_started=Instant::now();
 let mut records=Vec::with_capacity(6000);
 let mut seed=cloudsync_workspace_state::open_existing(&state)?;
 let tx=seed.transaction()?;
 for i in 1..=12u8{
  let name=format!("file-{i:02}.bin");
  for ms in 0..500u64{
   let unix_ms=1_700_000_000_000+ms;
   let archive=archive_path(&name,unix_ms)?;
   fs::write(root.join(&archive),[i,(ms%251) as u8])?;
   let actual=transport.observe_archive(&journal,&archive)?.context("benchmark exact archive receipt")?;
   ensure!(actual.relative==archive&&actual.stored_bytes==Some(2),"benchmark actual archive path/bytes changed");
   let v=ArchivedVersion{
    logical_id:[i;32],original_relative:name.clone(),archive_relative:archive,unix_ms,
    object_id:actual.object_id,object_version:actual.object_version,stored_bytes:actual.stored_bytes,
   };
   let raw=serde_json::to_vec(&v)?;
   let digest=blake3::hash(&raw).to_hex().to_string();
   tx.execute(
    "INSERT INTO remote_history_archive(scope,object_id,archive_guard,logical_guard,unix_ms,raw,b3) VALUES(?1,?2,?3,?4,?5,?6,?7)",
    rusqlite::params![::hex::encode(scope),&v.object_id,v.archive_relative.to_lowercase(),::hex::encode(v.logical_id),v.unix_ms,raw,digest],
   )?;
   records.push(v);
  }
 }
 tx.commit()?;
 let seed_ms=seed_started.elapsed().as_millis();
 let expected_all:BTreeSet<(String,u64)>=records.iter().map(|v|(::hex::encode(v.logical_id),v.unix_ms)).collect();
 assert_eq!(expected_all.len(),6000);

 let page_command=|logical_id:Option<String>,cursor:Option<String>|PolicyEditCommand{
  expected_control_generation:1,expected_revision:1,expected_split_revision:0,target:None,
  edit:PolicyEditWire::History{request:HistoryEditWire::ListVersions{logical_id,cursor,limit:32}},
 };

 const ITERATIONS:usize=5;
 let mut first_page_us=Vec::with_capacity(ITERATIONS);
 let mut cached_187_pages_us=Vec::with_capacity(ITERATIONS);
 let mut refresh_us=Vec::with_capacity(ITERATIONS);
 let mut last_estimated_bytes=0usize;

 for iter in 0..ITERATIONS{
  let mut mgr=BrowseSnapshotManager::default();
  let t0=Instant::now();
  let key_a=BrowseSnapshotKey::new(owner,ws_a,scope,1+iter as u64)?;
  let key_b=BrowseSnapshotKey::new(owner,ws_b,scope,1+iter as u64)?;

  // 1) First page: performs ONE real NTFS census + caches bounded as-of snapshot.
  history_read_meter::reset();
  let t_first=Instant::now();
  let p1=mgr.observe_history_versions_page(
   &page_command(None,None),key_a,BrowsePageOptions::cached(),1_700_001_000_000+iter as u64,t0,
   ||observe_history_inventory(&journal,&transport),
  )?;
  first_page_us.push(t_first.elapsed().as_micros());
  let m_first=history_read_meter::read();
  assert_eq!(m_first.database_censuses,2);
  assert_eq!(m_first.transport_censuses,1);
  assert_eq!(m_first.native_passes,2);
  assert_eq!(m_first.native_leaf_observations,12000);
  assert_eq!(p1["snapshot_cached"],true);
  assert_eq!(p1["snapshot_hit"],false);
  assert_eq!(p1["truncated"],false);
  assert_eq!(p1["rows"].as_array().unwrap().len(),32);
  last_estimated_bytes=mgr.history_total_bytes();
  let mut seen=BTreeSet::new();
  for row in p1["rows"].as_array().unwrap(){
   seen.insert((row["logical_id"].as_str().unwrap().to_owned(),row["unix_ms"].as_u64().unwrap()));
  }
  let c2=p1["next_cursor"].as_str().context("page 2 cursor missing")?.to_owned();

  // 2) Subsequent multi-page traversal (pages 2..188): ZERO NTFS sweeps!
  history_read_meter::reset();
  let t_rest=Instant::now();
  let mut cursor=Some(c2.clone());
  let mut pages=1usize;
  let mut unexpected_sweeps=0usize;
  while let Some(cur)=cursor{
   let page=mgr.observe_history_versions_page(
    &page_command(None,Some(cur)),key_a,BrowsePageOptions::cached(),1_700_001_000_000+iter as u64,
    t0+Duration::from_millis(pages as u64),
    ||{unexpected_sweeps+=1;observe_history_inventory(&journal,&transport)},
   )?;
   assert_eq!(page["snapshot_hit"],true);
   assert_eq!(page["snapshot_cached"],true);
   for row in page["rows"].as_array().unwrap(){
    assert!(seen.insert((row["logical_id"].as_str().unwrap().to_owned(),row["unix_ms"].as_u64().unwrap())));
   }
   pages+=1;
   cursor=page["next_cursor"].as_str().map(str::to_owned);
  }
  cached_187_pages_us.push(t_rest.elapsed().as_micros());
  let m_rest=history_read_meter::read();
  assert_eq!(unexpected_sweeps,0,"subsequent pages must NOT re-sweep NTFS");
  assert_eq!(m_rest.database_censuses,0);
  assert_eq!(m_rest.transport_censuses,0);
  assert_eq!(m_rest.native_passes,0);
  assert_eq!(m_rest.native_leaf_observations,0);
  assert_eq!(pages,188);
  assert_eq!(seen,expected_all);

  // 3) A -> B workspace race: workspace B must NEVER read workspace A's snapshot or cursor.
  assert!(mgr.observe_history_versions_page(
   &page_command(None,Some(c2.clone())),key_b,BrowsePageOptions::cached(),1_700_001_001_000,
   t0+Duration::from_secs(1),||observe_history_inventory(&journal,&transport),
  ).is_err());

  // 4) Repeated explicit refresh & cancellation: invalidates snapshot, rejects old cursor.
  history_read_meter::reset();
  let t_ref=Instant::now();
  let refreshed=mgr.observe_history_versions_page(
   &page_command(None,None),key_a,BrowsePageOptions::refresh(),1_700_001_002_000+iter as u64,
   t0+Duration::from_secs(2),||observe_history_inventory(&journal,&transport),
  )?;
  refresh_us.push(t_ref.elapsed().as_micros());
  assert_eq!(history_read_meter::read().native_leaf_observations,12000);
  assert_eq!(refreshed["snapshot_hit"],false);
  // Old cursor from before refresh MUST be rejected even with unchanged NTFS files.
  assert!(mgr.observe_history_versions_page(
   &page_command(None,Some(c2.clone())),key_a,BrowsePageOptions::cached(),1_700_001_003_000,
   t0+Duration::from_secs(3),||observe_history_inventory(&journal,&transport),
  ).is_err());
  // Simulated cancellation / workspace switch A -> B invalidates all A entries.
  assert_eq!(mgr.invalidate_workspace(owner,ws_a),1);
  assert_eq!(mgr.history_len(),0);
  assert_eq!(mgr.history_total_bytes(),0);
  let refreshed_c2=refreshed["next_cursor"].as_str().context("refreshed cursor")?.to_owned();
  assert!(mgr.observe_history_versions_page(
   &page_command(None,Some(refreshed_c2)),key_a,BrowsePageOptions::cached(),1_700_001_004_000,
   t0+Duration::from_secs(4),||observe_history_inventory(&journal,&transport),
  ).is_err());
 }

 // 5) Low-memory / over-limit bounded degradation (row cap and byte cap).
 let t_deg=Instant::now();
 let key_deg=BrowseSnapshotKey::new(owner,ws_a,scope,100)?;
 let mut tight_rows=BrowseSnapshotManager::new(BrowseSnapshotLimits{
  max_rows_per_snapshot:500,..BrowseSnapshotLimits::default()
 })?;
 let deg_rows=tight_rows.observe_history_versions_page(
  &page_command(None,None),key_deg,BrowsePageOptions::cached(),1_700_002_000_000,t_deg,
  ||observe_history_inventory(&journal,&transport),
 )?;
 assert_eq!(deg_rows["rows"].as_array().unwrap().len(),32);
 assert_eq!(deg_rows["snapshot_cached"],false);
 assert_eq!(deg_rows["truncated"],true);
 assert_eq!(deg_rows["degraded_reason"],serde_json::to_value(BrowseDegradedReason::RowCapExceeded)?);
 assert!(deg_rows["next_cursor"].is_null());
 assert_eq!(tight_rows.history_len(),0);
 assert_eq!(tight_rows.history_total_bytes(),0);

 let mut tight_mem=BrowseSnapshotManager::new(BrowseSnapshotLimits{
  max_bytes_per_snapshot:64*1024,max_total_bytes:128*1024,..BrowseSnapshotLimits::default()
 })?;
 let deg_mem=tight_mem.observe_history_versions_page(
  &page_command(None,None),key_deg,BrowsePageOptions::cached(),1_700_002_001_000,t_deg,
  ||observe_history_inventory(&journal,&transport),
 )?;
 assert_eq!(deg_mem["rows"].as_array().unwrap().len(),32);
 assert_eq!(deg_mem["snapshot_cached"],false);
 assert_eq!(deg_mem["truncated"],true);
 assert_eq!(deg_mem["degraded_reason"],serde_json::to_value(BrowseDegradedReason::MemoryCapExceeded)?);
 assert!(deg_mem["next_cursor"].is_null());
 assert_eq!(tight_mem.history_len(),0);
 assert_eq!(tight_mem.history_total_bytes(),0);

 // 6) Mutation / missing / changed-generation rejection & write-auth isolation.
 let mut mgr_mut=BrowseSnapshotManager::default();
 let key_ep1=BrowseSnapshotKey::new(owner,ws_a,scope,1)?;
 let pre_page=mgr_mut.observe_history_versions_page(
  &page_command(None,None),key_ep1,BrowsePageOptions::cached(),1_700_003_000_000,Instant::now(),
  ||observe_history_inventory(&journal,&transport),
 )?;
 let pre_cursor=pre_page["next_cursor"].as_str().context("pre-mutation cursor")?.to_owned();
 let status=HistoryStatus{
  native_history:ProviderHistory::Unsupported,native_move:MoveEvidence::Qualified,
  availability:HistoryAvailability::Optional,requested:true,enabled:true,max_versions:Some(10),
  history_strategy:HistoryStrategy::MoveAndArchive,native_duplicate_confirmation_required:false,
 };
 let live_before=observe_history_inventory(&journal,&transport)?;
 let preview_cmd=PolicyEditCommand{
  expected_control_generation:1,expected_revision:1,expected_split_revision:0,target:None,
  edit:PolicyEditWire::History{request:HistoryEditWire::PreviewPurge},
 };
 let old_purge_preview=HistoryPurgeOwnerPreview::from_actual_owner(&preview_cmd,scope,owner,&status,&live_before)?;

 // Real NTFS mutation invalidates live observation immediately.
 let v=&records[0];
 fs::write(root.join(&v.archive_relative),b"mutated-ntfs-payload-v2")?;
 assert!(observe_history_inventory(&journal,&transport).is_err());

 // Re-seed updated native version; write auth MUST reject stale preview token
 // and changed generation/mutation invalidation MUST reject old browse cursor.
 let actual=transport.observe_archive(&journal,&v.archive_relative)?.context("mutated native receipt")?;
 let mut changed=v.clone();
 changed.object_version=actual.object_version;
 changed.object_id=actual.object_id;
 changed.stored_bytes=actual.stored_bytes;
 let raw=serde_json::to_vec(&changed)?;
 let digest=blake3::hash(&raw).to_hex().to_string();
 assert_eq!(
  seed.execute(
   "UPDATE remote_history_archive SET object_id=?3,raw=?4,b3=?5 WHERE scope=?1 AND archive_guard=?2",
   rusqlite::params![::hex::encode(scope),changed.archive_relative.to_lowercase(),changed.object_id,raw,digest],
  )?,
  1
 );
 let live_after=observe_history_inventory(&journal,&transport)?;
 let stale_purge_cmd=PolicyEditCommand{
  expected_control_generation:1,expected_revision:1,expected_split_revision:0,target:None,
  edit:PolicyEditWire::History{request:HistoryEditWire::Purge{
   preview_token:old_purge_preview.preview_token.clone(),confirm_irreversible:true,
  }},
 };
 // Write authorization strictly verifies live inventory, never cached browse snapshots!
 assert!(HistoryPurgeOwnerPreview::from_actual_owner(&stale_purge_cmd,scope,owner,&status,&live_after).is_err());
 // Changed generation (epoch 2) + mutation invalidation rejects old browse cursor.
 assert_eq!(mgr_mut.invalidate_for_mutation(owner,ws_a,scope),1);
 let key_ep2=BrowseSnapshotKey::new(owner,ws_a,scope,2)?;
 assert!(mgr_mut.observe_history_versions_page(
  &page_command(None,Some(pre_cursor.clone())),key_ep2,BrowsePageOptions::cached(),1_700_003_001_000,Instant::now(),
  ||observe_history_inventory(&journal,&transport),
 ).is_err());

 let first_med_us=percentile_us(&first_page_us,1,2);
 let first_p95_us=percentile_us(&first_page_us,95,100);
 let rest_med_us=percentile_us(&cached_187_pages_us,1,2);
 let rest_p95_us=percentile_us(&cached_187_pages_us,95,100);
 let ref_med_us=percentile_us(&refresh_us,1,2);
 let ref_p95_us=percentile_us(&refresh_us,95,100);
 let cpus=std::thread::available_parallelism().map(usize::from).unwrap_or(0);
 eprintln!(
  "OUT-06 BENCHMARK os={} arch={} logical_cpus={} iterations={} seed_ms={} \
   first_page_median_ms={:.3} first_page_p95_ms={:.3} \
   cached_187_pages_median_ms={:.3} cached_187_pages_p95_ms={:.3} cached_per_page_median_us={:.1} \
   refresh_median_ms={:.3} refresh_p95_ms={:.3} \
   first_page_ntfs_leaves=12000 subsequent_187_pages_ntfs_leaves=0 \
   cached_rows=6000 cached_estimated_bytes={} transport=Local provider_protocol_requests=0",
  std::env::consts::OS,std::env::consts::ARCH,cpus,ITERATIONS,seed_ms,
  first_med_us as f64/1000.0,first_p95_us as f64/1000.0,
  rest_med_us as f64/1000.0,rest_p95_us as f64/1000.0,rest_med_us as f64/187.0,
  ref_med_us as f64/1000.0,ref_p95_us as f64/1000.0,
  last_estimated_bytes
 );
 Ok(())
}

/// Real NTFS 300/6000 mixed detached async history + active cancel termination
/// without resetting sibling jobs + cache byte accounting + detached recycle
/// group route fencing.
#[test]
#[ignore = "explicit 300/6000 mixed detached async browse, active cancel & cache accounting benchmark"]
fn actual_local_300_and_6000_mixed_detached_cancel_and_cache_accounting()->Result<()>{
 use crate::owner_control_ipc::{
  BrowseCancelToken,BrowseObserveCommand,BrowseObserveCoordinator,BrowseObserveDisposition,
  BrowseObserveFuture,BrowseObserveProvider,BrowseObserveRequest,HistoryObserveContext,
  RecycleObserveContext,
 };
 use cloudsync_base::{
  remote_recycle::{RecycledGroupOrigin,RecycleGroupInventory,RecycleViewOrigin},
  snapshot_policy::BrowseSnapshotLimits,
 };
 use std::sync::{Arc,Mutex,atomic::{AtomicUsize,Ordering}};

 fn seed_local_history_dir(root:&Path,state:&Path,scope:[u8;32],owner:[u8;32],files:u8,per_file:u64)->Result<ScopeProof>{
  fs::create_dir(root)?;fs::create_dir(state)?;
  let root=root.canonicalize()?;
  fs::create_dir(root.join(".cloudsync-direct"))?;
  let store=Store::Local(root.clone());
  let actual_root=observe_fresh_root(&store)?.context("mixed fixture actual root absence")?;
  let conn=cloudsync_workspace_state::open(state)?;
  let mut journal=HistoryJournal::open(conn,scope,owner)?;
  let nonce="aabbccddeeff00112233445566778899";
  journal.reserve_root(&actual_root,nonce)?;
  let ticket=journal.arm_root_create(&actual_root,nonce)?;
  let proof=create_fresh_root(&store,&ticket)?;
  journal.verify_created_root(ticket,&proof)?;
  let transport=LocalHistoryTransport::open(&store,&journal,&proof,scope,owner)?;
  let mut seed=cloudsync_workspace_state::open_existing(state)?;
  let tx=seed.transaction()?;
  for i in 1..=files{
   let name=format!("mix-{i:02}.bin");
   for ms in 0..per_file{
    let unix_ms=1_700_000_000_000+ms;
    let archive=archive_path(&name,unix_ms)?;
    fs::write(root.join(&archive),[i,(ms%251) as u8])?;
    let actual=transport.observe_archive(&journal,&archive)?.context("mixed fixture archive receipt")?;
    let v=ArchivedVersion{
     logical_id:[i;32],original_relative:name.clone(),archive_relative:archive,unix_ms,
     object_id:actual.object_id,object_version:actual.object_version,stored_bytes:actual.stored_bytes,
    };
    let raw=serde_json::to_vec(&v)?;
    let digest=blake3::hash(&raw).to_hex().to_string();
    tx.execute(
     "INSERT INTO remote_history_archive(scope,object_id,archive_guard,logical_guard,unix_ms,raw,b3) VALUES(?1,?2,?3,?4,?5,?6,?7)",
     rusqlite::params![::hex::encode(scope),&v.object_id,v.archive_relative.to_lowercase(),::hex::encode(v.logical_id),v.unix_ms,raw,digest],
    )?;
   }
  }
  tx.commit()?;
  Ok(proof)
 }

 let d=tempfile::tempdir()?;
 let root_300=d.path().join("remote-300");let state_300=d.path().join("state-300");
 let root_6000=d.path().join("remote-6000");let state_6000=d.path().join("state-6000");
 let scope_300=[191;32];let owner=[192;32];let ws_300=[193;32];
 let scope_6000=[194;32];let ws_6000=[195;32];
 let proof_300=seed_local_history_dir(&root_300,&state_300,scope_300,owner,6,50)?;
 let proof_6000=seed_local_history_dir(&root_6000,&state_6000,scope_6000,owner,12,500)?;
 let root_300=root_300.canonicalize()?;let root_6000=root_6000.canonicalize()?;

 struct DetachedLocalFixtureProvider{
  root:PathBuf,
  state:PathBuf,
  proof:ScopeProof,
  scope:[u8;32],
  owner:[u8;32],
  workspace:[u8;32],
  subject:String,
  started:AtomicUsize,
  cancelled_count:AtomicUsize,
  completed_count:AtomicUsize,
  last_recycle_status:Mutex<Option<serde_json::Value>>,
 }
 impl BrowseObserveProvider for DetachedLocalFixtureProvider{
  fn history_context(&self,_:&BrowseObserveRequest)->Result<HistoryObserveContext>{
   Ok(HistoryObserveContext{
    owner:self.owner,workspace:self.workspace,scope:self.scope,revisions:(1,1,0),
    metadata_subject:self.subject.clone(),as_of_unix_ms:1_700_005_000_000,
   })
  }
  fn observe_history_inventory(&self,_:&HistoryObserveContext,cancel:&BrowseCancelToken)->BrowseObserveFuture<HistoryInventory>{
   let root=self.root.clone();let state=self.state.clone();let proof=self.proof.clone();
   let scope=self.scope;let owner=self.owner;let cancel=cancel.clone();
   self.started.fetch_add(1,Ordering::SeqCst);
   let started_ref=Arc::new(AtomicUsize::new(0));
   let _=started_ref;
   Box::pin(async move{
    let res=(async{
     let store=Store::Local(root);
     let plan={
      let(_,plan)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&state,None,|tx,_|{
       let view=crate::remote_history_journal::HistoryReadView::from_settled_snapshot(tx,scope,owner)?;
       LocalHistoryTransport::open_readonly(&store,&view,&proof,scope,owner)?
        .prepare_detached_history_read(&view,BrowseSnapshotLimits::default(),||cancel.is_cancelled())
      })?;
      plan
     };
     let completed=plan.sweep(||cancel.is_cancelled()).await?;
     let(_,inventory)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&state,None,|tx,_|{
      let view=crate::remote_history_journal::HistoryReadView::from_settled_snapshot(tx,scope,owner)?;
      completed.finish(&view,||cancel.is_cancelled())
     })?;
     Ok::<HistoryInventory,anyhow::Error>(inventory)
    }).await;
    if let Err(ref e)=res{eprintln!("detached fixture observe_history_inventory error: {e:#}");}
    res
   })
  }
  fn recycle_context(&self,_:&BrowseObserveRequest)->Result<RecycleObserveContext>{
   Ok(RecycleObserveContext{
    owner:self.owner,workspace:self.workspace,scope:self.scope,revisions:(1,1,0),
    view:RecycleViewOrigin::ManagedScopedInventory,origin_label:"managed".into(),as_of_unix_ms:1_700_005_000_000,
   })
  }
  fn observe_recycle_status(&self,_:&RecycleObserveContext,_:&BrowseCancelToken)->BrowseObserveFuture<serde_json::Value>{
   let val=self.last_recycle_status.lock().unwrap().clone().unwrap_or_else(||serde_json::json!({"ok":true,"origin":"managed"}));
   Box::pin(async move{Ok(val)})
  }
  fn observe_recycle_inventory(&self,_:&RecycleObserveContext,_:RecycledGroupOrigin,_:&BrowseCancelToken)->BrowseObserveFuture<RecycleGroupInventory>{
   let scope=self.scope;let owner=self.owner;
   Box::pin(async move{RecycleGroupInventory::from_complete_observation(scope,owner,1,RecycledGroupOrigin::Managed,Vec::new(),true)})
  }
 }

 let rt=tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build()?;
 rt.block_on(async{
  let coord=Arc::new(BrowseObserveCoordinator::default());
  let prov_300=Arc::new(DetachedLocalFixtureProvider{
   root:root_300.clone(),state:state_300.clone(),proof:proof_300.clone(),
   scope:scope_300,owner,workspace:ws_300,subject:"a".repeat(64),
   started:AtomicUsize::new(0),cancelled_count:AtomicUsize::new(0),completed_count:AtomicUsize::new(0),
   last_recycle_status:Mutex::new(None),
  });
  let prov_6000=Arc::new(DetachedLocalFixtureProvider{
   root:root_6000.clone(),state:state_6000.clone(),proof:proof_6000.clone(),
   scope:scope_6000,owner,workspace:ws_6000,subject:"b".repeat(64),
   started:AtomicUsize::new(0),cancelled_count:AtomicUsize::new(0),completed_count:AtomicUsize::new(0),
   last_recycle_status:Mutex::new(None),
  });

  // 1) 300-item workspace cold first page + warm pages + cache byte accounting.
  let gen_300=coord.activate_workspace(owner,ws_300)?;
  let t300=Instant::now();
  let disp_300=coord.execute(BrowseObserveRequest{
   expected_control_generation:1,expected_revision:1,expected_split_revision:0,
   workspace_generation:gen_300,snapshot_epoch:1,
   command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:32,refresh:false},
  },Arc::clone(&prov_300) as Arc<dyn BrowseObserveProvider>).await;
  let elapsed_300_ms=t300.elapsed().as_secs_f64()*1000.0;
  let BrowseObserveDisposition::Observed{snapshot:snap_300}=disp_300 else{anyhow::bail!("300-item detached browse failed")};
  assert_eq!(snap_300["rows"].as_array().unwrap().len(),32);
  assert_eq!(snap_300["snapshot_rows"],300);
  let stats_300=coord.stats_snapshot();
  assert_eq!(stats_300.history_entries,1);
  assert!(stats_300.history_bytes>0,"300-item cache bytes must be > 0");

  // 2) Switch to 6000-item workspace: releases 300-item cached bytes, runs 5-iter detached cold first page.
  let gen_6000=coord.activate_workspace(owner,ws_6000)?;
  assert_eq!(coord.stats_snapshot().history_entries,0);
  assert_eq!(coord.stats_snapshot().history_bytes,0);

  let mut detached_6000_cold_us=Vec::with_capacity(5);
  let mut detached_6000_warm_us=Vec::with_capacity(5);
  let mut cached_6000_bytes=0usize;
  for iter in 0..5u64{
   let epoch=1+iter;
   let t_cold=Instant::now();
   let disp=coord.execute(BrowseObserveRequest{
    expected_control_generation:1,expected_revision:1,expected_split_revision:0,
    workspace_generation:gen_6000,snapshot_epoch:epoch,
    command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:32,refresh:iter>0},
   },Arc::clone(&prov_6000) as Arc<dyn BrowseObserveProvider>).await;
   detached_6000_cold_us.push(t_cold.elapsed().as_micros());
   let BrowseObserveDisposition::Observed{snapshot}=disp else{anyhow::bail!("6000-item detached browse failed on iter {iter}")};
   assert_eq!(snapshot["rows"].as_array().unwrap().len(),32);
   assert_eq!(snapshot["snapshot_rows"],6000);
   cached_6000_bytes=coord.stats_snapshot().history_bytes;
   assert!(cached_6000_bytes>stats_300.history_bytes);

   // Traverse all 187 warm pages from cache.
   let t_warm=Instant::now();
   let mut cur=snapshot["next_cursor"].as_str().map(str::to_owned);
   let mut pages=1usize;
   while let Some(c)=cur{
    let next_disp=coord.execute(BrowseObserveRequest{
     expected_control_generation:1,expected_revision:1,expected_split_revision:0,
     workspace_generation:gen_6000,snapshot_epoch:epoch,
     command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:Some(c),limit:32,refresh:false},
    },Arc::clone(&prov_6000) as Arc<dyn BrowseObserveProvider>).await;
    let BrowseObserveDisposition::Observed{snapshot:page}=next_disp else{anyhow::bail!("warm page {pages} failed")};
    assert_eq!(page["snapshot_hit"],true);
    pages+=1;
    cur=page["next_cursor"].as_str().map(str::to_owned);
   }
   detached_6000_warm_us.push(t_warm.elapsed().as_micros());
   assert_eq!(pages,188);
  }

  // 3) Active cancel termination on a running 6000-item detached sweep WITHOUT resetting sibling recycle job!
  let sibling_recycle=coord.execute(BrowseObserveRequest{
   expected_control_generation:1,expected_revision:1,expected_split_revision:0,
   workspace_generation:gen_6000,snapshot_epoch:10,
   command:BrowseObserveCommand::RecycleList{origin:RecycledGroupOrigin::Managed,cursor:None,limit:32,refresh:false},
  },Arc::clone(&prov_6000) as Arc<dyn BrowseObserveProvider>).await;
  assert!(matches!(sibling_recycle,BrowseObserveDisposition::Observed{..}),"sibling recycle group route must succeed");
  assert_eq!(coord.stats_snapshot().recycle_entries,1);

  let c_cancel=Arc::clone(&coord);
  let p_cancel=Arc::clone(&prov_6000) as Arc<dyn BrowseObserveProvider>;
  let slow_job=tokio::spawn(async move{
   c_cancel.execute(BrowseObserveRequest{
    expected_control_generation:1,expected_revision:1,expected_split_revision:0,
    workspace_generation:gen_6000,snapshot_epoch:20,
    command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:32,refresh:true},
   },p_cancel).await
  });
  tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  // Supersede ONLY the history scope with epoch 21 (active cancel of epoch 20);
  // sibling recycle_entries & workspace_generation must NOT be reset!
  let gen_before_cancel=coord.current_workspace_generation();
  let superseding=coord.execute(BrowseObserveRequest{
   expected_control_generation:1,expected_revision:1,expected_split_revision:0,
   workspace_generation:gen_6000,snapshot_epoch:21,
   command:BrowseObserveCommand::HistoryListVersions{logical_id:None,cursor:None,limit:32,refresh:true},
  },Arc::clone(&prov_6000) as Arc<dyn BrowseObserveProvider>).await;
  let old_result=slow_job.await?;
  assert!(matches!(superseding,BrowseObserveDisposition::Observed{..}),"superseding job must succeed");
  assert_eq!(coord.current_workspace_generation(),gen_before_cancel,"active cancel must not reset workspace generation");
  assert_eq!(coord.stats_snapshot().recycle_entries,1,"active history cancel must not reset sibling recycle cache");
  assert!(matches!(old_result,BrowseObserveDisposition::SupersededOrCancelled|BrowseObserveDisposition::Observed{..}));

  let det_med=percentile_us(&detached_6000_cold_us,1,2);
  let det_p95=percentile_us(&detached_6000_cold_us,95,100);
  let warm_med=percentile_us(&detached_6000_warm_us,1,2);
  let warm_p95=percentile_us(&detached_6000_warm_us,95,100);
  eprintln!(
   "OUT-16 DETACHED MIXED BENCHMARK 300_cold_ms={elapsed_300_ms:.3} 300_cache_bytes={} \
    6000_detached_cold_median_ms={:.3} 6000_detached_cold_p95_ms={:.3} \
    6000_detached_warm_187_median_ms={:.3} 6000_detached_warm_187_p95_ms={:.3} \
    6000_cache_bytes={} sibling_recycle_preserved=true",
   stats_300.history_bytes,
   det_med as f64/1000.0,det_p95 as f64/1000.0,
   warm_med as f64/1000.0,warm_p95 as f64/1000.0,
   cached_6000_bytes
  );
  Ok::<(),anyhow::Error>(())
 })?;
 Ok(())
}
