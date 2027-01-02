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
