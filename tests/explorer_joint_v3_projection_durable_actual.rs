#![cfg(windows)]
// New targeted affected-path regression. Never silently skip an absent actual
// CF/Explorer fixture or reuse a user root. No existing P2/P4 suite replay.
use anyhow::{ensure,Context,Result};
use cloudsync::{cloud,immutable_pack::Format,local_managed_repository::{
    managed_packed_data_put_folder_batch,managed_streaming_v4_init,managed_streaming_v4_put_first,managed_streaming_v4_sync_next},
    explorer_joint_v3_publisher::{JointV3RootOwner,JointV3ConfiguredPolicy,create_private_dir,
        observe_joint_v3_registration,read_joint_v3_custom_states_strict}};
use std::{fs,path::Path};
use rusqlite::{Connection,OpenFlags};
fn ids(root:&Path,path:&Path)->Result<Vec<i32>>{
    Ok(read_joint_v3_custom_states_strict(root,path)?.iter().map(|x|x.id).collect())
}
fn check_history(state:&Path,packed:&[u8],first:&[u8],second:&[u8],item:&str)->Result<()>{
    let db_path=state.join("joint-v3-owner.db");
    let cold=||->Result<()>{for suffix in ["-wal","-shm","-journal"]{
        ensure!(!std::path::PathBuf::from(format!("{}{suffix}",db_path.display())).try_exists()?,"owner database not cold");
    }Ok(())};
    // Stopped WAL-format database: normal SQLite READ_ONLY can create sidecars.
    // Keep a no-write/no-delete held ordinary DB and use a true immutable URI.
    use std::{io::{Read,Seek,SeekFrom},os::windows::{fs::OpenOptionsExt,io::AsRawHandle}};
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION,GetFileInformationByHandle};
    let id=|f:&fs::File|->Result<(u32,u64)>{
        let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandle(f.as_raw_handle() as _,&mut info)}!=0&&info.dwFileAttributes&0x400==0
            &&info.nNumberOfLinks==1,"owned journal DB identity qualification");
        Ok((info.dwVolumeSerialNumber,(u64::from(info.nFileIndexHigh)<<32)|u64::from(info.nFileIndexLow)))
    };
    cold()?;
    let mut held=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(&db_path)?;
    let physical=id(&held)?;let n=held.metadata()?.len();ensure!((16..=1024*1024).contains(&n),"owned journal DB extent");
    let mut before=Vec::new();(&mut held).take(n+1).read_to_end(&mut before)?;
    ensure!(before.len() as u64==n&&before.starts_with(b"SQLite format 3\0"),"owned journal DB header");
    let lexical=db_path.to_str().context("owned DB nonunicode")?.strip_prefix(r"\\?\").context("owned DB canonical spelling")?.replace('\\',"/");
    ensure!(lexical.is_ascii()&&!lexical.bytes().any(|x|b"?#%".contains(&x)),"owned DB URI syntax");
    let db=Connection::open_with_flags(format!("file:///{lexical}?mode=ro&immutable=1"),OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_URI)?;
    let mut q=db.prepare("SELECT token,plan,receipt,created_id FROM joint_v3_projection_update_v1 ORDER BY token")?;
    let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<String>>(3)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(rows.len()==3,"unexpected projection journal rows");
    let mut seen=(false,false,false);
    for(token,raw,receipt,created)in rows{
        ensure!(raw.len()<=32768&&receipt.as_ref().is_some_and(|v|v.len()==128),"projection receipt missing");
        let p:serde_json::Value=serde_json::from_slice(&raw)?;
        let dir=state.join("projection-update-history.v1").join(&token);
        let a=fs::read(dir.join("old.bin"))?;let b=fs::read(dir.join("new.bin"))?;
        for (data,key) in [(&a,"old"),(&b,"new")]{
            ensure!(p[key]["bytes"].as_u64()==Some(data.len() as u64)
                &&p[key]["digest"].as_str()==Some(blake3::hash(data).to_hex().as_str()),"retained payload digest");
        }
        if p["relative"]=="Docs/a.bin"{
            ensure!(p["fresh"]==true&&a.is_empty()&&b==packed&&created.is_some()&&!seen.0,"nested fresh journal");seen.0=true;
        }else if p["relative"]=="transition.bin"&&p["fresh"]==true{
            ensure!(a.is_empty()&&b==first&&created.as_deref()==Some(item)&&!seen.1,"first fresh journal");seen.1=true;
        }else if p["relative"]=="transition.bin"&&p["fresh"]==false{
            ensure!(a==first&&b==second&&created.is_none()&&p["item_id"]==item&&!seen.2,"same-FID journal");seen.2=true;
        }else{anyhow::bail!("unexpected journal path or route")}
    }
    ensure!(seen==(true,true,true),"journal scope incomplete");
    drop(q);drop(db);cold()?;
    held.seek(SeekFrom::Start(0))?;let mut after=Vec::new();(&mut held).take(n+1).read_to_end(&mut after)?;
    let named=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(&db_path)?;
    ensure!(after==before&&id(&held)?==physical&&id(&named)?==physical&&fs::read(&db_path)?==before,
        "immutable read-only journal verification changed DB or identity");
    Ok(())
}
#[test]
#[ignore = "requires explicitly authorized owned actual CF/Explorer fixture"]
fn joint_v3_durable_projection_nested_fresh_same_fid_and_occupied_hold()->Result<()>{
    ensure!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref()==Ok("1")
        &&std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref()==Ok("1"),"explicit actual CF/Explorer test required");
    let exe=std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").context("exact installed resource executable required")?;
    ensure!(Path::new(&exe).is_absolute()&&Path::new(&exe).is_file(),"exact resource executable missing");
    // No generic sync_root_tempdir fallback: this actual test may only
    // allocate inside the explicit controller-owned private empty parent.
    use std::os::windows::fs::MetadataExt;
    let supplied=std::path::PathBuf::from(std::env::var_os("CLOUDSYNC_V3_PROJECTION_FIXTURE_PARENT")
        .context("explicit owned projection fixture parent required")?);
    ensure!(supplied.is_absolute()&&!supplied.components().any(|c|matches!(c,std::path::Component::ParentDir)),
        "fixture parent must be absolute without traversal");
    for p in supplied.ancestors().filter(|p|!p.as_os_str().is_empty()){
        let m=fs::symlink_metadata(p)?;
        ensure!(m.is_dir()&&m.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,
            "fixture parent ancestry must be ordinary resident");
    }
    let parent=supplied.canonicalize()?;
    ensure!(std::env::temp_dir().canonicalize()?==parent
        &&!parent.components().any(|c|["appdata","program files","program files (x86)"].iter()
            .any(|name|c.as_os_str().to_string_lossy().eq_ignore_ascii_case(name)))
        &&fs::read_dir(&parent)?.next().is_none(),"fixture parent must equal empty approved TEMP outside system app paths");
    let mut temp=tempfile::Builder::new().prefix("v3-prj-").tempdir_in(&parent)?;
    temp.disable_cleanup(true);
    let outer=temp.path().canonicalize()?;
    ensure!(outer.parent()==Some(parent.as_path()),"fixture escaped explicit private parent");
    // TempDir inherits ACLs; packed repository creation requires its own protected parent.
    let base=outer.join("private");create_private_dir(&base)?;
    let base=base.canonicalize()?;
    ensure!(base.parent()==Some(outer.as_path()),"private fixture escaped its owned TempDir");
    let projection=base.join("display");let owner_state=base.join("owner");let ws=base.join("source");
    let packed_state=base.join("pack-state");let v4_state=base.join("split-state");
    for p in [&projection,&owner_state,&ws,&packed_state,&v4_state]{create_private_dir(p)?;}
    let docs=ws.join("Docs");create_private_dir(&docs)?;
    let packed=vec![7u8;8192];fs::write(docs.join("a.bin"),&packed)?;fs::write(docs.join("b.bin"),vec![9u8;8192])?;
    let master="synthetic-projection-owned-fixture";
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER",master);
    managed_packed_data_put_folder_batch(&packed_state,&ws,&base.join("pack-repo"),"Docs".into(),vec!["a.bin".into(),"b.bin".into()],
        8*1024*1024,Format::Gzip,true,true)?;
    println!("OWNED_PROJECTION_FIXTURE root={} state={}",projection.display(),owner_state.display());
    let mut owner=JointV3RootOwner::register_fresh_root(&owner_state,&projection)?;
    println!("OWNED_PROJECTION_REGISTERED generation={}",owner.registration_generation_hex());
    owner.connect_cf()?;
    let policy=JointV3ConfiguredPolicy::included_plain();
    ensure!(!projection.join("Docs").exists(),"fresh fixture nested parent occupied");
    let pack=owner.publish_folder_packed_state(&packed_state,&ws,"Docs/a.bin",master,&policy,None)?;
    ensure!(pack.id5_published&&!pack.id7_published&&ids(&projection,&projection.join("Docs/a.bin"))?.contains(&5),"actual nested pack state");
    ensure!(fs::read(projection.join("Docs/a.bin"))?==packed,"nested projected bytes");
    // An independently occupied item is not an implicit prior projection.
    let blocked=projection.join("Docs/b.bin");fs::write(&blocked,b"owned independent occupant")?;
    ensure!(owner.publish_folder_packed_state(&packed_state,&ws,"Docs/b.bin",master,&policy,None).is_err(),"unacknowledged existing item admitted");
    ensure!(fs::read(&blocked)?==b"owned independent occupant","late occupied file overwritten");
    let first=vec![0x61u8;5*1024*1024+33];let second=vec![0x42u8;128*1024+19];
    let src=ws.join("transition.bin");fs::write(&src,&first)?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER",master);
    managed_streaming_v4_init(&v4_state,&ws,&base.join("split-repo"),"transition.bin","off",false,4194304,true)?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER",master);
    managed_streaming_v4_put_first(&v4_state,"transition.bin",true)?;
    let a=owner.publish_streaming_v4_state(&v4_state,&ws,"transition.bin",1,master,None,true,&policy,None)?;
    let target=projection.join("transition.bin");
    ensure!(a.id7_published&&ids(&projection,&target)?.contains(&7)&&fs::read(&target)?==first,"first actual split bytes/state");
    fs::write(&src,&second)?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER",master);
    let g2=managed_streaming_v4_sync_next(&v4_state,"transition.bin",1,true)?;
    ensure!(g2["generation"]==2,"fixture successor not committed");
    let b=owner.publish_streaming_v4_state(&v4_state,&ws,"transition.bin",2,master,None,false,&policy,None)?;
    ensure!(a.item_physical_id==b.item_physical_id&&!b.id7_published&&!ids(&projection,&target)?.contains(&7)
        &&fs::read(&target)?==second,"same-FID actual successor bytes/state");
    // No new byte mutation may occur if the exact acknowledged item was
    // independently changed, even with the same path/FID and byte extent.
    let mut changed=second.clone();changed[0]^=1;fs::write(&target,&changed)?;
    ensure!(owner.publish_streaming_v4_state(&v4_state,&ws,"transition.bin",2,master,None,false,&policy,None).is_err(),"changed projection admitted");
    ensure!(fs::read(&target)?==changed,"independent projection change overwritten");
    // Restore only this owned fixture's known bytes before retiring.
    fs::write(&target,&second)?;
    owner.disconnect_cf()?;drop(owner);
    check_history(&owner_state,&packed,&first,&second,&b.item_physical_id)?;
    let reopened=JointV3RootOwner::open_existing_root(&owner_state,&projection)?;
    let retired=reopened.retire_and_unregister()?;
    ensure!(retired.registry_absent&&retired.winrt_by_id_absent&&retired.winrt_by_folder_absent&&retired.cf_definitely_absent
        &&retired.plain_tree_verified&&observe_joint_v3_registration(&projection)?.is_none(),"actual retirement boundary");
    ensure!(fs::read(&target)?==second&&fs::read(&blocked)?==b"owned independent occupant"
        &&fs::read(projection.join("Docs/a.bin"))?==packed,"owned data preservation");
    println!("OWNED_PROJECTION_RETIRED generation={} full_data_readback=true",retired.registration_generation_hex);
    Ok(())
}

// Resume only the known synthetic fixture whose nested Pack publication already
// completed and whose V4 init never started. Never re-publish its Pack item.
fn continuation_env(name:&str)->Result<String>{Ok(std::env::var(name).with_context(||format!("explicit {name} required"))?)}
fn continuation_held_id(h:&fs::File)->Result<String>{
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION,GetFileInformationByHandle};
    let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandle(h.as_raw_handle() as _,&mut info)}!=0,"continuation file identity unavailable");
    let fid=(u64::from(info.nFileIndexHigh)<<32)|u64::from(info.nFileIndexLow);
    ensure!(info.dwVolumeSerialNumber!=0&&fid!=0,"continuation zero FileID");
    Ok(format!("{:08x}:{fid:016x}",info.dwVolumeSerialNumber))
}
fn continuation_id(path:&Path)->Result<String>{
    use std::os::windows::fs::OpenOptionsExt;
    let h=fs::OpenOptions::new().access_mode(0x80).share_mode(7).custom_flags(0x02300000).open(path)?;
    continuation_held_id(&h)
}
fn continuation_read(path:&Path,expected_id:&str,expected:&[u8])->Result<()>{
    use std::{io::Read,os::windows::fs::{OpenOptionsExt,MetadataExt}};
    let named=fs::symlink_metadata(path)?;
    ensure!(named.is_file()&&named.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0&&named.len()==expected.len() as u64,"continuation prior ordinary extent");
    let mut h=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(path)?;
    let m=h.metadata()?;
    ensure!(m.is_file()&&m.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0&&continuation_held_id(&h)?==expected_id&&m.len()==expected.len() as u64,"continuation held prior identity");
    let mut bytes=Vec::new();(&mut h).take(expected.len() as u64+1).read_to_end(&mut bytes)?;
    ensure!(bytes==expected&&continuation_held_id(&h)?==expected_id&&continuation_id(path)?==expected_id,"continuation held prior bytes/EOF");
    Ok(())
}
fn continuation_pack_checkpoint(db:&Connection,state:&Path,root_id:&str,generation:&str,item_id:&str,source_id:&str,ack:&str)->Result<()>{
    let names:Vec<String>={
        let mut q=db.prepare("SELECT name FROM main.sqlite_master WHERE type='table' ORDER BY name LIMIT 5")?;
        let rows=q.query_map([],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;rows
    };
    ensure!(names==vec!["joint_v3_item_publications".to_owned(),"joint_v3_projection_update_v1".to_owned(),"joint_v3_root_lifecycle".to_owned()],"continuation owner tables differ");
    let life:(String,String,String)=db.query_row("SELECT root_physical_id,registration_generation,state FROM joint_v3_root_lifecycle WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    ensure!(life==(root_id.to_owned(),generation.to_owned(),"Registered".to_owned()),"continuation prior registration differs");
    let item_count:i64=db.query_row("SELECT count(*) FROM joint_v3_item_publications",[],|r|r.get(0))?;
    let journal_count:i64=db.query_row("SELECT count(*) FROM joint_v3_projection_update_v1",[],|r|r.get(0))?;
    ensure!(item_count==1&&journal_count==1,"continuation prior item/journal count differs");
    let entry:(String,String,String,u64,String,String,String,String,String,String)=db.query_row(
        "SELECT item_physical_id,relative_path,layout_tag,catalog_generation,state,source_digest,catalog_digest,baseline_digest,vector_json,ack_digest FROM joint_v3_item_publications",[],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?)))?;
    let packed=vec![7u8;8192];
    ensure!(entry.0==item_id&&entry.1=="Docs/a.bin"&&entry.2=="packed_marker2"&&entry.3==1&&entry.4=="Acknowledged"
        &&entry.5==blake3::hash(&packed).to_hex().as_str()&&entry.8=="[[1,202],[5,243]]"&&entry.9==ack,"continuation prior Pack ACK differs");
    let (token,raw,seal,created,receipt):(String,Vec<u8>,String,String,String)=db.query_row(
        "SELECT token,plan,seal,created_id,receipt FROM joint_v3_projection_update_v1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
    ensure!(token.len()==32&&token.bytes().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(&x))
        &&raw.len()<=32768&&blake3::hash(&raw).to_hex().as_str()==seal&&created==item_id&&receipt.len()==128
        &&receipt.starts_with(ack)&&receipt.get(64..)==Some(blake3::hash(format!("{seal}{ack}{item_id}").as_bytes()).to_hex().as_str()),"continuation prior completed plan/receipt seal differs");
    let plan:serde_json::Value=serde_json::from_slice(&raw)?;
    ensure!(plan["token"]==token&&plan["root_id"]==root_id&&plan["registration"]==generation&&plan["relative"]=="Docs/a.bin"
        &&plan["fresh"]==true&&plan["item_id"]==""&&plan["source_id"]==source_id&&plan["prior_generation"]==0
        &&plan["next_generation"]==1&&plan["next_catalog"]==entry.6&&plan["next_baseline"]==entry.7
        &&plan["missing_parents"]==serde_json::json!(["Docs"]),"continuation prior Pack plan differs");
    let history=state.join("projection-update-history.v1");
    let dirs:Vec<_>=fs::read_dir(&history)?.collect::<std::io::Result<_>>()?;
    ensure!(dirs.len()==1&&dirs[0].file_name()==std::ffi::OsStr::new(&token),"continuation unexpected retained history");
    let stage=history.join(&token);
    for (name,data) in [("old",Vec::new()),("new",packed)]{
        let p=stage.join(format!("{name}.bin"));
        ensure!(plan[name]["bytes"].as_u64()==Some(data.len() as u64)
            &&plan[name]["digest"].as_str()==Some(blake3::hash(&data).to_hex().as_str()),"continuation retained Pack payload differs");
        continuation_read(&p,plan[name]["id"].as_str().context("continuation retained payload ID")?,&data)?;
    }
    Ok(())
}
#[test]
#[ignore = "requires specifically reviewed existing owned Pack-only synthetic checkpoint"]
fn joint_v3_continue_owned_pack_checkpoint_v4_same_fid_and_retire()->Result<()>{
    use std::{io::{Read,Seek,SeekFrom},os::windows::fs::OpenOptionsExt};
    use protocol_digest::{Digest,Sha256};
    ensure!(continuation_env("CLOUDSYNC_CFAPI_TEST")?=="1"&&continuation_env("CLOUDSYNC_EXPLORER_TEST")?=="1"
        &&continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION")?=="1","explicit exact owned continuation required");
    let base=std::path::PathBuf::from(continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION_BASE")?);
    let root=base.join("display");let state=base.join("owner");let ws=base.join("source");let v4_state=base.join("split-state");
    let generation=continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION_GENERATION")?;
    let root_id=continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION_ROOT_ID")?;
    let state_id=continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION_STATE_ID")?;
    let pack_id=continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION_PACK_ITEM_ID")?;
    let pack_source_id=continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION_PACK_SOURCE_ID")?;
    let v4_source_id=continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION_V4_SOURCE_ID")?;
    let ack=continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION_ACK")?;
    let expected_db=continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION_DB_SHA256")?;
    ensure!(base.is_absolute()&&base.canonicalize()?==base&&root.canonicalize()?==root&&state.canonicalize()?==state
        &&continuation_id(&base)?==continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION_BASE_ID")?
        &&continuation_id(&root)?==root_id&&continuation_id(&state)?==state_id
        &&fs::read_dir(&v4_state)?.next().is_none()&&!base.join("split-repo").exists(),"continuation exact prior owned scope differs");
    let (vol,fid)=cloudsync::explorer_joint_v3_publisher::parse_physical_id(&root_id)?;
    let obs=observe_joint_v3_registration(&root)?.context("continuation exact prior root not active")?;
    ensure!(obs.root_volume==vol&&obs.root_file==fid&&obs.generation.iter().map(|x|format!("{x:02x}")).collect::<String>()==generation,"continuation root observation differs");
    let pack=vec![7u8;8192];let blocked=root.join("Docs/b.bin");let target=root.join("transition.bin");
    let first=vec![0x61u8;5*1024*1024+33];let second=vec![0x42u8;128*1024+19];let src=ws.join("transition.bin");
    continuation_read(&root.join("Docs/a.bin"),&pack_id,&pack)?;
    continuation_read(&ws.join("Docs/a.bin"),&pack_source_id,&pack)?;
    continuation_read(&blocked,&continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION_OCCUPANT_ID")?,b"owned independent occupant")?;
    continuation_read(&src,&v4_source_id,&first)?;
    ensure!(!target.exists(),"continuation V4 target unexpectedly occupied");
    let db_path=state.join("joint-v3-owner.db");
    let cold=||->Result<()>{for suffix in ["-wal","-shm","-journal"]{ensure!(!std::path::PathBuf::from(format!("{}{suffix}",db_path.display())).try_exists()?,"continuation DB not stopped cold");}Ok(())};
    cold()?;let mut hold=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(&db_path)?;
    let db_id=continuation_env("CLOUDSYNC_V3_PROJECTION_CONTINUATION_DB_ID")?;
    let n=hold.metadata()?.len();ensure!((16..=1024*1024).contains(&n)&&continuation_held_id(&hold)?==db_id,"continuation DB extent/identity");
    let mut raw=Vec::new();(&mut hold).take(n+1).read_to_end(&mut raw)?;
    ensure!(raw.len() as u64==n&&raw.starts_with(b"SQLite format 3\0")&&::hex::encode(Sha256::digest(&raw))==expected_db.to_ascii_lowercase(),"continuation previous DB bytes differ");
    let lexical=db_path.to_str().context("continuation DB nonunicode")?.strip_prefix(r"\\?\").context("continuation DB canonical spelling")?.replace('\\',"/");
    ensure!(lexical.is_ascii()&&!lexical.bytes().any(|x|b"?#%".contains(&x)),"continuation DB URI");
    let db=Connection::open_with_flags(format!("file:///{lexical}?mode=ro&immutable=1"),OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_URI)?;
    continuation_pack_checkpoint(&db,&state,&root_id,&generation,&pack_id,&pack_source_id,&ack)?;drop(db);cold()?;
    hold.seek(SeekFrom::Start(0))?;let mut after=Vec::new();(&mut hold).take(n+1).read_to_end(&mut after)?;ensure!(after==raw&&continuation_held_id(&hold)?==db_id&&continuation_id(&db_path)?==db_id&&fs::read(&db_path)?==raw,"continuation immutable DB observation changed");drop(hold);
    let mut owner=JointV3RootOwner::open_existing_root(&state,&root)?;
    ensure!(owner.root_physical_id()==root_id.as_str()&&owner.registration_generation_hex()==generation&&!owner.is_cf_connected(),"continuation reopened wrong owner");
    owner.verify_live_owner()?;
    let active=Connection::open_with_flags(&db_path,OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    continuation_pack_checkpoint(&active,&state,&root_id,&generation,&pack_id,&pack_source_id,&ack)?;drop(active);
    let entries=read_joint_v3_custom_states_strict(&root,&root.join("Docs/a.bin"))?;
    ensure!(entries.len()==1&&entries[0].id==5&&entries[0].id_raw=="5"&&entries[0].icon_reference.to_ascii_lowercase().ends_with(",-243")
        &&blake3::hash(&serde_json::to_vec(&entries)?).to_hex().as_str()==ack,"continuation prior strict Pack display ACK differs");
    owner.verify_live_owner()?;owner.connect_cf()?;
    println!("OWNED_PROJECTION_CONTINUATION_BEGIN generation={generation} prior_pack_ack_verified=true root={}",root.display());
    // Each explicit API consumes its supplied master. Use only a fresh fixture-local synthetic value.
    let mut random=[0u8;32];getrandom::fill(&mut random).map_err(|e|anyhow::anyhow!("synthetic master random unavailable: {e}"))?;
    ensure!(random!=[0;32],"synthetic master random zero");let master=zeroize::Zeroizing::new(blake3::hash(&random).to_hex().to_string());
    let policy=JointV3ConfiguredPolicy::included_plain();
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER",master.as_str());
    managed_streaming_v4_init(&v4_state,&ws,&base.join("split-repo"),"transition.bin","off",false,4194304,true)?;
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER",master.as_str());
    managed_streaming_v4_put_first(&v4_state,"transition.bin",true)?;
    let a=owner.publish_streaming_v4_state(&v4_state,&ws,"transition.bin",1,master.as_str(),None,true,&policy,None)?;
    ensure!(a.id7_published&&ids(&root,&target)?.contains(&7)&&fs::read(&target)?==first,"continuation first actual split bytes/state");
    fs::write(&src,&second)?;ensure!(continuation_id(&src)?==v4_source_id,"continuation source FID changed");
    std::env::set_var("CLOUDSYNC_MANAGED_MASTER",master.as_str());
    let g2=managed_streaming_v4_sync_next(&v4_state,"transition.bin",1,true)?;ensure!(g2["generation"]==2,"continuation successor not committed");
    let b=owner.publish_streaming_v4_state(&v4_state,&ws,"transition.bin",2,master.as_str(),None,false,&policy,None)?;
    ensure!(a.item_physical_id==b.item_physical_id&&!b.id7_published&&!ids(&root,&target)?.contains(&7)&&fs::read(&target)?==second,"continuation same-FID actual successor bytes/state");
    let mut changed=second.clone();changed[0]^=1;fs::write(&target,&changed)?;
    ensure!(owner.publish_streaming_v4_state(&v4_state,&ws,"transition.bin",2,master.as_str(),None,false,&policy,None).is_err()&&fs::read(&target)?==changed,"continuation independently changed projection overwritten");
    fs::write(&target,&second)?;
    let retained=read_joint_v3_custom_states_strict(&root,&root.join("Docs/a.bin"))?;
    ensure!(blake3::hash(&serde_json::to_vec(&retained)?).to_hex().as_str()==ack&&fs::read(&blocked)?==b"owned independent occupant","continuation prior Pack/occupant changed");
    owner.disconnect_cf()?;drop(owner);
    check_history(&state,&pack,&first,&second,&b.item_physical_id)?;
    let reopened=JointV3RootOwner::open_existing_root(&state,&root)?;
    let retired=reopened.retire_and_unregister()?;
    ensure!(retired.registration_generation_hex==generation&&retired.root_physical_id==root_id
        &&retired.registry_absent&&retired.winrt_by_id_absent&&retired.winrt_by_folder_absent&&retired.cf_definitely_absent
        &&retired.plain_tree_verified&&observe_joint_v3_registration(&root)?.is_none(),"continuation retirement boundary");
    ensure!(fs::read(&target)?==second&&fs::read(&blocked)?==b"owned independent occupant"&&fs::read(root.join("Docs/a.bin"))?==pack,"continuation owned data preservation");
    println!("OWNED_PROJECTION_CONTINUATION_RETIRED generation={generation} full_data_readback=true prior_pack_not_replayed=true");
    Ok(())
}
