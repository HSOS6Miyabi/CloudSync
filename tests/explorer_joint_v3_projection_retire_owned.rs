#![cfg(windows)]
// Explicit recovery only for a reviewed synthetic registration that never
// published an item or armed a projection intent. No unregister fallback.
use anyhow::{ensure,Context,Result};
use cloudsync::explorer_joint_v3_publisher::{
    observe_joint_v3_registration,parse_physical_id,JointV3RootOwner,
};
use rusqlite::{Connection,OpenFlags};
use std::{collections::BTreeMap,fs::{self,File},io::{Read,Seek,SeekFrom},
    os::windows::{fs::{MetadataExt,OpenOptionsExt},io::AsRawHandle},path::{Path,PathBuf}};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION,GetFileInformationByHandle,FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,
    FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,
};
const FLAGS:u32=FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL;
fn env(name:&str)->Result<String>{Ok(std::env::var(name).with_context(||format!("explicit {name} required"))?)}
fn physical_handle(f:&File)->Result<String>{
    let mut x:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandle(f.as_raw_handle() as _,&mut x)}!=0,"owned recovery physical identity unavailable");
    let fid=(u64::from(x.nFileIndexHigh)<<32)|u64::from(x.nFileIndexLow);
    ensure!(x.dwVolumeSerialNumber!=0&&fid!=0,"owned recovery zero identity");
    Ok(format!("{:08x}:{fid:016x}",x.dwVolumeSerialNumber))
}
fn directory_id(path:&Path)->Result<String>{
    let h=fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FLAGS|FILE_FLAG_BACKUP_SEMANTICS).open(path)?;
    ensure!(h.metadata()?.is_dir(),"owned recovery expected directory");
    physical_handle(&h)
}
fn ordinary(path:&Path)->Result<fs::Metadata>{
    let m=fs::symlink_metadata(path)?;
    ensure!(m.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,"owned recovery nonordinary path");
    Ok(m)
}
fn snapshot(root:&Path)->Result<BTreeMap<String,(String,u64,String)>>{
    let mut map=BTreeMap::new();let mut dirs=vec![root.to_owned()];let mut count=0usize;let mut total=0u64;
    while let Some(dir)=dirs.pop(){
        ensure!(ordinary(&dir)?.is_dir(),"owned inventory directory changed");
        for e in fs::read_dir(&dir)?{
            let p=e?.path();let m=ordinary(&p)?;count+=1;ensure!(count<=128,"owned inventory bound");
            if m.is_dir(){dirs.push(p);continue}
            ensure!(m.is_file()&&m.len()<=4*1024*1024,"owned inventory file bound");
            let mut f=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FLAGS).open(&p)?;
            let id=physical_handle(&f)?;let mut bytes=Vec::new();(&mut f).take(m.len()+1).read_to_end(&mut bytes)?;
            ensure!(bytes.len() as u64==m.len()&&physical_handle(&f)?==id,"owned inventory bytes/identity changed");
            total=total.checked_add(m.len()).context("owned inventory extent")?;
            ensure!(total<=16*1024*1024,"owned inventory aggregate bound");
            let rel=p.strip_prefix(root)?.to_str().context("owned inventory nonunicode")?.replace('\\',"/");
            ensure!(map.insert(rel,(id,m.len(),blake3::hash(&bytes).to_hex().to_string())).is_none(),"owned inventory duplicate");
        }
    }
    Ok(map)
}
fn check_state_rows(db:&Connection,root_id:&str,generation:&str,expected:&str)->Result<()>{
    let names:Vec<String>={
        let mut q=db.prepare("SELECT name FROM main.sqlite_master WHERE type='table' ORDER BY name LIMIT 4")?;
        let names=q.query_map([],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;names
    };
    ensure!(names==vec!["joint_v3_item_publications".to_owned(),"joint_v3_root_lifecycle".to_owned()],"owned recovery DB tables not exact");
    let items:i64=db.query_row("SELECT count(*) FROM joint_v3_item_publications",[],|r|r.get(0))?;
    let n:i64=db.query_row("SELECT count(*) FROM joint_v3_root_lifecycle",[],|r|r.get(0))?;
    let row:(String,String,String)=db.query_row("SELECT root_physical_id,registration_generation,state FROM joint_v3_root_lifecycle WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    ensure!(items==0&&n==1&&row==(root_id.to_owned(),generation.to_owned(),expected.to_owned()),"owned recovery DB lifecycle mismatch");
    Ok(())
}
fn cold_state(state:&Path,root_id:&str,generation:&str,expected:&str)->Result<()>{
    let p=state.join("joint-v3-owner.db");let m=ordinary(&p)?;
    ensure!(m.is_file()&&m.len()<=1024*1024,"owned recovery DB bound");
    let check_cold=||->Result<()>{for suffix in ["-wal","-shm","-journal"]{
        ensure!(!PathBuf::from(format!("{}{suffix}",p.display())).try_exists()?,"owned recovery DB sidecar exists");
    }Ok(())};check_cold()?;
    let mut held=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FLAGS).open(&p)?;
    let physical=physical_handle(&held)?;let n=held.metadata()?.len();
    ensure!((16..=1024*1024).contains(&n)&&n==m.len(),"owned recovery DB extent");
    let mut before=Vec::new();(&mut held).take(n+1).read_to_end(&mut before)?;
    ensure!(before.len() as u64==n&&before.starts_with(b"SQLite format 3\0"),"owned recovery DB header");
    let lexical=p.to_str().context("owned recovery DB nonunicode")?.strip_prefix(r"\\?\").context("owned recovery DB canonical path")?.replace('\\',"/");
    ensure!(lexical.is_ascii()&&!lexical.bytes().any(|x|b"?#%".contains(&x)),"owned recovery DB URI syntax");
    let uri=format!("file:///{lexical}?mode=ro&immutable=1");
    let db=Connection::open_with_flags(uri,OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_URI)?;
    check_state_rows(&db,root_id,generation,expected)?;
    drop(db);check_cold()?;
    held.seek(SeekFrom::Start(0))?;let mut after=Vec::new();(&mut held).take(n+1).read_to_end(&mut after)?;
    let named=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FLAGS).open(&p)?;
    ensure!(after==before&&physical_handle(&held)?==physical&&physical_handle(&named)?==physical
        &&fs::read(&p)?==before,"owned immutable recovery observer changed DB or physical identity");
    ensure!(!state.join("projection-update-history.v1").try_exists()?,"owned recovery projection history occupied");
    Ok(())
}
#[test]
#[ignore = "requires separately authorized exact previously registered empty synthetic projection"]
fn joint_v3_retire_previous_owned_empty_projection_only()->Result<()>{
    ensure!(env("CLOUDSYNC_CFAPI_TEST")?=="1"&&env("CLOUDSYNC_V3_PROJECTION_RECOVERY")?=="1","explicit owned retirement authorization required");
    let base=PathBuf::from(env("CLOUDSYNC_V3_PROJECTION_RECOVERY_BASE")?);
    ensure!(base.is_absolute()&&base.canonicalize()?==base&&ordinary(&base)?.is_dir(),"owned recovery base not canonical ordinary");
    let root=base.join("display");let state=base.join("owner");let root_id=env("CLOUDSYNC_V3_PROJECTION_RECOVERY_ROOT_ID")?;
    let state_id=env("CLOUDSYNC_V3_PROJECTION_RECOVERY_STATE_ID")?;let base_id=env("CLOUDSYNC_V3_PROJECTION_RECOVERY_BASE_ID")?;
    let generation=env("CLOUDSYNC_V3_PROJECTION_RECOVERY_GENERATION")?;
    ensure!(generation.len()==32&&generation.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)),"owned recovery generation syntax");
    ensure!(root.canonicalize()?==root&&state.canonicalize()?==state&&ordinary(&state)?.is_dir()
        &&directory_id(&base)?==base_id&&directory_id(&root)?==root_id&&directory_id(&state)?==state_id
        &&fs::read_dir(&root)?.next().is_none(),"owned recovery scope/physical identity or empty display differs");
    let (vol,fid)=parse_physical_id(&root_id)?;
    let observed=observe_joint_v3_registration(&root)?.context("owned V3 registration missing")?;
    let observed_gen=observed.generation.iter().map(|x|format!("{x:02x}")).collect::<String>();
    ensure!(observed_gen==generation&&observed.root_volume==vol&&observed.root_file==fid,"owned V3 generation/physical observation differs");
    cold_state(&state,&root_id,&generation,"Registered")?;
    let roots=["source","pack-state","pack-repo","split-state"];
    let before:Vec<_>=roots.iter().map(|n|snapshot(&base.join(n))).collect::<Result<_>>()?;
    ensure!(before.iter().map(BTreeMap::len).sum::<usize>()==13,"owned synthetic source/pack inventory count differs");
    let one=base.join("source/Docs/a.bin");let two=base.join("source/Docs/b.bin");
    ensure!(fs::read(&one)?==vec![7;8192]&&fs::read(&two)?==vec![9;8192],"owned source bytes differ");
    // Direct sharing witness for the same retained synthetic source: two readers
    // are compatible, whereas an independent writable or delete-access handle
    // is refused. No write/delete/rename is attempted.
    let mut a=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FLAGS).open(&one)?;
    let mut b=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FLAGS).open(&one)?;
    ensure!(physical_handle(&a)?==physical_handle(&b)?,"owned shared reader identity differs");
    let mut aa=Vec::new();let mut bb=Vec::new();(&mut a).take(8193).read_to_end(&mut aa)?;(&mut b).take(8193).read_to_end(&mut bb)?;
    ensure!(aa==bb&&aa==vec![7;8192],"owned shared reader bytes differ");
    ensure!(fs::OpenOptions::new().write(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).custom_flags(FLAGS).open(&one).is_err(),"owned shared reader allowed writer");
    ensure!(fs::OpenOptions::new().access_mode(0x00010000).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).custom_flags(FLAGS).open(&one).is_err(),"owned shared reader allowed delete access");
    a.seek(SeekFrom::Start(0))?;b.seek(SeekFrom::Start(0))?;drop(a);drop(b);
    println!("OWNED_PROJECTION_RECOVERY_BEGIN generation={generation} root={}",root.display());
    let owner=JointV3RootOwner::open_existing_root(&state,&root)?;
    ensure!(owner.root_physical_id()==root_id.as_str()&&owner.registration_generation_hex()==generation&&!owner.is_cf_connected(),"owned reopened root differs");
    owner.verify_live_owner()?;
    // The reopened owner now retains its exclusive production owner lock.
    // Observe the current WAL-aware DB normally read-only under that lock;
    // immutable is only for the stopped, sidecar-free observations above.
    let active=Connection::open_with_flags(state.join("joint-v3-owner.db"),OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    check_state_rows(&active,&root_id,&generation,"Registered")?;
    drop(active);
    ensure!(!state.join("projection-update-history.v1").try_exists()?&&fs::read_dir(&root)?.next().is_none()
        &&directory_id(&root)?==root_id&&directory_id(&state)?==state_id,"owned reopened empty scope changed");
    owner.verify_live_owner()?;
    let receipt=owner.retire_and_unregister()?;
    ensure!(receipt.root_physical_id==root_id&&receipt.registration_generation_hex==generation&&receipt.reverted_placeholders==0
        &&receipt.registry_absent&&receipt.winrt_by_id_absent&&receipt.winrt_by_folder_absent&&receipt.cf_definitely_absent&&receipt.plain_tree_verified
        &&observe_joint_v3_registration(&root)?.is_none(),"owned recovery four-way retirement incomplete");
    ensure!(directory_id(&base)?==base_id&&directory_id(&root)?==root_id&&directory_id(&state)?==state_id&&fs::read_dir(&root)?.next().is_none(),"owned retired root changed");
    cold_state(&state,&root_id,&generation,"Retired")?;
    let after:Vec<_>=roots.iter().map(|n|snapshot(&base.join(n))).collect::<Result<_>>()?;
    ensure!(after==before,"owned recovery source/pack bytes or identities changed");
    println!("OWNED_PROJECTION_RECOVERY_RETIRED generation={generation} four_absence=true full_data_readback=true no_projection_items=true");
    Ok(())
}
