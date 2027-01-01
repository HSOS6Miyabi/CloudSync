//! Actual owned loopback transformed WPS read-range fixture. Both large
//! plaintext and its compressed/crypt object are synthetic in-memory only.
//! The child receives a private TEMP/TMP and watches it during the read; this
//! catches even a short-lived tempdir or intermediate stage creation.
use super::*;
use notify::{EventKind,RecursiveMode,Watcher};
use wps365_sdk::transform::{CompressModeV2,TransformConfigV2,TransformV2};

#[test]
fn owned_transformed_512mib_range_has_no_file_spool_and_verifies_revision(){
    const NAME:&str="transformed_range_no_spool::owned_transformed_512mib_range_has_no_file_spool_and_verifies_revision";
    const ENV:&str="CLOUDSYNC_OWNED_RANGE_NO_SPOOL_CHILD";
    if std::env::var(ENV).as_deref()!=Ok("1"){
        let temp=tempfile::tempdir().unwrap();let scratch=temp.path().join("private-temp");fs::create_dir(&scratch).unwrap();
        let status=std::process::Command::new(std::env::current_exe().unwrap())
            .args([NAME,"--exact","--nocapture","--test-threads=1"])
            .env(ENV,"1").env("TEMP",&scratch).env("TMP",&scratch).env("TMPDIR",&scratch)
            .env("CLOUDSYNC_OWNED_RANGE_TEMP",&scratch).status().unwrap();
        assert!(status.success(),"owned transformed range child exit {status}");return;
    }
    let scratch=PathBuf::from(std::env::var_os("CLOUDSYNC_OWNED_RANGE_TEMP").expect("private child temp"));
    assert_eq!(std::env::temp_dir().canonicalize().unwrap(),scratch.canonicalize().unwrap(),"test must see private TEMP");
    let h=Harness::with_server(MockWps::start_empty_transfer_concurrent());
    state_lock(&h.server.state).current_kso=Some("fixture-fixed".into());
    let mut config=h.config.clone();
    config.options.insert("transform_encrypt".into(),"true".into());
    config.options.insert("transform_compress".into(),"gzip".into());
    config.options.insert("transform_crypt_password".into(),"synthetic-range-key".into());
    config.options.insert("transform_crypt_password2".into(),"synthetic-range-salt".into());
    let mut plain=vec![0u8;512*1024*1024];let mut random=0xe313ad578911235bu64;
    for (i,chunk) in plain.chunks_mut(1024*1024).enumerate(){if i%2==1{for cell in chunk.chunks_exact_mut(8){random^=random<<13;random^=random>>7;random^=random<<17;cell.copy_from_slice(&random.to_le_bytes());}}}
    let transform=TransformV2::new(TransformConfigV2{encrypt:true,compress:CompressModeV2::Gzip,
        crypt_password:"synthetic-range-key".into(),crypt_password2:Some("synthetic-range-salt".into()),gzip_level:3}).unwrap();
    let wire=transform.encode_bytes(&plain).unwrap();
    assert!(wire.len()>128*1024*1024&&wire.len()<plain.len(),"actual large transform wire {}/{}",wire.len(),plain.len());
    let name="range-512mib.bin";let path="Root/range-512mib.bin";
    let stored_hash=blake3::hash(&wire).to_hex().to_string();let stored_sha=sha1_hex(&wire);
    let file=h.server.fixture_add_file(ROOT_ID,name,&wire);let stored_len=wire.len() as u64;drop(wire);
    let client=WpsClient::from_owned_large_transformed_fixture(&h.server.fixture_listener,&config).unwrap();
    let before:std::collections::BTreeSet<_>=fs::read_dir(&scratch).unwrap().map(|e|e.unwrap().file_name()).collect();
    let (tx,rx)=std::sync::mpsc::channel();
    let mut watcher=notify::recommended_watcher(move |event:notify::Result<notify::Event>|{let _=tx.send(event);}).unwrap();
    watcher.watch(&scratch,RecursiveMode::Recursive).unwrap();
    let at=plain.len()-3*1024*1024+123;let len=65537;
    let mut reports=Vec::new();let started=h.server.blob_downloads().len();
    let actual=client.read_range_observed_for_path(GROUP_ID,file,path,at as u64,len,Some(plain.len() as u64),|n|reports.push(n)).unwrap();
    assert_eq!(actual,&plain[at..at+len]);assert_eq!(reports,vec![len]);
    assert_eq!(h.server.blob_downloads().len(),started+1,"strong SHA1+revision wire verified in one GET");
    // Missing provider SHA1 is a real weak metadata case. Exactly one
    // additional whole wire replay into a digest-only sink proves the slice.
    state_lock(&h.server.state).empty_checksum_target=Some(name.into());
    let started=h.server.blob_downloads().len();let at2=341*1024*1024+17;let len2=8193;
    let actual=client.read_range_observed_for_path(GROUP_ID,file,path,at2 as u64,len2,Some(stored_len),|_|{}).unwrap();
    assert_eq!(actual,&plain[at2..at2+len2]);assert_eq!(h.server.blob_downloads().len(),started+2,"weak revision must independently replay raw wire");
    let started=h.server.blob_downloads().len();
    let obs=client.observe_logical_for_path(GROUP_ID,file,path).unwrap();
    assert_eq!(obs.size,plain.len() as u64);assert_eq!(obs.hash,blake3::hash(&plain).to_hex().to_string());
    assert_eq!(obs.sha1,sha1_hex(&plain));assert_eq!(obs.stored_size,stored_len);
    assert_eq!(obs.stored_hash,stored_hash);assert_eq!(obs.stored_sha1,stored_sha);
    assert_eq!(h.server.blob_downloads().len(),started+2,"digest-only weak observation must replay without data stage");
    // A converted export deliberately relies on its actual response framing,
    // not original listing size; chunked length is independently observed.
    let converted_plain=b"converted typed export payload ".repeat(4096);
    let converted_wire=transform.encode_bytes(&converted_plain).unwrap();
    let converted=h.server.fixture_add_file(ROOT_ID,"converted.pof",&converted_wire);
    state_lock(&h.server.state).chunked_blob_fixture=Some((converted,false));
    let started=h.server.blob_downloads().len();
    let exported=client.observe_logical_for_path(GROUP_ID,converted,"Root/converted.pof").unwrap();
    assert_eq!(exported.hash,blake3::hash(&converted_plain).to_hex().to_string());
    assert_eq!(exported.size,converted_plain.len() as u64);assert_eq!(exported.stored_size,converted_wire.len() as u64);
    assert_eq!(h.server.blob_downloads().len(),started+2,"converted export requires independent actual wire replay");
    state_lock(&h.server.state).chunked_blob_fixture=Some((converted,true));
    assert!(client.observe_logical_for_path(GROUP_ID,converted,"Root/converted.pof").is_err(),"short converted stream accepted");
    state_lock(&h.server.state).chunked_blob_fixture=None;
    // Controlled receipt operations need raw bytes, never automatic codec
    // recognition. The SDK raw visitor must prove the expected revision and
    // raw protocol SHA/B3 before returning, without any private disk stage.
    let raw_id=h.server.fixture_add_file(ROOT_ID,"raw-proof.bin",&converted_wire);
    let raw_sha=sha1_hex(&converted_wire);let raw_b3=blake3::hash(&converted_wire).to_hex().to_string();
    let started=h.server.blob_downloads().len();
    let (n,raw)=client.visit_verified_stored_revision(GROUP_ID,raw_id,1,converted_wire.len() as u64,&raw_sha,Some(&raw_b3),
        |reader|Ok(std::io::copy(reader,&mut std::io::sink())?)).unwrap();
    assert_eq!(n,converted_wire.len() as u64);assert!(raw.has_rclone_magic);assert_eq!(raw.blake3,raw_b3);
    assert_eq!(h.server.blob_downloads().len(),started+1);
    assert!(client.visit_verified_stored_revision(GROUP_ID,raw_id,2,converted_wire.len() as u64,&raw_sha,Some(&raw_b3),
        |_|Ok(())).is_err(),"wrong version must never open visitor");
    assert_eq!(h.server.blob_downloads().len(),started+1);
    assert!(client.visit_verified_stored_revision(GROUP_ID,raw_id,1,converted_wire.len() as u64,&raw_sha,Some(&"0".repeat(64)),
        |reader|Ok(std::io::copy(reader,&mut std::io::sink())?)).is_err(),"wrong retained B3 accepted");
    let count=h.server.blob_downloads().len();
    assert!(client.visit_verified_stored_revision(GROUP_ID,raw_id,1,converted_wire.len() as u64,&raw_sha,Some(&raw_b3),
        |_|Err::<(),_>(anyhow::anyhow!("private sink deliberately refused"))).is_err());
    assert_eq!(h.server.blob_downloads().len(),count+1,"a started private visitor must not be replayed");
    let mut wrong=config.clone();wrong.options.insert("transform_crypt_password".into(),"synthetic-wrong-range-key".into());
    let wrong=WpsClient::from_owned_large_transformed_fixture(&h.server.fixture_listener,&wrong).unwrap();
    assert!(wrong.read_range_observed_for_path(GROUP_ID,file,path,17,100,Some(stored_len),|_|{}).is_err(),"wrong key returned logical bytes");
    let deadline=std::time::Instant::now()+std::time::Duration::from_millis(400);let mut created=Vec::new();
    while std::time::Instant::now()<deadline{
        match rx.recv_timeout(std::time::Duration::from_millis(25)){
            Ok(Ok(event)) if matches!(event.kind,EventKind::Create(_))=>created.extend(event.paths),
            Ok(Err(error))=>panic!("private temp watcher lost evidence: {error}"),
            Ok(Ok(_))|Err(std::sync::mpsc::RecvTimeoutError::Timeout)=>{},
            Err(e)=>panic!("private temp watcher disconnected: {e}"),
        }
    }
    drop(watcher);assert!(created.is_empty(),"transformed range created private disk objects: {created:?}");
    let after:std::collections::BTreeSet<_>=fs::read_dir(&scratch).unwrap().map(|e|e.unwrap().file_name()).collect();
    assert_eq!(before,after,"transformed range left private temp objects");
    // The client hangs up in the middle of a body when it refuses a key or a
    // version. Whether the server still notices depends on timing.
    let hung_up=|e:&String|["os error 32","os error 104","os error 54","os error 10053","os error 10054"].iter().any(|code|e.contains(code));
    let errors:Vec<_>=h.server.protocol_errors().into_iter().filter(|e|!hung_up(e)).collect();
    assert!(errors.is_empty(),"{errors:?}");
    eprintln!("actual transformed 512MiB two private slices and digest-only observation exact, one strong/two weak wire GETs, chunked export verified/short held, wrong key held, temp creates=0; wire={stored_len}");
}
