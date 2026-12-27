#![cfg(windows)]

mod explorer_a3_observer;
use cloudsync::{allow_roots::Binding, client::Client, cloud, processor_policy::{Compression, Effective, Kind, NameMode, Patch, Rule}, server::Server};
use std::{fs,path::PathBuf};

#[test]
#[ignore = "requires hosted visible desktop, exact delivered package, and observer"]
fn real_native_stable_joint_glyphs_four_views_only(){
    assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(),Ok("1"));
    assert_eq!(std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref(),Ok("1"));
    let icon=PathBuf::from(std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").expect("same installed desktop icon resource"));
    assert!(icon.is_file());
    let mut temp=cloud::sync_root_tempdir("shell-real-cf-sync-").unwrap();
    temp.disable_cleanup(true);
    let server_root=temp.path().join("server");
    let server_state=temp.path().join("server-state");
    let root=temp.path().join("workspace");
    let state=temp.path().join("client-state");
    for path in [&server_root,&server_state,&root,&state]{fs::create_dir(path).unwrap();}
    let root=root.canonicalize().unwrap();
    let observer=explorer_a3_observer::Observer::from_env(&root).unwrap().expect("actual live observer");
    struct Cleanup(Option<PathBuf>);
    impl Drop for Cleanup{
        fn drop(&mut self){if let Some(root)=&self.0{let _=cloud::revert_tree(root,false);let _=cloud::unregister(root);}}
    }
    let mut cleanup=Cleanup(Some(root.clone()));
    fs::write(server_root.join("status-online.bin"),b"actual independent remote placeholder").unwrap();
    let token="synthetic-stable-visual-only";
    let server=Server::open(&server_root,&server_state,token.into()).unwrap();
    let (addr_tx,addr_rx)=std::sync::mpsc::channel();
    let (stop_tx,stop_rx)=tokio::sync::oneshot::channel::<()>();
    let server_thread=std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async move{
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        addr_tx.send(format!("http://{}",listener.local_addr().unwrap())).unwrap();
        axum::serve(listener,server.router()).with_graceful_shutdown(async{let _=stop_rx.await;}).await.unwrap();
    }));
    let endpoint=addr_rx.recv().unwrap();
    cloud::write_verified_explorer_processor_policy(&state,Binding::new("native","explorer-acceptance","workspace").unwrap(),1,
        Effective::default(),vec![
            Rule{kind:Kind::Directory,path:"vault".into(),patch:Patch{
                content_crypt:Some(true),name:Some(NameMode::Plain),compress:Some(Compression::Zstd),pack:Some(true),self_preview:Some(true)}},
            Rule{kind:Kind::File,path:"compressed.bin".into(),patch:Patch{
                content_crypt:Some(false),name:None,compress:Some(Compression::Zstd),pack:Some(false),self_preview:Some(true)}},
        ],1,true).unwrap();
    let mut client=Client::open(&root,&state,endpoint,token.into(),true).unwrap();
    client.set_parallelism(1).unwrap();
    let reg=cloud::shell_query_sync_root(&root).unwrap();
    assert!(reg.by_id_found&&reg.by_folder_found);
    assert_eq!(reg.by_id_property_ids,vec![1,2,3,4,5,6]);
    assert_eq!(reg.by_folder_property_ids,vec![1,2,3,4,5,6]);
    client.sync_once(true).unwrap();
    assert!(cloud::is_placeholder(&root.join("status-online.bin")));
    assert_eq!(cloud::placeholder_on_disk_bytes(&root.join("status-online.bin")).unwrap(),Some(0));
    fs::create_dir(root.join("vault")).unwrap();
    let a=b"actual stable vault witness";let b=b"second actual stable vault witness";
    fs::write(root.join("vault/secret-a.bin"),a).unwrap();
    fs::write(root.join("vault/secret-b.bin"),b).unwrap();
    fs::write(root.join("compressed.bin"),b"actual compressed policy witness").unwrap();
    fs::write(root.join("plain.txt"),b"plain negative processor control").unwrap();
    client.sync_once(true).unwrap();
    for(relative,bytes)in [
        ("vault/secret-a.bin",a.as_slice()),("vault/secret-b.bin",b.as_slice()),
        ("compressed.bin",b"actual compressed policy witness".as_slice()),("plain.txt",b"plain negative processor control".as_slice())
    ]{assert_eq!(fs::read(server_root.join(relative)).unwrap(),bytes);}
    let verify=|relative:&str,expected:&[(i32,u16)]|{
        let path=root.join(relative);let p=cloud::shell_read_item_properties(&path).unwrap();
        assert!(p.custom_provider_fqid.starts_with("CloudSync!S-1-5-"));
        assert_eq!(p.custom_states.len(),expected.len());
        assert!(p.custom_states.iter().zip(expected).all(|(actual,(id,icon))|actual.id==*id&&actual.icon_reference.ends_with(&format!(",-{icon}"))));
        assert_eq!(cloud::shell_read_transfer_progress(&path).unwrap(),None);
        // A missing volatile status is not claimed as an observed zero flag.
        assert!(!cloud::shell_read_sync_flags(&path).unwrap().is_some_and(|flag|flag&0x04!=0));
    };
    let full=[(1,202),(3,241),(4,242),(5,243),(6,244)];
    verify("vault",&full);verify("vault/secret-a.bin",&full);
    verify("compressed.bin",&[(1,202),(4,242),(6,244)]);
    verify("plain.txt",&[(1,202)]);
    observer.capture("glyphs",&["vault","vault/secret-a.bin","compressed.bin","plain.txt","status-online.bin"],false).unwrap();
    cloud::hydrate_tree(&root).unwrap();drop(client);
    cloud::revert_tree(&root,false).unwrap();cloud::ensure_plain_tree(&root).unwrap();cloud::unregister(&root).unwrap();
    let final_q=cloud::shell_query_sync_root(&root).unwrap();
    assert!(!final_q.registry_present&&!final_q.cf_owned&&final_q.cf_definitely_absent&&!final_q.by_id_found&&!final_q.by_folder_found);
    cleanup.0=None;let _=stop_tx.send(());server_thread.join().unwrap();temp.disable_cleanup(false);
    println!("A3_REAL_STABLE_GLYPHS_ONLY committed_contents=true actual_file_directory_five_resources=true actual_visual_observer=true progress_not_tested=true");
}
