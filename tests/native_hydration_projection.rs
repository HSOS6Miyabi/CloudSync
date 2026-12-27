#![cfg(windows)]
// Actual CF callback + actual delayed network response diagnostic. This
// selector records observed producer and projection outcomes, not a visual
// progress PASS; it never writes a synthetic Shell flag.
use cloudsync::{client::Client,cloud,server::Server};
use serde_json::{json,Value};
use std::{fs,path::{Path,PathBuf},sync::{Arc,atomic::{AtomicBool,AtomicU64,Ordering}},time::{Duration,Instant}};

#[test]
#[ignore="requires a dedicated disposable hosted Windows CF diagnostic"]
fn actual_native_hydration_progress_producer_vs_projection(){
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(),Ok("true"));
    assert_eq!(std::env::var("RUNNER_ENVIRONMENT").as_deref(),Ok("github-hosted"));
    assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(),Ok("1"));
    assert_eq!(std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref(),Ok("1"));
    assert_eq!(std::env::var("CLOUDSYNC_HYDRATION_PROGRESS_DIAGNOSTICS").as_deref(),Ok("1"));
    assert!(cloud::native_hydration_progress_samples().is_empty());
    let mut temp=cloud::sync_root_tempdir("hydration-projection-diagnostic-").unwrap();
    temp.disable_cleanup(true);
    let sr=temp.path().join("server");let ss=temp.path().join("server-state");
    let cr=temp.path().join("workspace");let cs=temp.path().join("client-state");
    for p in [&sr,&ss,&cr,&cs]{fs::create_dir(p).unwrap();}
    let cr=cr.canonicalize().unwrap();
    struct Cleanup(Option<PathBuf>);
    impl Drop for Cleanup{fn drop(&mut self){if let Some(p)=&self.0{let _=cloud::revert_tree(p,false);let _=cloud::unregister(p);}}}
    let mut cleanup=Cleanup(Some(cr.clone()));
    fs::create_dir(sr.join("downloads")).unwrap();
    let mut x=0x941d2359u32;
    let payload:Vec<u8>=(0..(9*1024*1024+123)).map(|_|{x^=x<<13;x^=x>>17;x^=x<<5;x as u8}).collect();
    fs::write(sr.join("downloads/unique.bin"),&payload).unwrap();
    let token="synthetic-hydration-projection";
    let server=Server::open(&sr,&ss,token.into()).unwrap();
    struct Gate{armed:AtomicBool,requests:AtomicU64,second_entered:AtomicBool,release:AtomicBool,expired:AtomicBool}
    let gate=Arc::new(Gate{armed:AtomicBool::new(false),requests:AtomicU64::new(0),second_entered:AtomicBool::new(false),release:AtomicBool::new(false),expired:AtomicBool::new(false)});
    let g=gate.clone();
    let (addr_tx,addr_rx)=std::sync::mpsc::channel();
    let (stop_tx,stop_rx)=tokio::sync::oneshot::channel::<()>();
    let server_thread=std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async move{
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        addr_tx.send(format!("http://{}",listener.local_addr().unwrap())).unwrap();
        let router=server.router().layer(axum::middleware::from_fn(move|req:axum::extract::Request,next:axum::middleware::Next|{
            let g=g.clone();async move{
                if g.armed.load(Ordering::SeqCst)&&req.uri().path()=="/v1/chunk"{
                    let number=g.requests.fetch_add(1,Ordering::SeqCst)+1;
                    if number>=2{
                        g.second_entered.store(true,Ordering::SeqCst);
                        // No artificial property state: hold a real later HTTP
                        // response after the producer processed the first one.
                        let deadline=Instant::now()+Duration::from_secs(10);
                        while !g.release.load(Ordering::SeqCst){
                            if Instant::now()>=deadline{g.expired.store(true,Ordering::SeqCst);break}
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    }
                }
                next.run(req).await
            }
        }));
        axum::serve(listener,router).with_graceful_shutdown(async{let _=stop_rx.await;}).await.unwrap();
    }));
    let endpoint=addr_rx.recv().unwrap();
    let mut client=Client::open(&cr,&cs,endpoint,token.into(),true).unwrap();
    client.set_parallelism(1).unwrap();client.sync_once(true).unwrap();
    let file=cr.join("downloads/unique.bin");let dir=cr.join("downloads");
    assert!(cloud::is_placeholder(&file));
    assert_eq!(cloud::placeholder_on_disk_bytes(&file).unwrap(),Some(0));
    let physical=cloud::file_id(&file).unwrap();
    gate.armed.store(true,Ordering::SeqCst);
    let reader_file=file.clone();let reader=std::thread::spawn(move||fs::read(reader_file));
    let wait=Instant::now()+Duration::from_secs(15);
    while !gate.second_entered.load(Ordering::SeqCst)&&Instant::now()<wait&&!reader.is_finished(){std::thread::sleep(Duration::from_millis(10));}
    // Release on every exit of the observation scope, even after a panic.
    struct Release<'a>(&'a AtomicBool);
    impl Drop for Release<'_>{fn drop(&mut self){self.0.store(true,Ordering::SeqCst);}}
    let release=Release(&gate.release);
    let wire_held=gate.second_entered.load(Ordering::SeqCst)&&!gate.expired.load(Ordering::SeqCst)&&!reader.is_finished();
    let producer_before=cloud::native_hydration_progress_samples();
    fn observed(path:&Path)->Value{
        let raw=cloud::shell_read_sync_flags(path).map_err(|e|e.to_string());
        let effective=cloud::shell_read_transfer_progress(path).map_err(|e|e.to_string());
        let projected=cloud::shell_read_item_properties(path).map(|v|json!({"provider_state":v.provider_state,"status":v.sync_transfer_status,"progress":v.transfer_progress})).map_err(|e|e.to_string());
        json!({"raw":raw,"effective":effective,"projection":projected})
    }
    let mut observations=Vec::new();let deadline=Instant::now()+Duration::from_secs(3);
    while wire_held&&!gate.expired.load(Ordering::SeqCst)&&Instant::now()<deadline{
        let f=observed(&file);let d=observed(&dir);
        let sample=json!({"held":!gate.expired.load(Ordering::SeqCst)&&!reader.is_finished(),"file":f,"folder":d});
        if !observations.contains(&sample){observations.push(sample);}
        std::thread::sleep(Duration::from_millis(25));
    }
    let producer_held=cloud::native_hydration_progress_samples();
    let held_samples=observations.iter().filter(|v|v["held"]==true).count();
    drop(release);
    let hydrated=reader.join().unwrap().unwrap();assert_eq!(hydrated,payload);
    assert_eq!(cloud::file_id(&file).unwrap(),physical);
    let final_observed=json!({"file":observed(&file),"folder":observed(&dir)});
    println!("HYDRATION_DIAGNOSTIC {}",json!({
        "wire_requests":gate.requests.load(Ordering::SeqCst),"wire_hold_observed":wire_held,
        "held_projection_samples":held_samples,"producer_before":producer_before,"producer_held":producer_held,
        "producer_final":cloud::native_hydration_progress_samples(),"projection_samples":observations,
        "after":final_observed,"actual_content_equal":true,"same_file_id":true,
        "scope":"diagnostic-only-not-progress-acceptance"
    }));
    cloud::hydrate_tree(&cr).unwrap();drop(client);
    cloud::revert_tree(&cr,false).unwrap();cloud::ensure_plain_tree(&cr).unwrap();cloud::unregister(&cr).unwrap();
    let q=cloud::shell_query_sync_root(&cr).unwrap();assert!(!q.registry_present&&!q.cf_owned&&q.cf_definitely_absent&&!q.by_id_found&&!q.by_folder_found);
    cleanup.0=None;let _=stop_tx.send(());server_thread.join().unwrap();temp.disable_cleanup(false);
    assert!(wire_held&&gate.requests.load(Ordering::SeqCst)>=2,"actual later request was not held");
    assert!(held_samples>0,"no actual observation while wire response was held");
}
