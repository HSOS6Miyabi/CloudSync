//! One explicit owned Native CF fixture. Real loopback Native server only;
//! no external account, provider, Explorer window, or user sync root.
use super::*;
use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
struct Loopback {
    endpoint:String, requests:Arc<AtomicUsize>,
    shutdown:Option<tokio::sync::oneshot::Sender<()>>,
    thread:Option<std::thread::JoinHandle<Result<()>>>,
}
impl Loopback {
    fn start(server:&crate::server::Server)->Result<Self>{
        let listener=std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0))?;
        let endpoint=format!("http://{}",listener.local_addr()?);listener.set_nonblocking(true)?;
        let requests=Arc::new(AtomicUsize::new(0));let count=requests.clone();
        let app=server.router().layer(axum::middleware::from_fn(move |req:axum::extract::Request,next:axum::middleware::Next|{
            let count=count.clone();async move {count.fetch_add(1,Ordering::SeqCst);next.run(req).await}
        }));
        let (send,recv)=tokio::sync::oneshot::channel();
        let thread=std::thread::spawn(move ||->Result<()>{
            tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?.block_on(async move{
                let listener=tokio::net::TcpListener::from_std(listener)?;
                axum::serve(listener,app).with_graceful_shutdown(async move{let _=recv.await;}).await?;Ok(())
            })
        });
        Ok(Self{endpoint,requests,shutdown:Some(send),thread:Some(thread)})
    }
    fn close(&mut self)->Result<()>{if let Some(s)=self.shutdown.take(){let _=s.send(());}if let Some(t)=self.thread.take(){t.join().map_err(|_|anyhow::anyhow!("owned loopback server panicked"))??;}Ok(())}
}
impl Drop for Loopback{fn drop(&mut self){let _=self.close();}}
#[test]
#[ignore="requires explicit owned Native CF root, loopback server, and controller retirement census"]
fn owned_native_pinned_conflict_pause_and_cold_repin_actual()->Result<()>{
    ensure!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref()==Ok("1"),"explicit CF actual fixture required");
    let supplied=PathBuf::from(std::env::var_os("CLOUDSYNC_NATIVE_CONFLICT_FIXTURE_PARENT").context("explicit owned Native conflict fixture parent required")?);
    ensure!(supplied.is_absolute()&&!supplied.components().any(|c|matches!(c,std::path::Component::ParentDir)),"fixture parent must be absolute without traversal");
    for p in supplied.ancestors().filter(|p|!p.as_os_str().is_empty()){
        let m=fs::symlink_metadata(p)?;ensure!(m.is_dir()&&m.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,"fixture parent not ordinary resident");
    }
    let parent=supplied.canonicalize()?;ensure!(std::env::temp_dir().canonicalize()?==parent&&fs::read_dir(&parent)?.next().is_none()
        &&!parent.components().any(|c|["appdata","program files","program files (x86)"].iter().any(|s|c.as_os_str().to_string_lossy().eq_ignore_ascii_case(s))),"owned fixture parent must equal empty approved TEMP");
    let mut temp=tempfile::Builder::new().prefix("native-repin-").tempdir_in(&parent)?;temp.disable_cleanup(true);
    let outer=temp.path().canonicalize()?;ensure!(outer.parent()==Some(parent.as_path()),"fixture escaped parent");
    let base=outer.join("private");cloudsync_base::managed_local_security::create_private(&base)?;let base=base.canonicalize()?;
    let remote=base.join("remote");let server_state=base.join("server-state");let peer=base.join("peer");let peer_state=base.join("peer-state");let root=base.join("display");let state=base.join("client-state");
    for p in [&remote,&server_state,&peer,&peer_state,&root,&state]{cloudsync_base::managed_local_security::create_private(p)?;}
    let token=format!("owned-native-repin-{}",new_id());let server=crate::server::Server::open(&remote,&server_state,token.clone())?;let mut loopback=Loopback::start(&server)?;
    let path="item.bin";let target=root.join(path);let baseline=b"owned baseline generation";let local=b"owned locally changed pinned conflict bytes";let incoming=b"owned remotely changed replacement bytes";
    let mut other=Client::open(&peer,&peer_state,loopback.endpoint.clone(),token.clone(),false)?;
    fs::write(peer.join(path),baseline)?;other.sync_once(true)?;
    ensure!(fs::read(remote.join(path))?==baseline,"initial real server bytes differ");
    let root_id=cloudsync_engine::cloud::file_id(&root)?;ensure!(!cloudsync_engine::cloud::owned_root(&root)?,"fresh fixture unexpectedly registered");
    let mut client=Client::open(&root,&state,loopback.endpoint.clone(),token.clone(),true)?;
    ensure!(cloudsync_engine::cloud::owned_root(&root)?&&cloudsync_engine::cloud::file_id(&root)?==root_id,"exact Native root admission failed");
    println!("OWNED_NATIVE_CONFLICT_ROOT root={} state={} root_id={root_id}",root.display(),state.display());
    client.sync_once(true)?;cloudsync_engine::cloud::keep_local(&target)?;
    let old_id=cloudsync_engine::cloud::file_id(&target)?;ensure!(cloudsync_engine::cloud::placeholder_is_pinned(&target)?==Some(true)&&fs::read(&target)?==baseline,"initial pinned bytes/identity differ");
    fs::write(&target,local)?;ensure!(cloudsync_engine::cloud::file_id(&target)?==old_id&&cloudsync_engine::cloud::placeholder_is_pinned(&target)?==Some(true)&&cloudsync_engine::cloud::local_thumbnail_available(&target)?,"local pinned dirty file not retained");
    let observed=client.w.inspect(path,None,true)?;ensure!(observed.file_key==old_id&&observed.hash==digest(local),"local dirty observation differs");
    fs::write(peer.join(path),incoming)?;other.sync_once(true)?;drop(other);
    ensure!(fs::read(remote.join(path))?==incoming,"second real server bytes differ");
    let cp=format!("{path}.conflict-{}-{}",&client.id[..8],&observed.hash[..12]);
    let seq_before={let db=server.db.lock().map_err(|_|anyhow::anyhow!("owned server lock poisoned"))?;ensure!(!db.entry(&cp)?.exists(),"fixture conflict copy occupied");db.seq()?};
    let marker=state.join("pause.request");
    let stop_after_exact_commit=||{
        // Observe the actual server's already-committed row (not a request
        // arrival). The ordinary client must preserve successful return.
        let committed=server.db.lock().ok().and_then(|db|db.entry(&cp).ok()).is_some_and(|entry|entry.same(&observed));
        if committed {let _=fs::write(&marker,b"0\n");true}else{false}
    };
    ensure!(!client.sync_scan_with_interrupt(Scan::Full(true),None,false,Some(&stop_after_exact_commit))?,"owned pause did not interrupt before next admitted work");
    ensure!(fs::read(&marker)?==b"0\n"&&read(&client.db)?.is_none()&&cloudsync_engine::cloud::file_id(&target)?==old_id
        &&cloudsync_engine::cloud::placeholder_is_pinned(&target)?==Some(true)&&fs::read(&target)?==local,"pause before tag did not preserve original pin/bytes");
    let seq_committed={let db=server.db.lock().map_err(|_|anyhow::anyhow!("owned server lock poisoned"))?;let e=db.entry(&cp)?;ensure!(e.same(&observed)&&db.seq()?==seq_before+1,"exact one conflict commit required");db.seq()?};
    ensure!(fs::read(remote.join(&cp))?==local,"actual preserved conflict bytes differ");
    fs::remove_file(&marker)?;
    TEST_AFTER_OWNED_REVERT.with(|v|v.set(true));
    let resumed=client.sync_scan_with_interrupt(Scan::Full(true),None,false,None);
    ensure!(!TEST_AFTER_OWNED_REVERT.with(|v|v.replace(false))&&!resumed?,"one exact post-revert fault boundary was not reached");
    let tag=read(&client.db)?.context("actual post-revert tag missing")?;let record=&tag.conflict_repin_v1;
    let stage_id=record.stage_id.clone();let backup=record.pending.apply.backup.clone();
    let native=record.native.as_ref().context("retained native repin proof missing")?;
    ensure!(!native.armed&&native.intent.is_none()&&cloudsync_base::managed_local_security::full_file_identity_handle(&File::open(&target)?)?==native.original_full,
        "post-revert full native original proof differs");
    ensure!(record.root_id==root_id&&record.pending.apply.old.file_key==old_id&&record.conflict_path==cp
        &&record.conflict_observed.same(&observed)&&record.pending.apply.new.hash==digest(incoming)
        &&cloudsync_engine::cloud::file_id(&target)?==old_id&&!cloudsync_engine::cloud::is_placeholder(&target)&&fs::read(&target)?==local,"post-revert owned checkpoint differs");
    check_stage(&client.w.work.join(&record.pending.apply.stage),&stage_id,&record.pending.apply.new,
        record.native.as_ref().map(|n|&n.proof))?;
    ensure!(server.db.lock().map_err(|_|anyhow::anyhow!("owned server lock poisoned"))?.seq()?==seq_committed,"conflict committed twice before restart");
    client.cloud.as_mut().context("owned provider missing")?.disconnect()?;drop(client.cloud.take());drop(client);
    let requests_before=loopback.requests.load(Ordering::SeqCst);
    let mut client=Client::open(&root,&state,loopback.endpoint.clone(),token,true)?;
    ensure!(loopback.requests.load(Ordering::SeqCst)==requests_before,"cold local recovery contacted server");
    ensure!(read(&client.db)?.is_none()&&cloudsync_engine::clientdb::recovery_scan_pending(&client.db)?&&cloudsync_engine::cloud::file_id(&root)?==root_id
        &&cloudsync_engine::cloud::file_id(&target)?==stage_id&&stage_id!=old_id&&cloudsync_engine::cloud::placeholder_is_pinned(&target)?==Some(true)
        &&cloudsync_engine::cloud::local_thumbnail_available(&target)?&&fs::read(&target)?==incoming,"cold exact replacement/pin did not settle");
    let history=crate::storage::independent_history_id(&backup).context("owned history id")?;
    let archive=client.w.work.join(format!("retired-{history}"));
    ensure!(!client.w.work.join(&backup).exists()&&!client.w.work.join(&record.pending.apply.stage).exists()
        &&fs::read(&archive)?==local&&cloudsync_engine::cloud::file_id(&archive)?==old_id
        &&cloudsync_base::managed_local_security::full_file_identity_handle(&File::open(&archive)?)?==native.original_full,
        "sole old inode archive differs or a second copy survived");
    println!("OWNED_NATIVE_CONFLICT_COLD root_id={root_id} old_id={old_id} new_stage_id={stage_id} no_recovery_request=true pinned=true");
    client.sync_once(true)?;
    ensure!(server.db.lock().map_err(|_|anyhow::anyhow!("owned server lock poisoned"))?.seq()?==seq_committed
        &&fs::read(remote.join(&cp))?==local&&fs::read(remote.join(path))?==incoming,"reconcile replayed conflict or changed server bytes");
    cloudsync_engine::cloud::hydrate_tree(&root)?;client.cloud.as_mut().context("owned provider missing")?.disconnect()?;drop(client.cloud.take());
    cloudsync_engine::cloud::revert_tree(&root,false)?;cloudsync_engine::cloud::ensure_plain_tree(&root)?;cloudsync_engine::cloud::unregister(&root)?;
    ensure!(!cloudsync_engine::cloud::owned_root(&root)?&&!cloudsync_engine::cloud::explorer_registered(&root)?&&cloudsync_engine::cloud::file_id(&root)?==root_id
        &&cloudsync_engine::cloud::file_id(&target)?==stage_id&&fs::read(&target)?==incoming&&fs::read(remote.join(&cp))?==local,"owned Native retirement/data readback differs");
    drop(client);loopback.close()?;
    println!("OWNED_NATIVE_CONFLICT_RETIRED root_id={root_id} one_conflict_commit=true exact_plain_bytes=true");Ok(())
}
