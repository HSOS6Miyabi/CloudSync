// Included only by Direct's test module. An owned same-host S3 oracle and
// fresh local state test the actual data-file apply/settlement boundary.
#[test]
#[ignore = "explicit owned loopback S3 publication readback fixture"]
fn direct_s3_publication_exact_readback_before_baseline_settlement()->Result<()>{
    use axum::{body::{Body,to_bytes},extract::Request,http::{Response,StatusCode},Router};
    use std::sync::{Arc,Mutex};
    ensure!(std::env::var("CLOUDSYNC_DIRECT_S3_READBACK_FIXTURE").as_deref()==Ok("owned-s3-publication-readback-v1"),"explicit owned fixture approval required");
    #[cfg(windows)]
    assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
    crate::remote_store::initialize_tls();
    const OLD:&[u8]=b"old data";
    const NEW:&[u8]=b"new data";
    const DIFFERENT:&[u8]=b"bad data";
    assert_eq!(NEW.len(),DIFFERENT.len());
    #[derive(Clone,Copy,PartialEq,Eq)]
    enum Case{Exact,EqualLengthMismatch,ReadError}
    struct Oracle{body:Vec<u8>,writes:Vec<Vec<u8>>,gets:usize,heads:usize,unexpected:usize,calls:usize,requests:Vec<(String,String)>}
    for mode in [Case::Exact,Case::EqualLengthMismatch,Case::ReadError]{
        let t=tempfile::tempdir()?;
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("local-init-only");
        fs::create_dir(&root)?;fs::create_dir(&remote)?;
        fs::write(root.join("item.bin"),NEW)?;
        let mut d=Direct::open(&root,&state,&local_config(&remote),true,false,false)?;
        let old=Entry{kind:"file".into(),hash:model::digest(OLD),size:OLD.len() as u64,..Default::default()};
        let stamp=Stat{file:true,size:old.size,modified:Some("fixture-prior".into())};
        let shard=model::prefix("item.bin") as i64;
        d.db.db.execute("INSERT INTO direct_files(path,shard,entry,stamp) VALUES(?1,?2,?3,?4)",params!["item.bin",shard,serde_json::to_string(&old.wire())?,serde_json::to_string(&stamp)?])?;
        d.db.db.execute("INSERT OR IGNORE INTO client_pending(path) VALUES('item.bin')",[])?;
        fn baseline(d:&Direct)->Result<(String,String)>{Ok(d.db.db.query_row("SELECT entry,stamp FROM direct_files WHERE path='item.bin'",[],|r|Ok((r.get(0)?,r.get(1)?)))?)}
        let before=baseline(&d)?;
        let observed=d.w.inspect("item.bin",None,true)?;
        ensure!(observed.hash==model::digest(NEW)&&observed.size==NEW.len() as u64,"fixture local source differs");
        let oracle=Arc::new(Mutex::new(Oracle{body:OLD.to_vec(),writes:Vec::new(),gets:0,heads:0,unexpected:0,calls:0,requests:Vec::new()}));
        let runtime=Arc::new(tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?);
        let (endpoint,stop,task)=runtime.block_on(async{
            let listener=tokio::net::TcpListener::bind(("127.0.0.1",0)).await?;
            let endpoint=format!("http://{}",listener.local_addr()?);
            let router=Router::new().fallback({
                let oracle=oracle.clone();
                move |req:Request|{
                    let oracle=oracle.clone();
                    async move{
                        let method=req.method().as_str().to_owned();
                        let path=req.uri().path().to_owned();
                        {let mut x=oracle.lock().unwrap();x.calls+=1;x.requests.push((method.clone(),path.clone()));}
                        let response=Response::builder();
                        // S3 may create an explicit directory marker for the
                        // owned prefix. No unrelated object is served.
                        if matches!(path.as_str(),"/fixture/files/"|"/files/")&&method=="PUT"{
                            return response.status(200).header("etag","\"dir\"").body(Body::empty()).unwrap();
                        }
                        if !matches!(path.as_str(),"/fixture/files/item.bin"|"/files/item.bin"){
                            oracle.lock().unwrap().unexpected+=1;
                            return response.status(StatusCode::NOT_FOUND).body(Body::empty()).unwrap();
                        }
                        if method=="PUT"{
                            let Ok(bytes)=to_bytes(req.into_body(),64).await else{
                                oracle.lock().unwrap().unexpected+=1;
                                return response.status(StatusCode::BAD_REQUEST).body(Body::empty()).unwrap();
                            };
                            let mut x=oracle.lock().unwrap();x.writes.push(bytes.to_vec());
                            x.body=if mode==Case::EqualLengthMismatch{DIFFERENT.to_vec()}else{bytes.to_vec()};
                            return response.status(200).header("etag","\"fixture-current\"").body(Body::empty()).unwrap();
                        }
                        if method=="HEAD"||method=="GET"{
                            let mut x=oracle.lock().unwrap();
                            if method=="HEAD"{x.heads+=1;}else{x.gets+=1;}
                            if method=="GET"&&mode==Case::ReadError&&!x.writes.is_empty(){
                                return response.status(StatusCode::PRECONDITION_FAILED).body(Body::empty()).unwrap();
                            }
                            return response.status(200).header("content-length",x.body.len())
                                .header("etag","\"fixture-current\"")
                                .header("last-modified","Sat, 26 Dec 2026 12:00:00 GMT")
                                .body(if method=="HEAD"{Body::empty()}else{Body::from(x.body.clone())}).unwrap();
                        }
                        oracle.lock().unwrap().unexpected+=1;
                        response.status(StatusCode::METHOD_NOT_ALLOWED).body(Body::empty()).unwrap()
                    }
                }
            });
            let (stop,done)=tokio::sync::oneshot::channel::<()>();
            let task=tokio::spawn(async move{axum::serve(listener,router).with_graceful_shutdown(async{let _=done.await;}).await});
            Ok::<_,anyhow::Error>((endpoint,stop,task))
        })?;
        let op=opendal::Operator::from_iter::<opendal::services::S3>([
            ("endpoint",endpoint),("bucket","fixture".into()),("region","us-east-1".into()),
            ("access_key_id","local-fixture".into()),("secret_access_key","local-fixture-key".into()),
            ("disable_config_load","true".into()),("disable_ec2_metadata","true".into()),
            ("enable_virtual_host_style","false".into()),
        ].into_iter().map(|(k,v)|(k.into(),v)))?;
        let http=reqwest013::Client::builder().no_proxy().redirect(reqwest013::redirect::Policy::none())
            .retry(reqwest013::retry::never()).connect_timeout(Duration::from_secs(5)).timeout(Duration::from_secs(20))
            .http1_only().build()?;
        let transport=opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(http));
        let op=op.with_context(opendal::OperationContext::new().with_http_transport(transport));
        // Only the apply/acknowledgement boundary is under test. The synthetic
        // local bootstrap above neither delegates remote owner acquisition nor
        // authorizes any external provider or real workspace.
        d.store=Store::Remote{op,runtime:runtime.clone(),multipart:None,webdav_empty:None,webdav_trust: None, connection_security: Default::default(), s3_condition_qualification:Default::default()};
        // A positively local pre-dispatch verification failure never arms the
        // S3 uncertainty marker and may be retried as before.
        let mut wrong=observed.clone();wrong.hash=model::digest(b"wrong local fixture hash");
        let pre=d.apply("item.bin",&wrong,&old,&Rules::default()).err().context("bad local source accepted")?;
        {let x=oracle.lock().unwrap();println!("DIRECT_S3_PREDISPATCH_METHOD_PATH error={:?} requests={:?} heads={} gets={} data_writes={} calls={}",pre.to_string(),x.requests,x.heads,x.gets,x.writes.len(),x.calls);}
        // The no-copy source layer now returns a typed Changed error rather
        // than the legacy copy-stage message. Preserve all prior zero-I/O,
        // no-witness and unchanged baseline/pending assertions.
        ensure!(matches!(pre.downcast_ref::<cloudsync_base::upload_source::UploadSourceError>(),Some(cloudsync_base::upload_source::UploadSourceError::Changed))
            &&direct_s3_publication::gate(&d.db.db).is_ok()&&baseline(&d)?==before&&pending_count(&d)==1,"pre-dispatch error armed or settled");
        ensure!(!d.db.db.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='direct_s3_publication_v1')",[],|r|r.get::<_,bool>(0))?&&oracle.lock().unwrap().calls==0,"pre-dispatch error touched journal or provider");
        ensure!(oracle.lock().unwrap().requests.is_empty()&&!d.mutated_in_pass.load(Ordering::Relaxed),"pre-dispatch source rejection sent a request or marked mutation");
        let collision=d.apply("item.bin",&observed,&Entry::default(),&Rules::default()).err().context("existing key overwritten")?;
        ensure!(collision.to_string()=="Direct remote create conflict: item.bin","wrong create conflict");
        oracle.lock().unwrap().body=DIFFERENT.to_vec();
        let conflict=d.apply("item.bin",&observed,&old,&Rules::default()).err().context("remote edit overwritten")?;
        ensure!(conflict.to_string()=="Direct remote content conflict: item.bin","wrong content conflict");
        ensure!(baseline(&d)?==before&&pending_count(&d)==1&&direct_s3_publication::gate(&d.db.db).is_ok(),"conflict armed or settled");
        {
            let mut x=oracle.lock().unwrap();
            ensure!(x.body==DIFFERENT&&x.writes.is_empty()&&x.gets==1&&x.unexpected==0,"conflict mutated provider");
            x.body=OLD.to_vec();
        }
        let result=d.apply("item.bin",&observed,&old,&Rules::default());
        let attempt=if mode!=Case::Exact{
            let row:(String,String,String)=d.db.db.query_row("SELECT id,desired_digest,phase FROM direct_s3_publication_v1 WHERE path='item.bin'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
            ensure!(row.1==observed.hash&&row.2=="dispatch_uncertain"&&direct_s3_publication::gate(&d.db.db).err().is_some_and(|e|e.downcast_ref::<direct_s3_publication::Hold>().is_some()),"unknown publication not durably held");
            let before_calls=oracle.lock().unwrap().calls;
            let held=d.sync(false).err().context("unresolved publication admitted a subsequent pass")?;
            ensure!(oracle.lock().unwrap().calls==before_calls,"held pass touched provider");
            ensure!(held.downcast_ref::<direct_s3_publication::Hold>().is_some(),"subsequent pass did not use durable hold");
            let after:(String,String,String)=d.db.db.query_row("SELECT id,desired_digest,phase FROM direct_s3_publication_v1 WHERE path='item.bin'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
            ensure!(after==row,"subsequent pass changed witness");Some(row)
        }else{None};
        let _=stop.send(());runtime.block_on(task)??;
        let after=baseline(&d)?;
        let x=oracle.lock().unwrap();
        let data_puts=x.requests.iter().filter(|(m,p)|m=="PUT"&&matches!(p.as_str(),"/fixture/files/item.bin"|"/files/item.bin")).count();
        let marker_puts=x.requests.iter().filter(|(m,p)|m=="PUT"&&matches!(p.as_str(),"/fixture/files/"|"/files/")).count();
        println!("DIRECT_S3_PUBLICATION_METHOD_PATH case={} requests={:?} heads={} gets={} data_puts={} marker_puts={}",
            match mode{Case::Exact=>"exact",Case::EqualLengthMismatch=>"mismatch",Case::ReadError=>"read_error"},x.requests,x.heads,x.gets,data_puts,marker_puts);
        ensure!(x.writes==vec![NEW.to_vec()]&&x.gets==3&&x.unexpected==0&&data_puts==1&&marker_puts==1,
            "fixture expected two predecessor reads, one data write/readback, one directory marker and no cleanup");
        if mode==Case::Exact{
            result?;
            let committed:Entry=serde_json::from_str(&after.0)?;
            ensure!(committed.same(&observed)&&pending_count(&d)==0&&x.body==NEW&&x.heads>=2,"exact target did not settle");
            ensure!(direct_s3_publication::gate(&d.db.db).is_ok()&&d.db.db.query_row("SELECT COUNT(*) FROM direct_s3_publication_v1",[],|r|r.get::<_,i64>(0))?==0,"verified settlement retained marker");
        }else{
            let error=result.err().context("unverified target settled")?;
            ensure!(error.to_string()=="Direct S3 publication not verified; retain local baseline and pending work","wrong Direct S3 protective failure");
            if mode==Case::EqualLengthMismatch{
                ensure!(error.chain().any(|cause|cause.to_string()=="Direct S3 published target differs")&&x.body==DIFFERENT&&x.heads>=2,"wrong equal-length readback failure");
            }
            ensure!(after==before&&pending_count(&d)==1,"unverified publication changed baseline or drained pending");
        }
        ensure!(fs::read(root.join("item.bin"))?==NEW,"fixture source changed");
        drop(x);drop(d);
        if let Some(row)=attempt{
            // Exact ordinary reopen must refuse the recovered private snapshot
            // before Store construction, independently of provider selection.
            let error=Direct::preflight_index(&root,&state,false).err().context("unresolved publication reopened")?;
            ensure!(error.downcast_ref::<direct_s3_publication::Hold>().is_some(),"reopen did not report durable publication hold");
            // Read the closed owned index only after preflight refusal. No
            // recovery/clear, provider configuration or new write is attempted.
            let db=Connection::open_with_flags(state.join("direct.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
            let actual:(String,String,String)=db.query_row("SELECT id,desired_digest,phase FROM direct_s3_publication_v1 WHERE path='item.bin'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
            ensure!(actual==row&&db.query_row("SELECT COUNT(*) FROM client_pending",[],|r|r.get::<_,i64>(0))?==1&&direct_s3_publication::gate(&db).err().is_some_and(|e|e.downcast_ref::<direct_s3_publication::Hold>().is_some()),"reopened unknown state changed");
        }
    }
    println!("DIRECT_S3_PUBLISHED_READBACK_PASS exact_settled=1 equal_length_mismatch_held=1 read_error_held=1 original_baseline_pending_retained=2 data_writes=3 readback_requests=3 predecessor_reads=6 create_conflicts=3 edit_conflicts=3 retry_cleanup=0 predispatch_unarmed=3 durable_pass_hold=2 held_pass_provider_calls=0 reopen_hold=2 cas_claim=0");
    Ok(())
}
