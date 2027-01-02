//! Tests of immutable packs that need an S3 store or a complete local repository.
//! The format itself is in cloudsync-formats.
pub use cloudsync_formats::immutable_pack::*;
#[cfg(test)] #[allow(unused_imports)]
use anyhow::{ensure,Context,Result};
#[cfg(test)] #[allow(unused_imports)]
use serde::{Serialize,Deserialize};
#[cfg(test)] #[allow(unused_imports)]
use std::{collections::{BTreeMap,BTreeSet},fs::{self,File},io::{Read,Seek,SeekFrom,Write},path::{Path,PathBuf}};
#[cfg(test)] #[allow(unused_imports)]
use wps365_sdk::transform::{self,TransformV2,TransformConfigV2,CompressModeV2,CsCompHeader,CS_COMP_HEADER_SIZE};
#[cfg(test)]
use wps365_sdk::transform::RcloneCrypt;

// Explicit opt-in, owned loopback standard S3 protocol acceptance only.
// The independent external fixture owner must provision a fresh empty bucket,
// generated synthetic credentials and isolated environment. No server startup,
// ambient profile, automatic fallback or production authority is provided here.
#[cfg(test)]
#[test]
#[ignore="requires separately approved owned standard loopback S3 fixture"]
fn standard_s3_conditional_preview_same_head_race_and_cold_read(){
    use cloudsync_store::remote_store::{S3PreviewCas,S3PreviewCasOutcome,S3PreviewHead,S3PreviewNamespace,S3PreviewOwner};
    use opendal::{Operator,ErrorKind};
    use std::cell::Cell;
    use futures_util::StreamExt;
    let required=|n:&str|std::env::var(n).expect("owned S3 fixture input required");
    let endpoint=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ENDPOINT");
    let addr=endpoint.strip_prefix("http://").expect("plain loopback endpoint only").parse::<std::net::SocketAddrV4>().expect("literal IPv4 endpoint");
    assert_eq!(*addr.ip(),std::net::Ipv4Addr::LOCALHOST);assert_ne!(addr.port(),0);
    assert_eq!(endpoint,format!("http://{addr}"));
    let nonce=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_NONCE");assert_eq!(nonce.len(),32);assert!(nonce.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()));
    let bucket=format!("dot-preview-{nonce}");let root=format!("/preview-fixture-{nonce}/");
    // Ordinary test-only synthetic credentials supplied by external owner; do
    // not print or store them. Explicitly disable any ambient AWS/HTTP discovery.
    for n in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy","AWS_PROFILE","AWS_DEFAULT_PROFILE","AWS_SHARED_CREDENTIALS_FILE","AWS_CONFIG_FILE","AWS_SESSION_TOKEN","AWS_SECURITY_TOKEN","AWS_WEB_IDENTITY_TOKEN_FILE","AWS_ROLE_ARN","AWS_CONTAINER_CREDENTIALS_RELATIVE_URI","AWS_CONTAINER_CREDENTIALS_FULL_URI","AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY"]{
        assert!(std::env::var_os(n).is_none(),"unexpected ambient fixture setting");
    }
    let access=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ACCESS");
    let secret=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_SECRET");
    assert!(!access.is_empty()&&!secret.is_empty());
    let rt=tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let open=||{
        // Match existing OpenDAL OperationContext transport API, but explicitly
        // disable every proxy/redirect/retry path for the exact owned loopback.
        let client=reqwest013::Client::builder().no_proxy().redirect(reqwest013::redirect::Policy::none())
            .retry(reqwest013::retry::never()).connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(15)).http1_only().build().expect("owned S3 transport");
        let op=Operator::from_iter::<opendal::services::S3>([
            ("endpoint",endpoint.clone()),("bucket",bucket.clone()),("root",root.clone()),
            ("region","us-east-1".into()),("access_key_id",access.clone()),("secret_access_key",secret.clone()),
            ("disable_config_load","true".into()),("disable_ec2_metadata","true".into()),("enable_virtual_host_style","false".into()),
        ].into_iter().map(|(key,value)|(key.to_owned(),value))).expect("owned standard S3 operator");
        let transport=opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(client));
        op.with_context(opendal::OperationContext::new().with_http_transport(transport))
    };
    let guard=rt.enter();let a=open();let b=open();drop(guard);
    // Only the owner fixture supplies this grant, and no production implementation
    // follows from it. Transition must equal the complete independently built fixture manifest.
    struct FixtureOwner{scope:S3PreviewNamespace,next:Manifest}
    impl S3PreviewOwner for FixtureOwner{
        fn current_namespace(&self,_:&Operator)->Result<Option<S3PreviewNamespace>>{Ok(Some(self.scope.clone()))}
        fn authorizes_manifest_transition(&self,_:&Operator,scope:&S3PreviewNamespace,next:&Manifest)->Result<bool>{Ok(scope==&self.scope&&next==&self.next)}
    }
    fn object_read(rt:&tokio::runtime::Runtime,op:&Operator,path:&str,etag:&str,offset:u64,len:u64)->Result<Vec<u8>>{
        ensure!(len>0&&len<=MAX_MANIFEST_STORED as u64,"fixture range bound");
        let end=offset.checked_add(len).context("fixture range overflow")?;
        rt.block_on(async{
            let reader=op.reader_with(path).if_match(etag).chunk(64*1024).await?;
            let stream=reader.into_stream(offset..end).await?;
            futures_util::pin_mut!(stream);
            let mut output=Vec::with_capacity(len as usize);
            while let Some(item)=stream.next().await{
                let buf=item?;ensure!(output.len().checked_add(buf.len()).is_some_and(|n|n<=len as usize),"fixture overlong read");
                for chunk in buf{output.extend_from_slice(&chunk);}
            }
            ensure!(output.len() as u64==len,"fixture short read");Ok(output)
        })
    }
    fn png(value:u8)->Vec<u8>{
        let img=image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(16,16,image::Rgba([value,17,33,255])));
        let mut bytes=std::io::Cursor::new(Vec::new());img.write_to(&mut bytes,image::ImageFormat::Png).unwrap();bytes.into_inner()
    }
    let d=tempfile::tempdir().unwrap();let stage=d.path().join("stage");fs::create_dir(&stage).unwrap();
    let builder=PackBuilder::new(stage,DEFAULT_PREVIEW_SOFT).unwrap();let codec=TestCodec::new(true).unwrap();
    let id=hash(b"owned fixture preview");let base_bytes=png(11);let a_bytes=png(21);let b_bytes=png(31);
    let make=|revision:u64,bytes:&[u8]|builder.build(Domain::Preview,&[prepare(id.clone(),hash(bytes),revision,1,Domain::Preview,Format::Raw,true,Some(1),bytes,&codec).unwrap()],GroupMode::Directory,&codec).unwrap();
    let (p1,e1)=make(1,&base_bytes);let (pa,ea)=make(2,&a_bytes);let (pb,eb)=make(2,&b_bytes);
    let local_a=Local::open(d.path().join("a")).unwrap();let local_b=Local::open(d.path().join("b")).unwrap();
    let genesis=Manifest{generation:0,binding_id:hash(b"binding"),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
    let m1=append_generation(&local_a,&genesis,&p1,e1.clone(),&codec).unwrap();
    assert_eq!(append_generation(&local_b,&genesis,&p1,e1,&codec).unwrap(),m1);
    let ma=append_generation(&local_a,&m1,&pa,ea,&codec).unwrap();let mb=append_generation(&local_b,&m1,&pb,eb,&codec).unwrap();
    assert_ne!(ma,mb);
    let sealed1=local_a.read_manifest(1).unwrap();let sealed_a=local_a.read_manifest(2).unwrap();let sealed_b=local_b.read_manifest(2).unwrap();
    let head=format!("preview/{}/head",m1.binding_id);
    assert!(rt.block_on(a.stat(&head)).is_err_and(|e|e.kind()==ErrorKind::NotFound),"fixture head must be absent");
    let scope=S3PreviewNamespace{owner_incarnation:hash(nonce.as_bytes()),remote_epoch:hash(b"fixture epoch"),binding_id:m1.binding_id.clone(),operator_name:a.info().name(),operator_root:a.info().root(),head:None};
    let owner=FixtureOwner{scope:scope.clone(),next:m1.clone()};let cas=S3PreviewCas::open(&a,&rt,&owner).unwrap();
    // All immutable pack creations use actual native no-clobber + conditional digest readback.
    for p in &p1{let bytes=fs::read(p.path()).unwrap();cas.create_pack(&p.info.id,&bytes).unwrap();cas.create_pack(&p.info.id,&bytes).unwrap();}
    assert_eq!(cas.cas_head(0,&sealed1,&codec).unwrap(),S3PreviewCasOutcome::WrittenAwaitingAuthoritativeReadback);
    let before=rt.block_on(b.stat(&head)).unwrap();let etag=before.etag().unwrap().to_owned();
    assert_eq!(object_read(&rt,&b,&head,&etag,0,sealed1.len() as u64).unwrap(),sealed1);
    // Actual If-None-Match:* control on an existing exact key; never overwrite.
    assert!(rt.block_on(async{b.write_with(&head,sealed1.clone()).if_not_exists(true).await}).is_err_and(|e|e.kind()==ErrorKind::ConditionNotMatch));
    let mut scope1=scope.clone();scope1.head=Some(S3PreviewHead{generation:1,etag:etag.clone(),sealed_digest:hash(&sealed1),sealed_len:sealed1.len() as u64});
    let oa=FixtureOwner{scope:scope1.clone(),next:ma.clone()};let ob=FixtureOwner{scope:scope1,next:mb.clone()};
    let ca=S3PreviewCas::open(&a,&rt,&oa).unwrap();let cb=S3PreviewCas::open(&b,&rt,&ob).unwrap();
    for p in &pa{ca.create_pack(&p.info.id,&fs::read(p.path()).unwrap()).unwrap();}
    for p in &pb{cb.create_pack(&p.info.id,&fs::read(p.path()).unwrap()).unwrap();}
    // Test the actual provider's native atomic condition independently of the
    // production helper's pre-read check: concurrent independent requests use
    // one already observed ETag, two valid independently sealed next manifests.
    let (ra,rb)=rt.block_on(async{tokio::join!(
        async{a.write_with(&head,sealed_a.clone()).if_match(&etag).await},
        async{b.write_with(&head,sealed_b.clone()).if_match(&etag).await}
    )});
    let (winner,winner_sealed,winner_bytes,cold)=match (ra,rb){
        (Ok(_),Err(e)) if e.kind()==ErrorKind::ConditionNotMatch=>(&ma,&sealed_a,&a_bytes,&b),
        (Err(e),Ok(_)) if e.kind()==ErrorKind::ConditionNotMatch=>(&mb,&sealed_b,&b_bytes,&a),
        _=>panic!("standard S3 conditional atomicity not proved"),
    };
    let h=rt.block_on(cold.stat(&head)).unwrap();let winner_etag=h.etag().unwrap().to_owned();
    assert_ne!(winner_etag,etag);assert_eq!(h.content_length(),winner_sealed.len() as u64);
    assert_eq!(object_read(&rt,cold,&head,&winner_etag,0,h.content_length()).unwrap(),*winner_sealed);
    let e=&winner.entries[&format!("preview:{id}")];let pack=winner.packs[&e.pack_id].clone();
    let pack_path=format!("preview/{}/packs/{}",winner.binding_id,pack.id);
    let ps=rt.block_on(cold.stat(&pack_path)).unwrap();let pack_etag=ps.etag().unwrap().to_owned();assert_eq!(ps.content_length(),pack.len);
    // Fresh client cold path: only sealed head and one exact encrypted record
    // range. No original object/path exists in this fixture and the transport
    // exposes no original-file read method. This is not a real user grant.
    struct Cold<'a>{rt:&'a tokio::runtime::Runtime,op:&'a Operator,head:String,head_etag:String,pack_path:String,pack_etag:String,view:RemotePreviewReadView,manifests:Cell<usize>,ranges:Cell<usize>}
    impl RemotePreviewReadTransport for Cold<'_>{
        fn current(&self)->Result<Option<RemotePreviewReadView>>{
            let m=self.rt.block_on(self.op.stat(&self.head))?;
            Ok((m.etag()==Some(self.head_etag.as_str())&&m.content_length()==self.view.manifest_len).then(||self.view.clone()))
        }
        fn sealed_manifest(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{
            self.manifests.set(self.manifests.get()+1);object_read(self.rt,self.op,&self.head,&self.head_etag,0,v.manifest_len)
        }
        fn immutable_range(&self,v:&RemotePreviewReadView)->Result<Vec<u8>>{
            self.ranges.set(self.ranges.get()+1);object_read(self.rt,self.op,&self.pack_path,&self.pack_etag,v.offset,v.range_len)
        }
    }
    let view=RemotePreviewReadView{owner_incarnation:scope.owner_incarnation,remote_epoch:scope.remote_epoch,binding_id:winner.binding_id.clone(),directory_id:e.identity.directory_id.clone(),logical_id:id.clone(),generation:2,manifest_len:winner_sealed.len() as u64,manifest_digest:hash(winner_sealed),pack,offset:e.offset,range_len:e.stored_len,range_digest:e.stored_digest.clone()};
    let t=Cold{rt:&rt,op:cold,head,head_etag:winner_etag,pack_path,pack_etag,view,manifests:Cell::new(0),ranges:Cell::new(0)};
    let read=RemotePreviewReadStore::open(&t).unwrap();
    let actual=read_committed_record(&read,&winner.binding_id,2,&id,Domain::Preview,&codec).unwrap();
    assert_eq!(&actual,winner_bytes);assert_eq!(image::guess_format(&actual).unwrap(),image::ImageFormat::Png);
    assert_eq!(t.manifests.get(),1);assert_eq!(t.ranges.get(),1);
    // Keep the owned remote fixture artifacts for independent inspection; the
    // outer owner is responsible for normal service shutdown. No here-side GC.
}

#[cfg(test)]
#[test]
#[ignore = "fresh owned local repository fault fixture; not a production packed catalog or upload-outbox"]
fn managed_data_pack_fault_and_legacy_catalog_fence_fixture() -> Result<()> {
 use cloudsync_base::{allow_roots::Binding,logical_object::{PlainNaming,StreamMode}};
 use crate::local_managed_repository::{Authority,LocalManagedRepository,CatalogKey,PutOutcome};
 use cloudsync_formats::{repository_key_codec::{self,KeySuite,PublicParameters},streaming_object::{prepare_stream,Limits}};
 use wps365_sdk::transform::ExpectedLogical;
 use std::{cell::Cell,io::Cursor};
 const PATH:&str="docs/fixture.txt";
 const MASTER:&str="synthetic pack fault fixture only";
 struct Grant{root:PathBuf,binding:Binding,repository:String,logical:String}
 impl Authority for Grant {
  fn root(&self,b:&Binding,r:&str,p:&Path)->bool{b==&self.binding&&r==self.repository&&p==self.root}
  fn local_atomic(&self,p:&Path)->bool{p==self.root}
  fn all_packs(&self,b:&Binding)->bool{b==&self.binding}
  fn catalog(&self,b:&Binding)->bool{b==&self.binding}
  fn object(&self,b:&Binding,id:&str,p:&str)->bool{b==&self.binding&&id==self.logical&&p==PATH}
  fn history(&self,b:&Binding,id:&str,p:&str)->bool{b==&self.binding&&id==self.logical&&p==PATH}
 }
 #[derive(Clone,Copy,Debug)]enum Fault{BeforeManifest,AfterManifest,BeforeCatalog}
 struct Inject<'a,S>{base:&'a S,fault:Fault,creates:Cell<usize>,ranges:Cell<usize>,commits:Cell<usize>}
 impl<S:PackStore> PackStore for Inject<'_,S>{
  fn verified_range_and_conditional_commit(&self)->bool{self.base.verified_range_and_conditional_commit()}
  fn permits(&self,b:&str,d:&str)->bool{self.base.permits(b,d)}
  fn permits_selected_record_v1(&self,e:&Entry,p:&PackInfo)->bool{self.base.permits_selected_record_v1(e,p)}
  fn permits_binding(&self,b:&str)->bool{self.base.permits_binding(b)}
  fn may_rebuild_index(&self,c:&PackClass)->bool{self.base.may_rebuild_index(c)}
  fn create_immutable(&self,p:&PackInfo,src:&Path)->Result<()>{self.base.create_immutable(p,src)?;self.creates.set(self.creates.get()+1);Ok(())}
  fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{let bytes=self.base.read_range(p,o,n)?;self.ranges.set(self.ranges.get()+1);Ok(bytes)}
  fn publish_manifest(&self,g:u64,sealed:&[u8])->Result<()>{
   self.commits.set(self.commits.get()+1);
   ensure!(self.creates.get()==1&&self.ranges.get()>=3,"pack not read back before CAS");
   if matches!(self.fault,Fault::BeforeManifest){anyhow::bail!("fixture pre-manifest failure")}
   self.base.publish_manifest(g,sealed)?;
   if matches!(self.fault,Fault::AfterManifest){anyhow::bail!("fixture lost manifest ACK")}
   Ok(())
  }
  fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.base.read_manifest(g)}
 }
 // This is a deliberately separate TEST ONLY journal, not the product SQLite
 // upload_outbox and not a production Catalog v3. It cannot authorize a write.
 #[derive(Debug,Serialize,Deserialize,PartialEq,Eq)]
 struct PendingV3Fixture{fixture_version:u32,proposal:String,logical:String,source:String,catalog_expected:u64,
  manifest_expected:u64,pack:PackInfo,entry:Entry}
 for fault in [Fault::BeforeManifest,Fault::AfterManifest,Fault::BeforeCatalog]{
  let binding=Binding::new("local","pack-fault-fixture","owned-root").map_err(|_|anyhow::anyhow!("fixture binding invalid"))?;
  let temp=tempfile::Builder::new().prefix("dot-cs-owned-pack-fault-").tempdir()?.keep();
  let stage=temp.join("stage");fs::create_dir(&stage)?;
  let root=temp.canonicalize()?.join("repository");
  let logical=hash(b"stable logical id");
  let grant=Grant{root:root.clone(),binding:binding.clone(),repository:hash(b"fault repository"),logical:logical.clone()};
  let parameters=PublicParameters{scheme:1,salt:[31;32],key_version:1};
  let mk=KeySuite::new(MASTER,&parameters,&binding)?;
  let ck=CatalogKey::new(MASTER,&parameters,&binding,&grant.repository)?;
  let content=RcloneCrypt::new(MASTER,Some("synthetic only compatible content"))?;
  let limits=Limits{max_logical:1024*1024,max_stored:2*1024*1024,max_metadata:256*1024};
  let legacy=b"legacy catalog baseline";let candidate=b"new packed bytes";
  let repo=LocalManagedRepository::initialize(&root,binding.clone(),&grant.repository,&grant)?;
  let prepared=prepare_stream(binding.clone(),PATH,Cursor::new(&legacy[..]),ExpectedLogical{len:legacy.len() as u64,blake3:*blake3::hash(legacy).as_bytes()},StreamMode::Raw,PlainNaming::RcloneBinSuffix,true,Some(&content),Some(1),1,limits,&stage)?;
  assert!(matches!(repo.put_catalog(0,&logical,PATH,&hash(b"legacy proposal"),&prepared,Some(&content),&mk,&ck,limits,&stage)?,PutOutcome::Committed{catalog_generation:1,..}));
  let sealed_catalog_path=root.join("catalog-generations").join("generation-00000000000000000001");
  let sealed_catalog=fs::read(&sealed_catalog_path)?;
  let b=repository_key_codec::pack_binding(&binding)?;
  let make=|revision,bytes:&[u8]|prepare_scoped(logical.clone(),hash(bytes),revision,1,b.clone(),hash(b"directory"),Placement{parent_id:hash(b"parent"),temperature:1},Domain::Data,Format::Zstd,true,Some(1),bytes,&mk);
  let builder=PackBuilder::directory_data_768k_test_only(stage.clone())?;
  let empty=Manifest{generation:0,binding_id:b.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
  let (p0,e0)=builder.build(Domain::Data,&[make(1,legacy)?],GroupMode::Directory,&mk)?;
  let old=append_generation(&repo,&empty,&p0,e0,&mk)?;
  let (p1,e1)=builder.build(Domain::Data,&[make(2,candidate)?],GroupMode::Directory,&mk)?;
  assert_eq!(p1.len(),1);assert_eq!(e1.len(),1);
  let pending=PendingV3Fixture{fixture_version:3,proposal:hash(b"packed proposal"),logical:logical.clone(),source:hash(candidate),
   catalog_expected:1,manifest_expected:1,pack:p1[0].info().clone(),entry:e1[0].clone()};
  let journal=temp.join("test-only-packed-outbox.json");
  let journal_bytes=serde_json::to_vec(&pending)?;
  {let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&journal)?;f.write_all(&journal_bytes)?;f.sync_all()?;}
  let injector=Inject{base:&repo,fault,creates:Cell::new(0),ranges:Cell::new(0),commits:Cell::new(0)};
  let result=append_generation(&injector,&old,&p1,e1,&mk);
  match fault {
   Fault::BeforeManifest=>assert!(result.unwrap_err().to_string().contains("fixture pre-manifest failure")),
   Fault::AfterManifest=>assert!(result.unwrap_err().to_string().contains("fixture lost manifest ACK")),
   Fault::BeforeCatalog=>{assert_eq!(result?.generation,2);}
  }
  assert_eq!(injector.creates.get(),1);assert_eq!(injector.commits.get(),1);assert!(injector.ranges.get()>=3);
  drop(injector);drop(repo);
  // Reopen actual repository; read-only reconciliation of exact pending pack.
  let again=LocalManagedRepository::open(&root,binding.clone(),&grant.repository,&grant)?;
  assert_eq!(fs::read(&journal)?,journal_bytes);
  let observed:PendingV3Fixture=serde_json::from_slice(&journal_bytes)?;
  assert_eq!(observed,pending);
  assert_eq!(again.catalog_latest(&ck)?,1);
  assert_eq!(fs::read(&sealed_catalog_path)?,sealed_catalog);
  assert_eq!(again.read_catalog(1,&ck)?.path(&logical),Some(PATH));
  let prior=again.read_history(1,&logical,Some(&content),&mk,&ck,limits,&stage)?;
  assert_eq!(fs::read(prior.path())?,legacy);
  let current=again.read_current(&logical,PATH,Some(&content),&mk,&ck,limits,&stage)?;
  assert_eq!(fs::read(current.path())?,legacy);
  let physical=root.join("packs").join(&pending.pack.id);
  assert_eq!(fs::metadata(&physical)?.len(),pending.pack.len);
  assert_eq!(hash(&fs::read(&physical)?),pending.pack.id);
  assert_eq!(rebuild_index(&again,&pending.pack,&mk)?,vec![pending.entry.clone()]);
  assert_eq!(read_committed_record(&again,&b,1,&logical,Domain::Data,&mk)?,legacy);
  let head=again.latest_pack()?;
  if matches!(fault,Fault::BeforeManifest){
   assert_eq!(head,1);assert!(load_manifest(&again,&b,2,&mk).is_err());
  }else{
   assert_eq!(head,2);let m=load_manifest(&again,&b,2,&mk)?;
   assert_eq!(m.entries.get(&record_key(&logical,Domain::Data)),Some(&pending.entry));
   assert_eq!(m.packs.get(&pending.pack.id),Some(&pending.pack));
   assert_eq!(read_committed_record(&again,&b,2,&logical,Domain::Data,&mk)?,candidate);
  }
  // No packed catalog publication, no replay, no deletion, no production
  // outbox finalization. Legacy catalog remains current until a typed v3 implementation.
  assert_eq!(again.catalog_latest(&ck)?,1);
  assert_eq!(again.latest_pack()?,head);
  assert_eq!(fs::read(&journal)?,journal_bytes);
  println!("PACK_FAULT_FIXTURE {fault:?} head={head} catalog=1 pending_retained=1 no_replay=1 own_root={}",temp.display());
 }
 Ok(())
}
