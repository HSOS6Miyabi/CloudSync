//! In-memory loopback counterpart of the Windows-only audit S3 oracle.
use super::*;
use cloudsync_formats::immutable_pack::RecordCodec as _;
use crate::remote_store::direct_s3_pack_split::RemoteDataPackHeadWire;
use axum::{body::{to_bytes, Body}, extract::Request, http::{Method, Response}, Router};

#[derive(Default)]
pub(crate) struct Oracle {
    objects: BTreeMap<String, (Vec<u8>, String)>,
    puts: usize,
    readonly_delete_requests:usize,
    pack_puts: usize,
    pack_ranges: usize,
    pack_get_keys: Vec<String>,
    split_get_keys: Vec<String>,
    pack_get_ranges:Vec<(String,Option<String>)>,
    manifest_gets: usize,
    reference_page_head_stats:usize,
    reference_page_head_gets:usize,
    reference_page_pack_gets:usize,
    fail_manifest_after_ranges: bool,
    long_tags: bool,
    on_manifest_put: Option<Box<dyn FnOnce() + Send>>,
    /// Version IDs of a key, the current one last. Keys without any are not versioned.
    versions: BTreeMap<String, Vec<String>>,
    /// Another writer replaces a pack right after it was looked at.
    replace_pack_after_head: bool,
    ignores_if_match: bool,
    last_modified: Option<String>,
    keeps_destination_lock: bool,
    hierarchical_list: bool,
    /// Answers one PUT whose key contains the text with this status.
    fail_put: Option<FailedPut>,
    /// Key, version ID and If-Match of every delete request.
    deletes: Vec<(String, Option<String>, Option<String>)>,
}

fn longest_tag() -> String {
    format!("\"{}\"", "\\".repeat(254))
}

struct FailedPut {
    key: &'static str,
    status: u16,
    /// The object is stored although the answer is an error.
    stored: bool,
}

impl Oracle {
    /// Owned HTTP fixture actual mutation requests, including failures.
    pub(crate) fn mutation_request_counts(&self)->(usize,usize){(self.puts,self.readonly_delete_requests)}

    /// Reports the current time, and optionally refuses to delete the destination lock.
    pub(crate) fn set_lock_behavior(&mut self, keeps_destination_lock: bool) {
        self.last_modified = Some(opendal::raw::Timestamp::now().format_http_date());
        self.keeps_destination_lock = keeps_destination_lock;
    }
}

async fn serve(state: Arc<Mutex<Oracle>>, req: Request) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, 32 * 1024 * 1024).await.unwrap();
    let key = parts.uri.path();
    let header = |name: &str| parts.headers.get(name).map(|h| h.to_str().unwrap());
    let mut s = state.lock().unwrap();
    let res = Response::builder();
    if parts.method==Method::DELETE{s.readonly_delete_requests+=1;}
    if key.contains("/data-pack/")&&key.ends_with("/head"){
        if parts.method==Method::HEAD{s.reference_page_head_stats+=1;}
        if parts.method==Method::GET{s.reference_page_head_gets+=1;}
    }
    if parts.method==Method::GET&&key.contains("/data-pack/")&&key.contains("/packs/"){s.reference_page_pack_gets+=1;s.pack_get_keys.push(key.to_owned());s.pack_get_ranges.push((key.to_owned(),header("range").map(str::to_owned)));}
    if parts.method==Method::GET&&key.contains("/data-split/"){s.split_get_keys.push(key.to_owned());}

    if let Some(prefix) = parts.uri.query().unwrap_or("").split('&').find_map(|p| p.strip_prefix("prefix=")) {
        let prefix = format!("/fixture/{}", prefix.replace("%2F", "/"));
        // The registered Direct owner opens with nonrecursive S3 list and
        // expects true immediate child prefixes. Opt in only for its fixture;
        // the existing pack-read oracles retain their legacy test contract.
        let hierarchical=s.hierarchical_list&&parts.uri.query().unwrap_or("").split('&').any(|p|p=="delimiter=%2F"||p=="delimiter=%2f"||p=="delimiter=/");
        let mut prefixes=std::collections::BTreeSet::new();
        let found: String = s.objects.iter().filter(|(k, _)| {
            if !k.starts_with(&prefix){return false}
            if hierarchical {
                if let Some((child,_))=k[prefix.len()..].split_once('/') {
                    prefixes.insert(format!("{}{child}/",&prefix["/fixture/".len()..]));return false
                }
            }
            true
        }).map(|(k, (data, tag))| format!(
            "<Contents><Key>{}</Key><LastModified>2026-01-01T00:00:00.000Z</LastModified><ETag>{tag}</ETag><Size>{}</Size></Contents>",
            &k["/fixture/".len()..], data.len())).collect();
        let common:String=prefixes.iter().map(|p|format!("<CommonPrefixes><Prefix>{p}</Prefix></CommonPrefixes>")).collect();
        return res.header("content-type", "application/xml").body(Body::from(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>{found}{common}</ListBucketResult>"))).unwrap();
    }
    if parts.method == Method::PUT {
        s.puts += 1;
        if key.contains("/data-pack/") {
            s.pack_puts += 1;
        }
    }
    if header("if-none-match") == Some("*") && s.objects.contains_key(key)
        || !s.ignores_if_match && header("if-match").is_some_and(|t| s.objects.get(key).is_none_or(|(_, e)| e != t))
    {
        return res.status(412).body(Body::empty()).unwrap();
    }
    let failed = (parts.method == Method::PUT && s.fail_put.as_ref().is_some_and(|f| key.contains(f.key)))
        .then(|| s.fail_put.take().unwrap());
    if let Some(f) = failed.as_ref().filter(|f| !f.stored) {
        return res.status(f.status).body(Body::empty()).unwrap();
    }
    if parts.method == Method::PUT && key.contains("/generations/") {
        if let Some(hook) = s.on_manifest_put.take() {
            hook();
        }
    }
    if parts.method == Method::PUT {
        let tag = if s.long_tags && !key.ends_with("/head") {
            // The longest legal tag that still differs for other content.
            format!("\"{}{}\"", "\\".repeat(190), hash_b3(&bytes))
        } else {
            format!("\"{}\"", hash_b3(&bytes))
        };
        s.objects.insert(key.into(), (bytes.to_vec(), tag.clone()));
        if let Some(f) = failed {
            return res.status(f.status).body(Body::empty()).unwrap();
        }
        return res.header("etag", tag).body(Body::empty()).unwrap();
    }
    if parts.method == Method::DELETE && s.keeps_destination_lock && key.ends_with("/write.lock") {
        return res.status(403).body(Body::empty()).unwrap();
    }
    if parts.method == Method::DELETE {
        let version = parts.uri.query().unwrap_or("").split('&').find_map(|p| p.strip_prefix("versionId=")).map(str::to_owned);
        let if_match = header("if-match").map(str::to_owned);
        let current = s.versions.get(key).and_then(|v| v.last()).cloned();
        if let (Some(id), Some(ids)) = (&version, s.versions.get_mut(key)) {
            ids.retain(|v| v != id);
        }
        if version.is_none() || version == current {
            s.objects.remove(key);
        }
        s.deletes.push((key.to_owned(), version, if_match));
        return res.status(204).body(Body::empty()).unwrap();
    }
    if parts.method == Method::GET && key.contains("/generations/") {
        s.manifest_gets += 1;
        if s.fail_manifest_after_ranges && s.pack_ranges >= 2 {
            return res.status(503).body(Body::empty()).unwrap();
        }
    }
    if parts.method == Method::GET && key.contains("/data-pack/") && header("range").is_some() {
        s.pack_ranges += 1;
    }
    let Some((data, tag)) = s.objects.get(key) else {
        return res.status(404).body(Body::empty()).unwrap();
    };
    let mut res = res.header("etag", tag).header("accept-ranges", "bytes");
    if parts.method == Method::HEAD {
        if let Some(id) = s.versions.get(key).and_then(|v| v.last()) {
            res = res.header("x-amz-version-id", id);
        }
        if let Some(time) = &s.last_modified {
            res = res.header("last-modified", time);
        }
        let reply = res.header("content-length", data.len()).body(Body::empty()).unwrap();
        if s.replace_pack_after_head && key.contains("/packs/") {
            s.versions.entry(key.to_owned()).or_default().push("replaced".into());
        }
        return reply;
    }
    assert_eq!(parts.method, Method::GET);
    if let Some(range) = header("range") {
        let (start, end) = range.strip_prefix("bytes=").unwrap().split_once('-').unwrap();
        let (a, b) = (start.parse::<usize>().unwrap(), end.parse::<usize>().unwrap());
        return res.status(206).header("content-range", format!("bytes {a}-{b}/{}", data.len()))
            .body(Body::from(data[a..=b].to_vec())).unwrap();
    }
    res.body(Body::from(data.clone())).unwrap()
}

pub(crate) fn fixture(dir: &Path) -> Result<(P6SessionCatalogAdapter, Arc<Mutex<Oracle>>)> {
    crate::remote_store::initialize_tls();
    let oracle = Arc::new(Mutex::new(Oracle::default()));
    let runtime = Arc::new(tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?);
    let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let state = oracle.clone();
    runtime.spawn(async move {
        let app = Router::new().fallback(move |req| serve(state.clone(), req));
        axum::serve(listener, app).await.unwrap();
    });
    let store = storage(&endpoint, runtime)?;
    let binding = Binding::new("s3", "fixture", "route").unwrap();
    let cfg = DirectS3RouteEnableRequest {
        expected_selection_revision: 0,
        policy: ProcessorPolicy::new(binding.clone(), Effective { pack: true, ..Default::default() }, vec![]).unwrap(),
        split: LargeFileSplitPolicyV2::off(binding.clone()),
        pack_target_bytes: 8 * 1024 * 1024,
        limits: RouteLimitsConfig::standard_large(),
        key_params: Some(PublicParameters::generate(1)?),
        master_key_env: None, master_key_override: None,
        repo_id: None, owner_incarnation: None, remote_epoch: None,
    }.build_config(&binding, "fixture")?;
    let adapter = P6SessionCatalogAdapter::new_with_qualified(store, cfg, dir, Some("test".into()), true)?;
    Ok((adapter, oracle))
}

/// Real HTTP S3 counterpart for an actual registered ordinary Direct owner,
/// not a fabricated already-qualified Pack adapter, test-only.
#[cfg(windows)]
pub(crate) fn initial_registered_route_fixture()->Result<(crate::remote_store::Config,Arc<Mutex<Oracle>>,Arc<tokio::runtime::Runtime>)>{
    crate::remote_store::initialize_tls();
    let mut state=Oracle::default();state.hierarchical_list=true;state.set_lock_behavior(false);
    let oracle=Arc::new(Mutex::new(state));
    let runtime=Arc::new(tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?);
    let listener=runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
    let endpoint=format!("http://{}",listener.local_addr()?);let shared=oracle.clone();
    runtime.spawn(async move{let app=Router::new().fallback(move|req|serve(shared.clone(),req));axum::serve(listener,app).await.unwrap();});
    let config=serde_json::from_value(serde_json::json!({"backend":"s3","processor_family":"cloudsync","options":{
        "endpoint":endpoint,"bucket":"fixture","root":"/route/","region":"us-east-1","access_key_id":"local","secret_access_key":"fixture",
        "disable_config_load":"true","disable_ec2_metadata":"true","enable_virtual_host_style":"false"}}))?;
    Ok((config,oracle,runtime))
}

fn storage(endpoint: &str, runtime: Arc<tokio::runtime::Runtime>) -> Result<Store> {
    let op = opendal::Operator::from_iter::<opendal::services::S3>([
        ("endpoint", endpoint), ("bucket", "fixture"), ("root", "/route/"),
        ("region", "us-east-1"), ("access_key_id", "local"), ("secret_access_key", "fixture"),
        ("disable_config_load", "true"), ("disable_ec2_metadata", "true"),
        ("enable_virtual_host_style", "false"),
    ].into_iter().map(|(k, v)| (k.into(), v.into())))?;
    let client = reqwest013::Client::builder().no_proxy().build()?;
    let transport = opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(client));
    Ok(Store::Remote {
        op: op.with_context(opendal::OperationContext::new().with_http_transport(transport)),
        runtime, multipart: None, webdav_empty: None, webdav_trust: None, connection_security: Default::default(), s3_condition_qualification: Default::default(),
    })
}

fn pair(rev: u64) -> Vec<LogicalPackInput> {
    ["a", "b"].into_iter().map(|p| LogicalPackInput {
        relative_path: p.into(), directory_id: hash_b3(b"dir"), parent_id: hash_b3(b"parent"),
        logical_id: hash_b3(p.as_bytes()), logical_revision: rev, policy_revision: 0,
        bytes: format!("{p}-{rev}").into_bytes(),
    }).collect()
}

// Actual owned S3 conditional metadata successor over synthetic immutable
// bytes. The native route never sends a pack to provider recycle. The
// self-managed group is only planned here: the actual dispatcher is still
// unqualified and must not publish it through the native unlist entry.
#[test]
fn packed_native_unlist_owned_loopback_preserves_crypt_zstd_history_and_peer()->Result<()>{
    use cloudsync_formats::immutable_pack::{self,Manifest,Placement,GroupMode};
    use cloudsync_formats::immutable_pack::reference_lifecycle::{MemberReference,ReferenceClass,ReferenceManifest,PackReferenceCatalog,PackedCurrentManagement,ReferenceEdit};
    use crate::remote_store::direct_s3_pack_split::ReferenceMetadataRecovery;
    use crate::remote_store::s3_data_pack_scope::HistoricalSeal;
    use cloudsync_base::remote_history::{HistoryStatus,HistoryAvailability,HistoryStrategy,MoveEvidence,ProviderHistory};
    use cloudsync_base::remote_recycle::{RecycleAdvertisement,RecycleOperations,RecycleOpEvidence,NativeRecyclePresence,RecycleStrategy,RecycleViewOrigin,recycle_status_for_strategy,ScopedOwnedRecycleCapabilities};
    let dir=tempfile::tempdir()?;let(adapter,oracle)=fixture(dir.path())?;
    let session=adapter.open_pack_session()?;let codec=adapter.pack_codec()?;
    let id=random_hex64()?;let sibling=random_hex64()?;
    let binding=session.binding_id().to_owned();let directory=hash_b3(b"owned reference fixture dir");let parent=hash_b3(b"owned reference fixture parent");
    let old=vec![17u8;8192];let current=vec![18u8;8192];let peer=vec![19u8;8192];
    let encode=|id:&str,revision:u64,bytes:&[u8]|immutable_pack::prepare_scoped_at_level(id.into(),None,revision,1,binding.clone(),directory.clone(),Placement{parent_id:parent.clone(),temperature:1},Domain::Data,Format::Zstd,true,Some(1),bytes,codec,6);
    let (mut historical_packs,mut historical_entries)=PackBuilder::build_owned_data_parts(8*1024*1024,vec![encode(&id,1,&old)?],GroupMode::Directory,codec)?;
    let (mut current_packs,current_entries)=PackBuilder::build_owned_data_parts(8*1024*1024,vec![encode(&id,2,&current)?,encode(&sibling,1,&peer)?],GroupMode::Directory,codec)?;
    assert_eq!((historical_packs.len(),current_packs.len(),historical_entries.len(),current_entries.len()),(1,1,1,2));
    let historical_pack=historical_packs.pop().context("fixture history pack")?;
    let current_pack=current_packs.pop().context("fixture shared current pack")?;
    let historical_id=historical_pack.info().id.clone();let shared_id=current_pack.info().id.clone();
    let historical=historical_entries.pop().context("fixture old record")?;
    let mut refs=vec![MemberReference{relative:"docs/a".into(),member:historical,class:ReferenceClass::History}];
    refs.extend(current_entries.iter().map(|e|MemberReference{relative:if e.identity.logical_id==id{"docs/a"}else{"docs/b"}.into(),member:e.clone(),class:ReferenceClass::Live}));
    assert!(refs.iter().all(|r|r.member.identity.format==Format::Zstd&&r.member.identity.encrypted&&r.member.identity.key_version==Some(1)));
    let manifest=Manifest{generation:1,binding_id:binding.clone(),entries:current_entries.into_iter().map(|e|(format!("data:{}",e.identity.logical_id),e)).collect(),
     packs:BTreeMap::from([(historical_id.clone(),historical_pack.info().clone()),(shared_id.clone(),current_pack.info().clone())]),tombstones:BTreeMap::new()};
    let catalog=PackReferenceCatalog::from_complete_observation(binding.clone(),1,1,refs,BTreeSet::from([id.clone(),sibling.clone()]),&manifest.packs,true)?;
    let prior=ReferenceManifest::new(manifest,catalog)?;
    let sealed=codec.seal_reference_manifest(&prior)?;let digest=hash_b3(&sealed);let tag=format!("\"{digest}\"");
    let seal=HistoricalSeal{generation:1,digest:digest.clone(),bytes:sealed.len() as u64,etag:tag.clone()};
    let namespace=format!("/fixture/route/data-pack/{binding}/{}",adapter.config.repo_id);
    let hist_key=format!("{namespace}/packs/{historical_id}");let shared_key=format!("{namespace}/packs/{shared_id}");
    let ht=format!("\"{historical_id}\"");let st=format!("\"{shared_id}\"");
    let wire=RemoteDataPackHeadWire{schema:1,domain:"data-pack-v1".into(),repo_id:adapter.config.repo_id.clone(),binding_id:binding.clone(),generation:1,manifest:seal,predecessor_head_etag:None,predecessor_manifest_digest:None,
     pack_etags:BTreeMap::from([(historical_id.clone(),ht.clone()),(shared_id.clone(),st.clone())]),reference_schema:Some(2)};
    let head_bytes=wire.bounded_bytes()?;let head_tag=format!("\"{}\"",hash_b3(&head_bytes));
    // Actual encoded payload and authenticated metadata seeded exclusively
    // into the owned loopback before exercising the real successor.
    let hist_body:Vec<u8>=historical_pack.parts().iter().flat_map(|p|p.iter().copied()).collect();
    let shared_body:Vec<u8>=current_pack.parts().iter().flat_map(|p|p.iter().copied()).collect();
    assert_eq!(hash_b3(&hist_body),historical_id);assert_eq!(hash_b3(&shared_body),shared_id);
    {let mut s=oracle.lock().unwrap();
     s.objects.insert(hist_key.clone(),(hist_body,ht));s.objects.insert(shared_key.clone(),(shared_body,st));
     s.objects.insert(format!("{namespace}/generations/{:020}/{digest}",1),(sealed,tag));
     s.objects.insert(format!("{namespace}/head"),(head_bytes,head_tag));}
    let(_,actual)=session.observe_reference_head_readonly(codec)?;assert_eq!(actual,prior);
    let history=HistoryStatus{native_history:ProviderHistory::Unsupported,native_move:MoveEvidence::Qualified,availability:HistoryAvailability::Optional,requested:true,enabled:true,max_versions:Some(3),history_strategy:HistoryStrategy::MoveAndArchive,native_duplicate_confirmation_required:false};
    let scope=[1;32];
    let advert=RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:RecycleOperations::all(RecycleOpEvidence::Advertised)};
    let owned=recycle_status_for_strategy(false,scope,advert,None,Some(ScopedOwnedRecycleCapabilities{scope,operations:RecycleOperations::all(RecycleOpEvidence::Qualified)}),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::Unavailable);
    // Actual authenticated predecessor -> common reference-only plan. Group
    // retains both stable references, recipe, offsets and physical packs;
    // permanent purge retains only the sibling's shared-pack descriptor.
    let group=hash_b3(b"isolated managed group");
    let planned=prior.plan_current_delete(PackedCurrentManagement::Owned{capture_history:true,recycle:true},1,&id,2,Some(&group))?;
    assert_eq!(planned.manifest().packs,prior.manifest().packs);
    assert_eq!(planned.catalog().references().iter().filter(|r|matches!(&r.class,ReferenceClass::Trash{group_id,..} if group_id==&group)).count(),2);
    let restored=planned.plan_generation(2,ReferenceEdit::RestoreCsOwnedGroup{id:&id,group_id:&group},&[])?;
    assert_eq!(restored.catalog().references(),prior.catalog().references());
    let purged=planned.plan_generation(2,ReferenceEdit::PurgeCsOwnedGroup{id:&id,group_id:&group},&[])?;
    assert_eq!(purged.manifest().packs.keys().collect::<Vec<_>>(),vec![&shared_id]);
    // Before native successor verify CS-owned cannot be dispatched through
    // the existing native-only entry. No provider capability is faked.
    let observed_before=|s:&Oracle| (s.puts,s.reference_page_pack_gets,s.deletes.len());
    let before={let s=oracle.lock().unwrap();observed_before(&s)};
    let logical_b3=hash_b3(&current);let projection_b3=hash_b3(b"isolated prior row");
    assert!(session.publish_reference_current_unlist(&history,&owned,&id,2,"docs/a",&logical_b3,&projection_b3,codec,PackFaultBoundary::None,&||Ok(()),&mut|_,_|bail!("wrong route must not project")).is_err());
    let native=recycle_status_for_strategy(false,scope,advert,None,None,RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::Unavailable);
    assert!(session.publish_reference_current_unlist(&history,&native,&id,2,"docs/foreign",&logical_b3,&projection_b3,codec,PackFaultBoundary::None,&||Ok(()),&mut|_,_|bail!("wrong path must not project")).is_err());
    assert_eq!({let s=oracle.lock().unwrap();observed_before(&s)},before);
    let done=session.publish_reference_current_unlist(&history,&native,&id,2,"docs/a",&logical_b3,&projection_b3,codec,PackFaultBoundary::DisconnectAtHeadLostResponse,&||Ok(()),&mut|_,_|bail!("lost response must not project"))?;
    assert!(matches!(done,PackPublishOutcome::InterruptedHold{..}));
    let sent={let s=oracle.lock().unwrap();observed_before(&s)};assert_eq!(sent,(before.0+2,before.1,before.2));
    let reopened=adapter.open_pack_session()?;let mut projected=false;
    let terminal=reopened.resolve_reference_interrupted(codec,|action,combined,head|{
     assert_eq!(action.logical_id(),id);assert_eq!(action.revision(),2);assert!(!action.projection_receipt(head)?.is_empty());
     assert_eq!(combined.catalog().select(&id,1,&combined.manifest().packs)?.0,prior.catalog().select(&id,1,&prior.manifest().packs)?.0);
     assert!(combined.catalog().select(&id,2,&combined.manifest().packs).is_err());
     assert_eq!(combined.catalog().select(&sibling,1,&combined.manifest().packs)?.0,prior.catalog().select(&sibling,1,&prior.manifest().packs)?.0);
     assert_eq!(combined.manifest().packs,prior.manifest().packs);
     assert!(combined.catalog().references().iter().all(|r|!matches!(r.class,ReferenceClass::Trash{..})));
     projected=true;Ok(())
    })?;
    assert!(matches!(terminal,ReferenceMetadataRecovery::Settled(_)));assert!(projected);
    let s=oracle.lock().unwrap();assert_eq!(observed_before(&s),sent);assert_eq!(hash_b3(&s.objects.get(&hist_key).context("old pack lost")?.0),historical_id);assert_eq!(hash_b3(&s.objects.get(&shared_key).context("shared pack lost")?.0),shared_id);
    Ok(())
}

#[test]
fn reference_singleton_replacement_actual_loopback_p6_no_old_payload_rewrite()->Result<()>{
    reference_singleton_replacement_and_restore(false)
}
#[cfg(windows)]
#[test]
fn reference_group_restore_actual_bounded_hydration_terminal_no_replay()->Result<()>{
    reference_singleton_replacement_and_restore(true)
}
fn reference_singleton_replacement_and_restore(hydrate:bool)->Result<()>{
    #[cfg(not(windows))] let _=hydrate;
    use cloudsync_formats::immutable_pack::{self,Manifest,Placement,GroupMode};
    use cloudsync_formats::immutable_pack::reference_lifecycle::{MemberReference,ReferenceClass,ReferenceManifest,PackReferenceCatalog};
    use crate::remote_store::direct_s3_pack_split::ReferenceMetadataRecovery;
    use cloudsync_base::remote_history::{HistoryStatus,HistoryAvailability,HistoryStrategy,MoveEvidence,ProviderHistory};
    use cloudsync_base::remote_recycle::{RecycleAdvertisement,RecycleOperations,RecycleOpEvidence,NativeRecyclePresence,RecycleStrategy,RecycleViewOrigin,recycle_status_for_strategy};
    for capture in [false,true]{
        let dir=tempfile::tempdir()?;let state=dir.path().join("state");fs::create_dir(&state)?;
        let(adapter,oracle)=fixture(&state)?;
        let session=adapter.open_pack_session()?;let codec=adapter.pack_codec()?;
        let id=random_hex64()?;let sibling=random_hex64()?;
        let binding=session.binding_id().to_owned();let directory=hash_b3(b"reference-dir");let parent=hash_b3(b"reference-parent");
        let old_bytes=b"old packed member";let sibling_bytes=b"unchanged peer";let new_bytes=b"new singleton member";
        let old_b3=hash_b3(old_bytes);let new_b3=hash_b3(new_bytes);
        let records=[(&id,old_bytes.as_slice()),(&sibling,sibling_bytes.as_slice())].into_iter().map(|(id,bytes)|immutable_pack::prepare_scoped_at_level(id.clone(),None,1,0,binding.clone(),directory.clone(),Placement{parent_id:parent.clone(),temperature:1},Domain::Data,Format::Raw,false,None,bytes,codec,6)).collect::<Result<Vec<_>>>()?;
        let(mut stages,entries)=PackBuilder::build_owned_data_parts(8*1024*1024,records,GroupMode::Directory,codec)?;
        assert_eq!(stages.len(),1);assert_eq!(entries.len(),2);
        let old=stages.pop().context("fixture prior pack absent")?;let old_id=old.info().id.clone();
        let old_payload:Vec<u8>=old.parts().iter().flat_map(|p|p.iter().copied()).collect();
        assert_eq!(hash_b3(&old_payload),old_id);
        let refs:Vec<_>=entries.iter().map(|e|MemberReference{relative:if e.identity.logical_id==id{"docs/a"}else{"docs/b"}.into(),member:e.clone(),class:ReferenceClass::Live}).collect();
        let manifest=Manifest{generation:1,binding_id:binding.clone(),entries:entries.into_iter().map(|e|(format!("data:{}",e.identity.logical_id),e)).collect(),packs:BTreeMap::from([(old_id.clone(),old.info().clone())]),tombstones:BTreeMap::new()};
        let catalog=PackReferenceCatalog::from_complete_observation(binding.clone(),1,1,refs,BTreeSet::from([id.clone(),sibling.clone()]),&manifest.packs,true)?;
        let prior=ReferenceManifest::new(manifest,catalog)?;
        let sealed=codec.seal_reference_manifest(&prior)?;let digest=hash_b3(&sealed);let tag=format!("\"{digest}\"");let old_tag=format!("\"{old_id}\"");
        let seal=HistoricalSeal{generation:1,digest:digest.clone(),bytes:sealed.len() as u64,etag:tag.clone()};
        let wire=RemoteDataPackHeadWire{schema:1,domain:"data-pack-v1".into(),repo_id:adapter.config.repo_id.clone(),binding_id:binding.clone(),generation:1,manifest:seal,
            predecessor_head_etag:None,predecessor_manifest_digest:None,pack_etags:BTreeMap::from([(old_id.clone(),old_tag.clone())]),reference_schema:Some(2)};
        let head_bytes=serde_json::to_vec(&wire)?;let head_tag=format!("\"{}\"",hash_b3(&head_bytes));
        // Test-only seed of an authenticated prior immutable generation in
        // the owned HTTP oracle. Actual successor and recovery both use the
        // production S3 conditional transport, not direct oracle mutation.
        let namespace=format!("/fixture/route/data-pack/{binding}/{}",adapter.config.repo_id);
        let old_key=format!("{namespace}/packs/{old_id}");
        {
            let mut o=oracle.lock().unwrap();
            o.objects.insert(old_key.clone(),(old_payload.clone(),old_tag));
            o.objects.insert(format!("{namespace}/generations/{:020}/{digest}",1),(sealed,tag));
            o.objects.insert(format!("{namespace}/head"),(head_bytes,head_tag));
        }
        let(_,actual)=session.observe_reference_head_readonly(codec)?;assert_eq!(actual,prior);
        // Selected policy shapes are synthetic fixture inputs, not a claim
        // that this S3 provider supports ordinary native history/trash.
        let history=HistoryStatus{native_history:ProviderHistory::Unsupported,native_move:if capture{MoveEvidence::Qualified}else{MoveEvidence::Unsupported},
            availability:if capture{HistoryAvailability::Optional}else{HistoryAvailability::MoveUnqualified},requested:capture,enabled:capture,max_versions:capture.then_some(3),history_strategy:HistoryStrategy::MoveAndArchive,native_duplicate_confirmation_required:false};
        let recycle=recycle_status_for_strategy(false,[1;32],RecycleAdvertisement{native_presence:NativeRecyclePresence::Absent,operations:RecycleOperations::all(RecycleOpEvidence::Unsupported)},None,None,RecycleStrategy::MoveToOwnedTrash,Some(false),RecycleViewOrigin::Unavailable);
        let before=oracle.lock().unwrap().puts;
        let result=session.publish_reference_current_replacement(&history,&recycle,&id,1,"docs/a",&old_b3,&hash_b3(b"prior projection fixture"),&hash_b3(b"held source fixture"),&new_b3,0,0,0,Format::Raw,false,None,6,8*1024*1024,new_bytes,codec,PackFaultBoundary::DisconnectAtHeadLostResponse,&|| Ok(()),&mut |_,_,_,_| bail!("lost response must not project"))?;
        assert!(matches!(result,PackPublishOutcome::InterruptedHold{..}));
        let sent=oracle.lock().unwrap().puts;assert_eq!(sent-before,3,"exact new pack + manifest + head and no old pack rewrite");
        let reopened=adapter.open_pack_session()?;let mut projected=false;
        let terminal=reopened.resolve_reference_replacement_interrupted(codec,|action,head,entry,etag|{
            assert_eq!(action.logical_id(),id);assert_eq!(action.prior_revision(),1);assert_eq!(action.new_revision(),2);
            assert_eq!(action.new_b3(),new_b3);assert_eq!(entry.identity.plain_digest,new_b3);assert!(!etag.is_empty());
            assert!(!action.projection_receipt(head)?.is_empty());projected=true;Ok(())
        })?;
        assert!(matches!(terminal,ReferenceMetadataRecovery::Settled(_)));assert!(projected);
        let(_,combined)=reopened.observe_reference_head_readonly(codec)?;
        assert_eq!(combined.catalog().select(&id,2,&combined.manifest().packs)?.0.member.identity.plain_digest,new_b3);
        assert_eq!(combined.catalog().select(&sibling,1,&combined.manifest().packs)?.0,prior.catalog().select(&sibling,1,&prior.manifest().packs)?.0);
        assert_eq!(combined.catalog().select(&id,1,&combined.manifest().packs).is_ok(),capture);
        let o=oracle.lock().unwrap();
        assert_eq!(o.puts,sent,"terminal recovery must never replay an upload");
        assert_eq!(o.objects.get(&old_key).unwrap().0,old_payload);assert!(!o.pack_get_keys.contains(&old_key),"old shared payload must not be read");
        assert!(o.deletes.is_empty());
        drop(o);
        // Synthetic selected CS-owned route qualification, only for this
        // actual loopback reference-only lifecycle. No native provider
        // recycle/archive capability is asserted and no payload is moved.
        let scope=[1;32];
        let recycle_on=recycle_status_for_strategy(false,scope,RecycleAdvertisement{native_presence:NativeRecyclePresence::Absent,operations:RecycleOperations::all(RecycleOpEvidence::Unsupported)},None,
            Some(cloudsync_base::remote_recycle::ScopedOwnedRecycleCapabilities{scope,operations:RecycleOperations::all(RecycleOpEvidence::Qualified)}),
            RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::Unavailable);
        let (before_puts,before_reads,before_pack_objects)={let o=oracle.lock().unwrap();(o.puts,o.pack_get_keys.len(),o.objects.keys().filter(|k|k.contains("/packs/")).count())};
        let result=reopened.publish_reference_current_owned_recycle(&history,&recycle_on,&id,2,"docs/a",&new_b3,&hash_b3(b"prior replacement projection fixture"),codec,
            PackFaultBoundary::DisconnectAtHeadLostResponse,&||Ok(()),&mut |_,_|bail!("lost group response must not project"))?;
        assert!(matches!(result,PackPublishOutcome::InterruptedHold{..}));
        let sent=oracle.lock().unwrap().puts;
        assert_eq!(sent-before_puts,2,"reference-only group recycle writes exactly manifest and head");
        let reopened=adapter.open_pack_session()?;
        let mut confirmed_group=None;
        let terminal=reopened.resolve_reference_interrupted(codec,|action,observed,head|{
            let group=action.owned_group_id().context("owned group identity missing")?.to_owned();
            assert_eq!(action.logical_id(),id);assert_eq!(action.revision(),2);assert!(!action.projection_receipt(head)?.is_empty());
            let members:Vec<_>=observed.catalog().references().iter().filter(|r|r.member.identity.logical_id==id).collect();
            assert_eq!(members.len(),if capture{2}else{1});
            assert!(members.iter().all(|r|matches!(&r.class,ReferenceClass::Trash{group_id,was_current} if group_id==&group&&*was_current==(r.member.identity.logical_revision==2))));
            assert_eq!(observed.catalog().select(&sibling,1,&observed.manifest().packs)?.0,combined.catalog().select(&sibling,1,&combined.manifest().packs)?.0);
            assert_eq!(observed.manifest().packs,combined.manifest().packs,"entire group retains its original immutable pack descriptors");
            confirmed_group=Some(group);Ok(())
        })?;
        assert!(matches!(terminal,ReferenceMetadataRecovery::Settled(_)));assert!(confirmed_group.is_some());
        let o=oracle.lock().unwrap();assert_eq!(o.puts,sent,"metadata terminal recovery never replays");
        assert_eq!(o.pack_get_keys.len(),before_reads,"group operation does not read any pack payload");
        assert_eq!(o.objects.keys().filter(|k|k.contains("/packs/")).count(),before_pack_objects);
        assert!(o.deletes.is_empty());assert_eq!(o.objects.get(&old_key).unwrap().0,old_payload);
        drop(o);
        let group=confirmed_group.context("owned group receipt absent")?;
        use cloudsync_base::remote_history::GroupRestoreChoice;
        #[cfg(windows)]
        if hydrate{
            use cloudsync_base::managed_local_security as security;
            // Existing test seam supplies synthetic qualification/epoch
            // evidence only. Every root/state identity, S3 publication/range,
            // ingress receipt and local catalog projection below is actual.
            let state=state.canonicalize()?;
            let root=dir.path().join("hydration-workspace");fs::create_dir(&root)?;
            fs::create_dir(root.join("docs"))?;
            let root=root.canonicalize()?;
            let target="docs/restored-a";let final_path=root.join(target);
            let owner=RouteOwnerSnapshot{
                binding:adapter.config.binding.clone(),binding_digest:pack_binding(&adapter.config.binding)?,
                destination_digest:adapter.config.destination_digest.clone(),
                root_identity_digest:hash_b3(security::identity(&root,true)?.as_bytes()),
                state_identity_digest:hash_b3(security::identity(&state,true)?.as_bytes()),
                owner_record_digest:hash_b3(b"owned loopback route fixture"),index_epoch_digest:hash_b3(b"owned loopback epoch fixture"),
                repo_id:adapter.config.repo_id.clone(),owner_incarnation:adapter.config.owner_incarnation.clone(),remote_epoch:adapter.config.remote_epoch.clone(),
                qualification_digest:hash_b3(b"owned loopback conditional transport fixture"),operator_root:store_operator_root(&adapter.store),
                selection_revision:adapter.config.expected_selection_revision,policy_revision:adapter.config.expected_policy_revision,split_revision:adapter.config.expected_split_revision,
            };
            // A real locally visible peer with an actual current remote
            // reference is pre-seeded in the test seam. Its independent
            // projection must survive pending restore and terminal hydration.
            let peer_relative="docs/b";let peer_path=root.join(peer_relative);fs::write(&peer_path,sibling_bytes)?;
            let peer_source=cloudsync_transfer_io::source::StableSource::open(&peer_path)?;
            let (vol,file)=peer_source.legacy_file_key().split_once(':').context("fixture peer native ID")?;
            let phys=format!("{:08x}:{:016x}",u32::from_str_radix(vol,16)?,u64::from_str_radix(file,16)?);
            let peer_b3=hash_b3(sibling_bytes);
            let(group_head,group_manifest)=reopened.observe_reference_head_readonly(codec)?;
            let(group_head_again,group_wire)=reopened.observe_remote_head_readonly()?.context("fixture group head unavailable")?;
            assert_eq!(group_head,group_head_again);
            let (peer_ref,_)=group_manifest.catalog().select(&sibling,1,&group_manifest.manifest().packs)?;
            assert_eq!(peer_ref.class,ReferenceClass::Live);let peer_entry=&peer_ref.member;
            let peer_row=CommittedRouteRecord{
                relative_path:peer_relative.into(),canonical_path:peer_relative.into(),directory_id:derive_directory_id(&owner.binding_digest,"docs"),
                logical_id:sibling.clone(),source_identity_digest:hash_b3(format!("{phys}\0{peer_relative}\0{}\0{peer_b3}",sibling_bytes.len()).as_bytes()),
                logical_bytes:sibling_bytes.len() as u64,logical_blake3:peer_b3,wire_bytes:peer_entry.stored_len,
                selection_revision:owner.selection_revision,policy_revision:owner.policy_revision,split_revision:owner.split_revision,
                layout:CommittedLayoutPointer::DataPack{logical_id:sibling.clone(),logical_revision:1,generation:group_head.manifest.generation,
                    pack_id:peer_entry.pack_id.clone(),offset:peer_entry.offset,stored_len:peer_entry.stored_len,head_etag:group_head.etag.clone(),
                    manifest_seal:group_head.manifest.clone(),pack_etags:group_wire.pack_etags.clone(),format:peer_entry.identity.format,
                    encrypted:peer_entry.identity.encrypted,key_version:peer_entry.identity.key_version},
            };
            drop(peer_source);
            adapter.reserve_catalog_update(8192)?.commit(|cat|{assert!(cat.records.is_empty());cat.records.insert(peer_relative.into(),peer_row.clone());cat.pack_revisions.insert(sibling.clone(),1);Ok(())})?;
            let owner_fence=||->Result<()>{
                ensure!(hash_b3(security::identity(&root,true)?.as_bytes())==owner.root_identity_digest
                    &&hash_b3(security::identity(&state,true)?.as_bytes())==owner.state_identity_digest,"fixture owner changed");
                Ok(())
            };
            let ordinary_remote_absent=|p:&str|->Result<()>{
                ensure!(adapter.store.stat(p)?.is_none(),"ordinary target occupied");Ok(())
            };
            let absence=|p:&str|->Result<String>{
                owner_fence()?;ordinary_remote_absent(p)?;
                ensure!(root.join(p).symlink_metadata().is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"local restore target occupied");
                Ok(hash_b3(&serde_json::to_vec(&("actual fixture absence",p,&owner.root_identity_digest,&owner.state_identity_digest))?))
            };
            let before_restore={let o=oracle.lock().unwrap();(o.puts,o.pack_get_ranges.len())};
            let terminal=adapter.restore_reference_group(&owner,&recycle_on,&id,2,"docs/a",&new_b3,&group,
                GroupRestoreChoice::Alternate{relative:target.into(),explicit_user_choice:true},&absence)?;
            let pending=adapter.with_catalog_locked(|cat|cat.reference_restore_pending.clone())?.context("real pending restore absent")?;
            assert_eq!(pending.terminal,terminal);assert_eq!(pending.target,target);assert!(!final_path.exists());
            adapter.with_catalog_locked(|cat|{assert_eq!(cat.records.len(),1);assert_eq!(cat.records.get(peer_relative),Some(&peer_row));})?;
            let (_,restored_manifest)=reopened.observe_reference_head_readonly(codec)?;
            let (live,_)=restored_manifest.catalog().select(&id,2,&restored_manifest.manifest().packs)?;
            assert_eq!(live.class,ReferenceClass::Live);assert_eq!(live.relative,target);
            assert_eq!(restored_manifest.catalog().select(&sibling,1,&restored_manifest.manifest().packs)?.0,combined.catalog().select(&sibling,1,&combined.manifest().packs)?.0);
            let member=live.member.clone();let range=format!("bytes={}-{}",member.offset,member.offset+member.stored_len-1);
            let selected_key=format!("{namespace}/packs/{}",member.pack_id);
            let (after_restore,reads_before)={let o=oracle.lock().unwrap();(o.puts,o.pack_get_ranges.len())};
            assert_eq!(after_restore,before_restore.0+2);assert_eq!(reads_before,before_restore.1);
            // A real same-byte stranger is refused before even one member
            // range. Remove only this test-created fixture file afterward.
            fs::write(&final_path,new_bytes)?;
            let stranger=crate::remote_store::direct_local_file_id(&File::open(&final_path)?)?;
            assert!(adapter.hydrate_reference_group_restore(&owner,&root,&owner_fence,&ordinary_remote_absent).is_err());
            assert_eq!(crate::remote_store::direct_local_file_id(&File::open(&final_path)?)?,stranger);
            assert_eq!(fs::read(&final_path)?,new_bytes);
            assert_eq!(oracle.lock().unwrap().pack_get_ranges.len(),reads_before);
            fs::remove_file(&final_path)?;
            // Stop only after native single-inode publication, immediately
            // before local catalog settlement. This is not an artificial
            // receipt: the production RawJournal committed it itself.
            let stop_after_publish=||->Result<()>{owner_fence()?;ensure!(!final_path.exists(),"fixture stop before catalog projection");Ok(())};
            let failure=adapter.hydrate_reference_group_restore(&owner,&root,&stop_after_publish,&ordinary_remote_absent).unwrap_err();
            assert!(format!("{failure:#}").contains("fixture stop before catalog projection"));
            let native=crate::remote_store::direct_local_file_id(&File::open(&final_path)?)?;
            assert_eq!(fs::read(&final_path)?,new_bytes);assert_eq!(fs::read_dir(root.join("docs"))?.count(),2,"only final inode");
            assert_eq!(adapter.with_catalog_locked(|cat|cat.reference_restore_pending.clone())?,Some(pending.clone()));
            let scope=hash_b3(&serde_json::to_vec(&("reference-restore-local-v1",&owner.root_identity_digest,&owner.state_identity_digest,
                &owner.owner_record_digest,&owner.index_epoch_digest,&owner.binding_digest,&pending.projection_receipt))?);
            let db=rusqlite::Connection::open_with_flags(state.join(cloudsync_workspace_state::DATABASE_FILE),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let receipt:(i64,String,String,u64,String)=db.query_row("SELECT phase,native,target,len,b3 FROM local_ingress_intent WHERE scope=?1",[&scope],
                |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
            assert_eq!(receipt,(4,native.clone(),target.into(),new_bytes.len() as u64,new_b3.clone()));
            let count:i64=db.query_row("SELECT count(*) FROM local_ingress_intent WHERE scope=?1",[&scope],|r|r.get(0))?;
            assert_eq!(count,1);drop(db);
            {
                let o=oracle.lock().unwrap();assert_eq!(o.puts,after_restore);
                assert_eq!(&o.pack_get_ranges[reads_before..],&[(selected_key.clone(),Some(range))]);
                assert_eq!(o.objects.get(&old_key).unwrap().0,old_payload);assert!(o.deletes.is_empty());
            }
            // Reopen the actual shared state.db ingress proof through a fresh
            // adapter. Do not re-range or republish an already committed inode.
            let adapter=P6SessionCatalogAdapter::new_with_qualified(adapter.store.clone(),adapter.config.clone(),&state,Some("test".into()),true)?;
            let final_row=adapter.hydrate_reference_group_restore(&owner,&root,&owner_fence,&ordinary_remote_absent)?;
            assert_eq!(final_row.logical_id,id);assert_eq!(final_row.relative_path,target);assert_eq!(final_row.logical_blake3,new_b3);
            assert_eq!(final_row.logical_bytes,new_bytes.len() as u64);
            assert_eq!(crate::remote_store::direct_local_file_id(&File::open(&final_path)?)?,native);
            assert_eq!(fs::read_dir(root.join("docs"))?.count(),2);
            adapter.with_catalog_locked(|cat|{
                assert!(cat.reference_restore_pending.is_none());assert_eq!(cat.records.get(target),Some(&final_row));assert_eq!(cat.records.get(peer_relative),Some(&peer_row));assert_eq!(cat.pack_revisions.get(&sibling),Some(&1));
                assert_eq!(cat.pack_revisions.get(&id),Some(&2));assert_eq!(cat.reference_projection_receipt.as_deref(),Some(pending.projection_receipt.as_str()));
            })?;
            assert!(adapter.hydrate_reference_group_restore(&owner,&root,&owner_fence,&ordinary_remote_absent).is_err());
            let o=oracle.lock().unwrap();assert_eq!(o.puts,after_restore);assert_eq!(o.pack_get_ranges.len(),reads_before+1);
            assert_eq!(o.objects.get(&old_key).unwrap().0,old_payload);assert_eq!(o.objects.keys().filter(|k|k.contains("/packs/")).count(),before_pack_objects);
            assert!(o.deletes.is_empty());
            continue;
        }

        let before_puts=oracle.lock().unwrap().puts;
        // Explicit alternate target is actual logical metadata only; this
        // test owns the empty target and exercises the actual native CAS.
        let restore=reopened.publish_reference_group_restore(&recycle_on,&id,2,"docs/a",&new_b3,&group,
            GroupRestoreChoice::Alternate{relative:"docs/restored-a".into(),explicit_user_choice:true},
            &hash_b3(b"owned absent alternate fixture"),codec,PackFaultBoundary::DisconnectAtHeadLostResponse,&||Ok(()),&mut|_,_|bail!("lost restore response must not project"))?;
        assert!(matches!(restore,PackPublishOutcome::InterruptedHold{..}));
        let sent=oracle.lock().unwrap().puts;assert_eq!(sent-before_puts,2);
        let reopened=adapter.open_pack_session()?;let mut restored=false;
        let terminal=reopened.resolve_reference_interrupted(codec,|action,observed,head|{
            assert_eq!(action.owned_group_id(),Some(group.as_str()));assert_eq!(action.restore_target(),Some("docs/restored-a"));
            assert_eq!(action.logical_id(),id);assert_eq!(action.revision(),2);assert!(!action.projection_receipt(head)?.is_empty());
            let(live,_)=observed.catalog().select(&id,2,&observed.manifest().packs)?;
            assert_eq!(live.class,ReferenceClass::Live);assert_eq!(live.relative,"docs/restored-a");assert_eq!(live.member.identity.plain_digest,new_b3);
            if capture{let(old,_)=observed.catalog().select(&id,1,&observed.manifest().packs)?;assert_eq!(old.class,ReferenceClass::History);assert_eq!(old.relative,"docs/restored-a");}
            assert_eq!(observed.catalog().select(&sibling,1,&observed.manifest().packs)?.0,combined.catalog().select(&sibling,1,&combined.manifest().packs)?.0);
            assert_eq!(observed.manifest().packs,combined.manifest().packs);
            restored=true;Ok(())
        })?;
        assert!(matches!(terminal,ReferenceMetadataRecovery::Settled(_)));assert!(restored);
        let o=oracle.lock().unwrap();assert_eq!(o.puts,sent);
        assert_eq!(o.pack_get_keys.len(),before_reads,"group recycle/restore never read Pack payload");
        assert_eq!(o.objects.keys().filter(|k|k.contains("/packs/")).count(),before_pack_objects);
        assert!(o.deletes.is_empty());assert_eq!(o.objects.get(&old_key).unwrap().0,old_payload);
    }
    Ok(())
}

#[test]
fn pack_head_size_boundary_before_intent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (adapter, oracle) = fixture(dir.path())?;
    let session = adapter.open_pack_session()?;
    let codec = adapter.pack_codec()?;
    let publish = |rev| session.publish_directory_batch(&pair(rev), Format::Raw, false, None,
        8 * 1024 * 1024, codec, PackFaultBoundary::None);
    assert!(matches!(publish(1)?, PackPublishOutcome::Committed(_)));
    let (head, mut wire) = session.observe_remote_head_readonly()?.unwrap();
    let journal = adapter.pack_state_dir().join("s3-data-pack-journal");
    let baseline = fs::read(journal.join("latest-baseline.json"))?;
    let puts = oracle.lock().unwrap().puts;
    // Model many packs in use, without hundreds of network passes.
    let pad = |wire: &mut RemoteDataPackHeadWire, target: usize| -> Result<()> {
        let mut left = target - serde_json::to_vec(wire)?.len();
        while left > 280 {
            wire.pack_etags.insert(random_hex64()?, format!("\"{}\"", "x".repeat(126)));
            left -= 200;
        }
        wire.pack_etags.insert(random_hex64()?, format!("\"{}\"", "x".repeat(left - 74)));
        assert_eq!(serde_json::to_vec(wire)?.len(), target);
        Ok(())
    };
    let set_head = |wire: &RemoteDataPackHeadWire| -> Result<()> {
        let mut s = oracle.lock().unwrap();
        let (_, (data, tag)) = s.objects.iter_mut().find(|(k, _)| k.ends_with("/head")).unwrap();
        *data = serde_json::to_vec(wire)?;
        *tag = format!("\"{}\"", hash_b3(data));
        Ok(())
    };
    let mut full = wire.clone();
    pad(&mut full, 65_536)?;
    assert_eq!(full.bounded_bytes()?.len(), 65_536);
    set_head(&full)?;
    assert_eq!(session.observe_remote_head_readonly()?.unwrap().0.pointer_bytes, 65_536);
    // Same digit widths for generations 1 and 2 and both sealed manifest lengths.
    // The replaced pair leaves its old pack, so only the padding and the new pack count.
    let mut next = wire.clone();
    next.pack_etags.clear();
    next.manifest.bytes = 111_111;
    next.predecessor_head_etag = Some(head.etag);
    next.predecessor_manifest_digest = Some(head.manifest.digest);
    next.manifest.etag = longest_tag();
    let new_id = random_hex64()?;
    next.pack_etags.insert(new_id.clone(), longest_tag());
    pad(&mut next, 65_537)?;
    next.pack_etags.remove(&new_id);
    let mut manifest = session.observe_manifest_readonly(&wire.manifest, codec)?;
    let (pack, entry) = (manifest.packs.values().next().unwrap().clone(), manifest.entries.values().next().unwrap().clone());
    for id in next.pack_etags.keys() {
        let mut e = entry.clone();
        e.identity.logical_id = random_hex64()?;
        e.pack_id = id.clone();
        manifest.entries.insert(format!("data:{}", e.identity.logical_id), e);
        manifest.packs.insert(id.clone(), cloudsync_formats::immutable_pack::PackInfo { id: id.clone(), ..pack.clone() });
    }
    let sealed = codec.seal_manifest(&manifest)?;
    assert_eq!(sealed.len().to_string().len(), 6);
    let old_digest = std::mem::replace(&mut wire.manifest.digest, hash_b3(&sealed));
    wire.manifest.bytes = sealed.len() as u64;
    wire.manifest.etag = format!("\"{}\"", wire.manifest.digest);
    {
        let mut s = oracle.lock().unwrap();
        let key = s.objects.keys().find(|k| k.ends_with(&old_digest)).unwrap().replace(&old_digest, &wire.manifest.digest);
        s.objects.insert(key, (sealed, wire.manifest.etag.clone()));
    }
    wire.pack_etags.append(&mut next.pack_etags);
    set_head(&wire)?;
    oracle.lock().unwrap().long_tags = true;
    for _ in 0..2 {
        let result = publish(2);
        assert_eq!(oracle.lock().unwrap().puts, puts, "oversize proposal dispatched PUTs: {result:?}");
        let error = result.unwrap_err();
        assert!(error.is::<PackCapacityHold>());
        let err = error.to_string();
        assert!(err.contains("65536") && err.contains("65537"), "{err}");
        assert_eq!(fs::read_dir(&journal)?.count(), 1);
        assert_eq!(fs::read(journal.join("latest-baseline.json"))?, baseline);
        assert_eq!(session.observe_remote_head_readonly()?.unwrap().1, wire);
        for item in pair(1) {
            assert_eq!(session.cold_read_current_record(&item.logical_id, codec)?.plaintext, item.bytes);
        }
    }
    Ok(())
}

#[test]
fn pack_output_failure_preserves_previous_destination() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let dest = dir.path().join("destination");
    fs::write(&dest, b"sentinel")?;
    let failure = publish_pack_output(&dest, |f| {
        f.write_all(b"partial")?;
        Err(std::io::Error::other("injected write failure"))
    });
    assert_eq!(failure.unwrap_err().to_string(), "injected write failure");
    assert_eq!(fs::read(&dest)?, b"sentinel");
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    publish_pack_output(&dest, |f| {
        f.write_all(b"new")?;
        assert_eq!(fs::read(&dest)?, b"sentinel");
        f.write_all(b" bytes")
    })?;
    assert_eq!(fs::read(&dest)?, b"new bytes");
    let blocked = dir.path().join("directory");
    fs::create_dir(&blocked)?;
    let failure = publish_pack_output(&blocked, |f| f.write_all(b"cannot replace directory"));
    assert!(failure.is_err());
    assert!(blocked.is_dir());
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    Ok(())
}

fn pass(adapter: &Arc<P6SessionCatalogAdapter>, root: &Path, files: &[String]) -> Result<DirectS3RoutePassReport> {
    Ok(pass_and_find_missing(adapter, root, files, &Rules::default())?.1)
}
pub(crate) fn store_of(adapter: &P6SessionCatalogAdapter) -> Store {
    adapter.store.clone()
}

pub(crate) fn pass_and_find_missing(
    adapter: &Arc<P6SessionCatalogAdapter>,
    root: &Path,
    files: &[String],
    rules: &Rules,
) -> Result<(DirectS3RouteAttachment, DirectS3RoutePassReport, Vec<CommittedRouteRecord>)> {
    let mut route = DirectS3RouteAttachment::with_custom_adapter(
        adapter.config.clone(), adapter.master_key.clone(), adapter.clone(),
    )?;
    let inputs = DirectPassInputs {
        workspace_root: root,
        state_dir: adapter.state_root.parent().unwrap(),
        store: &adapter.store,
        selection_binding: &adapter.config.binding,
        index_epoch: "epoch",
        destination_fingerprint: "fixture",
        owner_bytes: b"test-owner",
        rules,
        observed_files: files,
    };
    let report = execute_opted_in_direct_s3_pass(&mut route, &inputs)?;
    let missing = missing_records(&route, &inputs, &report)?;
    Ok((route, report, missing))
}

#[cfg(unix)]
thread_local! {
    pub(super) static AFTER_FIRST_READ: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}

#[cfg(unix)]
#[test]
fn pack_source_rewrite_is_held_then_retried() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (adapter, _) = fixture(&dir.path().join("state"))?;
    let adapter = Arc::new(adapter);
    let root = dir.path().join("root");
    fs::create_dir(&root)?;
    let files = ["a".to_owned(), "b".to_owned()];
    let source = root.join("a");
    fs::write(&source, [vec![b'A'; STREAM_IO_BUF], vec![b'B'; STREAM_IO_BUF]].concat())?;
    // Force distinct stamps even on a coarse clock, without timing the writer.
    File::open(&source)?.set_modified(std::time::SystemTime::UNIX_EPOCH)?;
    fs::write(root.join("b"), b"peer")?;
    AFTER_FIRST_READ.set(Some(Box::new(move || {
        // A|B -> C|B -> C|D; the reader has A and will now read D.
        let mut writer = OpenOptions::new().write(true).open(source).unwrap();
        writer.write_all(&vec![b'C'; STREAM_IO_BUF]).unwrap();
        writer.write_all(&vec![b'D'; STREAM_IO_BUF]).unwrap();
    })));
    let first = pass(&adapter, &root, &files)?;
    assert_eq!(first.packed_files, 0, "{:?}", first.file_outcomes);
    assert!(first.file_outcomes.iter().any(|o| matches!(o, FileRouteOutcome::Held {
        relative_path, reason, ..
    } if relative_path == "a" && reason.contains("drifted during observation"))));
    assert!(adapter.list_committed()?.is_empty());
    assert!(adapter.open_pack_session()?.observe_remote_head_readonly()?.is_none());
    assert_eq!(pass(&adapter, &root, &files)?.packed_files, 2);
    let record = adapter.lookup_committed("a")?.unwrap();
    let dest = dir.path().join("cold");
    adapter.cold_read_committed(&record, &dest)?;
    assert_eq!(fs::read(dest)?, [vec![b'C'; STREAM_IO_BUF], vec![b'D'; STREAM_IO_BUF]].concat());
    Ok(())
}

#[cfg(unix)]
#[test]
fn pack_source_path_replacement_is_held() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let source = root.join("a");
    fs::write(&source, b"initial")?;
    let link = root.join("link");
    std::os::unix::fs::symlink(&source, &link)?;
    assert!(RouteHeldSource::open(root,"link",100).is_err());
    let replacement = root.join("other");
    fs::write(&replacement, b"changed")?;
    AFTER_FIRST_READ.set(Some(Box::new(move || fs::rename(replacement, source).unwrap())));
    let result = hold_local_source(root, &hash_b3(b"binding"), "a", 100);
    assert!(result.err().is_some_and(|e| e.to_string().contains("drifted during observation")));
    Ok(())
}

/// Actual loopback S3 pack publication, unchanged source fast path and
/// no-create adapter reprojection. No actual repository/account is involved.
#[cfg(windows)]
#[test]
fn actual_p6_checksum_only_reprojection_keeps_committed_pack_and_rejects_pending()->Result<()>{
    use cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility;
    let dir=tempfile::tempdir()?;let parent=dir.path().canonicalize()?;
    let root=parent.join("workspace");let state=parent.join("state");fs::create_dir(&root)?;fs::create_dir(&state)?;
    let(mut adapter,oracle)=fixture(&state)?;
    adapter.config.split=LargeFileSplitPolicyV2::new(adapter.config.binding.clone(),1,SplitSettingV2::Off,vec![])?;
    adapter.config.expected_split_revision=1;
    let adapter=Arc::new(adapter);let files=vec!["a".into(),"b".into()];
    fs::write(root.join("a"),b"fixture owned A")?;fs::write(root.join("b"),b"fixture owned B")?;
    assert_eq!(pass(&adapter,&root,&files)?.packed_files,2);
    let old=adapter.list_committed()?;assert_eq!(old.len(),2);
    let readiness=adapter.checksum_projection_readiness(&adapter.config)?;
    let before=oracle.lock().unwrap().pack_puts;
    let mut next=adapter.config.clone();
    next.split=next.split.checksum_change_draft(ExternalHashCompatibility::RcloneSha1OpenListSha256)?;
    next.expected_split_revision=next.split.revision();assert_eq!(next.expected_split_revision,2);
    let changed=Arc::new(P6SessionCatalogAdapter::reopen_checksum_projection(adapter.store.clone(),next.clone(),&state,adapter.master_key.clone(),true,readiness)?);
    let report=pass(&changed,&root,&files)?;
    assert_eq!(report.already_committed_files,2);assert_eq!(report.packed_files,0);assert_eq!(report.split_files,0);
    assert_eq!(changed.list_committed()?,old);assert_eq!(oracle.lock().unwrap().pack_puts,before,"checksum-only edit must not republish existing physical pack");
    let journal=changed.state_root.join("pack-session/s3-data-pack-journal/active-intent.json");
    fs::create_dir_all(journal.parent().unwrap())?;fs::write(&journal,b"unknown fixture intent")?;
    assert!(changed.checksum_projection_readiness(&next).is_err());
    assert!(P6SessionCatalogAdapter::reopen_checksum_projection(changed.store.clone(),next,&state,changed.master_key.clone(),true,readiness).is_err());
    assert_eq!(fs::read(&journal)?,b"unknown fixture intent");
    assert_eq!(oracle.lock().unwrap().pack_puts,before);Ok(())
}

#[cfg(windows)]
#[test]
fn receipted_catalog_actual_missing_or_replaced_root_is_never_recreated()->Result<()>{
    use cloudsync_base::managed_local_security as security;
    let t=tempfile::tempdir()?;let state=t.path().canonicalize()?.join("state");fs::create_dir(&state)?;
    let(adapter,oracle)=fixture(&state)?;
    let parent=security::wps_replace_directory_lease(&adapter.state_root)?;
    let root_id=cloudsync_base::model::ordinary_directory_full_identity_handle(&parent)?;let root_acl=security::wps_replace_directory_acl(&parent)?;
    let reopen=||P6SessionCatalogAdapter::open_receipted_route(adapter.store.clone(),adapter.config.clone(),&state,adapter.master_key.clone(),true,&root_id,&root_acl);
    let catalog=adapter.catalog_path();let before=oracle.lock().unwrap().mutation_request_counts();
    assert!(!catalog.exists());assert!(reopen().is_err());assert!(!catalog.exists());
    // Actual canonical metadata create-new, not a missing-catalog default.
    let exact=P6SessionCatalogAdapter::initial_catalog_bytes(&adapter.config)?;
    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&catalog)?;file.write_all(&exact)?;file.sync_all()?;drop(file);
    let attached=reopen()?;assert!(attached.list_committed()?.is_empty());
    let retained=adapter.state_root.join("retained-catalog.json");fs::rename(&catalog,&retained)?;
    assert!(attached.list_committed().is_err());assert!(attached.reserve_catalog_update(0).is_err());assert!(reopen().is_err());assert!(!catalog.exists());assert_eq!(fs::read(&retained)?,exact);
    fs::rename(&retained,&catalog)?;drop(parent);drop(attached);
    // Even a new same-name directory carrying byte-identical valid metadata is
    // not the former receipted native catalog root.
    let retained_root=state.join("retained-native-directory");fs::rename(&adapter.state_root,&retained_root)?;fs::create_dir(&adapter.state_root)?;fs::write(&catalog,&exact)?;
    assert!(reopen().is_err());assert_eq!(fs::read(retained_root.join("committed-catalog.json"))?,exact);assert_eq!(oracle.lock().unwrap().mutation_request_counts(),before);Ok(())
}

/// What a restarted process opens. It gets the keys that were derived before from the
/// same master key and parameters, because deriving them takes most of a small pass.
fn reopen(adapter: &P6SessionCatalogAdapter) -> Result<P6SessionCatalogAdapter> {
    let new = P6SessionCatalogAdapter::new_with_qualified(adapter.store.clone(), adapter.config.clone(),
        adapter.state_root.parent().unwrap(), adapter.master_key.clone(), true)?;
    if let Some(keys) = adapter.pack_keys.get() {
        let _ = new.pack_keys.set(keys.clone());
    }
    Ok(new)
}

fn write_pair(root: &Path, folder: &str) -> Result<Vec<String>> {
    fs::create_dir_all(root.join(folder))?;
    let files = vec![format!("{folder}/a"), format!("{folder}/b")];
    for name in &files {
        fs::write(root.join(name), name.as_bytes())?;
    }
    Ok(files)
}

#[test]
fn pack_catalog_reopens_with_single_and_legacy_validators() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("root");
    let (adapter, _) = fixture(&dir.path().join("state"))?;
    let adapter = Arc::new(adapter);
    let mut files = Vec::new();
    for i in 0..12 {
        files.extend(write_pair(&root, &format!("group{i:02}"))?);
    }
    assert_eq!(pass(&adapter, &root, &files)?.packed_files, 24);
    let fresh = reopen(&adapter)?;
    let records = fresh.list_committed()?;
    assert_eq!(records.len(), files.len());
    let (_, head) = fresh.open_pack_session()?.observe_remote_head_readonly()?.unwrap();
    assert_eq!(head.pack_etags.len(), 12);
    for r in &records {
        let CommittedLayoutPointer::DataPack { pack_id, pack_etags, .. } = &r.layout else { panic!() };
        assert_eq!(pack_etags.len(), 1, "{} copied unrelated validators", r.relative_path);
        assert_eq!(pack_etags[pack_id], head.pack_etags[pack_id]);
    }
    let out = dir.path().join("out");
    for r in [&records[0], records.last().unwrap()] {
        fresh.cold_read_committed(r, &out)?;
        assert_eq!(fs::read(&out)?, r.relative_path.as_bytes());
    }
    // Re-create the old last generation's full map on disk and bypass the cache.
    let mut cat: PersistedAdapterCatalog = read_json_bounded(&fresh.catalog_path())?;
    let last = files.last().unwrap();
    let CommittedLayoutPointer::DataPack { pack_etags, .. } = &mut cat.records.get_mut(last).unwrap().layout else { panic!() };
    *pack_etags = head.pack_etags;
    write_json_atomic_replace(&fresh.catalog_path(), &cat)?;
    let legacy = reopen(&fresh)?;
    legacy.cold_read_committed(&legacy.lookup_committed(last)?.unwrap(), &out)?;
    assert_eq!(fs::read(&out)?, last.as_bytes());
    Ok(())
}

#[test]
fn pack_catalog_capacity_holds_before_publish() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("root");
    let (adapter, oracle) = fixture(&dir.path().join("state"))?;
    let adapter = Arc::new(adapter);
    let files = write_pair(&root, "old")?;
    assert_eq!(pass(&adapter, &root, &files)?.packed_files, 2);
    let session = adapter.open_pack_session()?;
    let head = session.observe_remote_head_readonly()?;
    let puts = oracle.lock().unwrap().pack_puts;
    let path = adapter.catalog_path();
    let mut cat: PersistedAdapterCatalog = read_json_bounded(&path)?;
    // Fill the reader's budget exactly with synthetic revision-map padding.
    cat.pack_revisions.insert(String::new(), 1);
    let slack = MAX_JSON_FILE_BYTES as usize - serde_json::to_vec_pretty(&cat)?.len();
    cat.pack_revisions.remove("");
    cat.pack_revisions.insert("x".repeat(slack), 1);
    write_json_atomic_replace(&path, &cat)?;
    let before = fs::read(&path)?;
    assert_eq!(before.len() as u64, MAX_JSON_FILE_BYTES);
    let new_files = write_pair(&root, "new")?;
    let report = pass(&adapter, &root, &new_files)?;
    assert_eq!(oracle.lock().unwrap().pack_puts, puts, "catalog overflow after remote publish");
    assert_eq!(report.held_other, 2);
    assert!(report.file_outcomes.iter().all(|o| matches!(o, FileRouteOutcome::Held {
        hold: Hold::BatchLimit, reason, ..
    } if reason.contains("catalog") && reason.contains("16777216"))));
    assert_eq!(session.observe_remote_head_readonly()?, head);
    assert!(adapter.inspect_unresolved_hold()?.is_none());
    assert!(fs::read(&path)? == before);
    cat.pack_revisions.insert(hash_b3(b"overflow"), 1);
    assert!(write_json_atomic_replace(&path, &cat).is_err());
    assert!(fs::read(&path)? == before);
    assert_eq!(reopen(&adapter)?.list_committed()?.len(), 2);
    Ok(())
}

#[test]
fn pack_commit_needs_no_manifest_get_after_range_verification() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("root");
    let (adapter, oracle) = fixture(&dir.path().join("state"))?;
    let adapter = Arc::new(adapter);
    let files = write_pair(&root, "docs")?;
    oracle.lock().unwrap().fail_manifest_after_ranges = true;
    let first = pass(&adapter, &root, &files);
    oracle.lock().unwrap().fail_manifest_after_ranges = false;
    let fresh = Arc::new(reopen(&adapter)?);
    if let Err(e) = first {
        let retry = pass(&fresh, &root, &files);
        bail!("post-commit failure: {e}; after reopen: {retry:?}");
    }
    assert_eq!(first?.packed_files, 2);
    assert_eq!(oracle.lock().unwrap().pack_ranges, 2);
    assert_eq!(oracle.lock().unwrap().manifest_gets, 1); // immutable manifest readback only
    assert_eq!(pass(&fresh, &root, &files)?.already_committed_files, 2);
    let record = fresh.lookup_committed(&files[0])?.unwrap();
    let dest = dir.path().join("cold");
    fresh.cold_read_committed(&record, &dest)?;
    assert_eq!(fs::read(dest)?, files[0].as_bytes());
    Ok(())
}


#[cfg(windows)]
#[test]
fn direct_s3_prepared_remote_split_no_spool_and_source_fence() -> Result<()> {
    use cloudsync_formats::large_file_streaming_chunk::{
        self, CombinedTransformSpec, ExternalChunkFormat, LargeChunkManifestCodecV4,
        LargeScaleLimits, LargeSplitConfig, LargeSplitMode,
    };
    use crate::remote_store::direct_s3_pack_split::{SplitFaultBoundary, SplitPublishOutcome, SplitReopenStatus};
    use cloudsync_base::upload_source::{ContentDigest, StableUploadSource};

    // Both cases use the real loopback S3 request/response gate, not an
    // in-process head callback. Each fixture has a separately owned repo.
    for change_before_head in [false, true] {
        let dir=tempfile::tempdir()?;
        let (adapter,oracle)=fixture(&dir.path().join("state"))?;
        let root=dir.path().join("root");fs::create_dir_all(&root)?;
        let source=root.join("source.bin");
        let plain=(0..4*1024*1024+13).map(|i|(i%251) as u8).collect::<Vec<_>>();
        fs::write(&source,&plain)?;
        let expected=blake3::hash(&plain);
        let held=Arc::new(StableUploadSource::open(&source)?);
        let open=held.clone();let guard=held.clone();
        let (master,params)=adapter.require_key_material()?;
        let codec=LargeChunkManifestCodecV4::new(master,params,&adapter.config.binding,&adapter.config.repo_id)?;
        let limits=LargeScaleLimits::custom_bounded(16*1024*1024,16*1024*1024,1024,4*1024*1024,128,0)?;
        let mode=LargeSplitMode::Explicit(LargeSplitConfig{
            format:ExternalChunkFormat::rclone_default(None),
            threshold_bytes:1024*1024,part_bytes:1024*1024,
        });
        let prepared=large_file_streaming_chunk::prepare_remote_split_v4(
            "source.bin",transform::ExpectedLogical{len:plain.len() as u64,blake3:*expected.as_bytes()},
            CombinedTransformSpec::raw(),None,&mode,limits,&adapter.config.binding,&adapter.config.repo_id,&codec,
            move||Ok(open.open_reader()?),move||Ok(guard.verify_unchanged()?))?;
        let session=adapter.open_split_session()?;
        let head=session.head_key();
        let fence=||->Result<()> {
            if change_before_head {
                let mut file=OpenOptions::new().write(true).open(&source)?;
                file.write_all(b"changed source before head")?;file.sync_all()?;
            }
            held.verify_no_body_content(ContentDigest{bytes:plain.len() as u64,blake3:*expected.as_bytes()})?;
            Ok(())
        };
        let result=session.publish_remote_split_v4(&prepared,limits,&codec,SplitFaultBoundary::None,&fence);
        // The remote member payloads are verified and reside on our loopback
        // provider; no private local body/part collection is generated.
        for node in walkdir::WalkDir::new(&adapter.state_root) {
            let node=node?;
            let name=node.file_name().to_string_lossy();
            assert!(!name.starts_with("cs-p6-split-stage-")&&!name.ends_with(".part"),
                "unexpected local Split body: {}",node.path().display());
        }
        assert_eq!(fs::read_dir(&root)?.count(),1);
        {
            let state=oracle.lock().unwrap();
            let has_head=state.objects.keys().any(|key|key.ends_with(&head));
            assert_eq!(has_head,!change_before_head);
            assert!(state.objects.keys().any(|key|key.contains("/data-split/")));
        }
        if change_before_head {
            assert!(result.is_err(),"changed source must withhold remote head CAS");
            assert!(matches!(session.reopen_split_inspect()?,
                SplitReopenStatus::HeldAtManifest{..}),
                "the intent must be retained");
            assert!(session.resolve_interrupted()?.is_none());
            assert!(matches!(session.reopen_split_inspect()?,SplitReopenStatus::CleanIdle{..}));
            println!("DIRECT-S3-REMOTE-SPLIT source changed, actual loopback head withheld; no local body files");
        } else {
            let SplitPublishOutcome::Committed(receipt)=result? else{bail!("remote Split not committed")};
            assert_eq!(receipt.logical_blake3,expected.to_hex().to_string());
            assert_eq!(receipt.data_parts_count,5);
            let output=dir.path().join("cold.bin");
            let (restored,_)=session.cold_read_split_v4_to_path(Some(&receipt.envelope_seal),None,&codec,&output,limits)?;
            assert_eq!(restored.logical_bytes,plain.len() as u64);
            assert_eq!(fs::read(output)?,plain);
            println!("DIRECT-S3-REMOTE-SPLIT real conditional head+five parts+cold readback; no local body files");
        }
    }
    Ok(())
}
#[cfg(windows)]
#[test]
fn direct_s3_cold_v4_receipts_verify_actual_selected_markers_and_hold_missing_or_foreign()->Result<()>{
    use cloudsync_formats::large_file_streaming_chunk::{self,CombinedTransformSpec,ExternalChunkFormat,LargeChunkManifestCodecV4,LargeScaleLimits,LargeSplitConfig,LargeSplitMode,PhysicalMemberRole};
    use cloudsync_formats::large_file_chunk_policy::{ExternalHashCompatibility as C,SplitFormatV2 as F};
    use crate::remote_store::direct_s3_pack_split::{RemoteSplitGenerationEnvelope,SplitFaultBoundary,SplitPublishOutcome};
    use crate::remote_store::s3_data_pack_scope::HistoricalSeal;
    use cloudsync_base::upload_source::{ContentDigest,StableUploadSource};
    for (format,compat) in [(F::RcloneSimpleJson,C::Off),(F::RcloneSimpleJson,C::RcloneMd5OpenListSha256),(F::RcloneSimpleJson,C::RcloneSha1OpenListSha256),(F::OpenListFolder,C::RcloneMd5OpenListSha256)]{
        let dir=tempfile::tempdir()?;let(adapter,oracle)=fixture(&dir.path().join("state"))?;
        let root=dir.path().join("root");fs::create_dir_all(&root)?;let source=root.join("source.bin");
        let plain=(0..128*1024+13).map(|i|(i%251) as u8).collect::<Vec<_>>();fs::write(&source,&plain)?;
        let expected=blake3::hash(&plain);let held=Arc::new(StableUploadSource::open(&source)?);let open=held.clone();let guard=held.clone();
        let(master,params)=adapter.require_key_material()?;
        let codec=LargeChunkManifestCodecV4::new(master,params,&adapter.config.binding,&adapter.config.repo_id)?;
        let limits=LargeScaleLimits::custom_bounded(4*1024*1024,4*1024*1024,1024,1024*1024,128,0)?;
        let mode=LargeSplitMode::Explicit(LargeSplitConfig{format:ExternalChunkFormat::for_cloudsync(format,compat),threshold_bytes:64*1024,part_bytes:64*1024});
        let prepared=large_file_streaming_chunk::prepare_remote_split_v4("source.bin",transform::ExpectedLogical{len:plain.len() as u64,blake3:*expected.as_bytes()},CombinedTransformSpec::raw(),None,&mode,limits,&adapter.config.binding,&adapter.config.repo_id,&codec,move||Ok(open.open_reader()?),move||Ok(guard.verify_unchanged()?))?;
        let session=adapter.open_split_session()?;
        let SplitPublishOutcome::Committed(receipt)=session.publish_remote_split_v4(&prepared,limits,&codec,SplitFaultBoundary::None,&||Ok(held.verify_no_body_content(ContentDigest{bytes:plain.len() as u64,blake3:*expected.as_bytes()})?))? else{bail!("owned fixture split did not commit")};
        let seal=receipt.envelope_seal;
        let env_suffix=format!("/generations/{:020}/{}",seal.generation,seal.digest);
        let(env_key,env)= {let state=oracle.lock().unwrap();let(key,(bytes,_))=state.objects.iter().find(|(k,_)|k.ends_with(&env_suffix)).context("actual owned envelope absent")?;
            (key.clone(),serde_json::from_slice::<RemoteSplitGenerationEnvelope>(bytes)?)};
        let marker=env.members.iter().find(|m|m.role==PhysicalMemberRole::CommitMarker).context("declared fixture marker absent")?.clone();
        let marker_key=format!("/fixture/route/{}",marker.s3_key);
        let (saved,mutations,before)={let state=oracle.lock().unwrap();(state.objects[&marker_key].clone(),state.mutation_request_counts(),state.split_get_keys.len())};
        if compat==C::Off{
            oracle.lock().unwrap().objects.remove(&marker_key);
        }
        let good=dir.path().join("read.bin");
        let(out,_)=session.cold_read_split_v4_to_path(Some(&seal),None,&codec,&good,limits)?;
        assert_eq!(fs::read(good)?,plain);
        {let state=oracle.lock().unwrap();let calls=state.split_get_keys[before..].iter().filter(|k|*k==&marker_key).count();
            assert_eq!(calls,usize::from(compat!=C::Off));assert_eq!(state.mutation_request_counts(),mutations);}
        assert_eq!(out.marker_count,usize::from(compat!=C::Off));
        assert_eq!(out.physical_members.iter().filter(|m|m.role==PhysicalMemberRole::CommitMarker).count(),usize::from(compat!=C::Off));
        if compat==C::Off{continue}
        assert!(out.physical_members.iter().any(|m|m.role==PhysicalMemberRole::CommitMarker&&m.blake3==marker.blake3&&m.relative_path==marker.relative_path));
        let reject=|tag:&str,target:&HistoricalSeal|->Result<()>{let output=dir.path().join(tag);assert!(session.cold_read_split_v4_to_path(Some(target),None,&codec,&output,limits).is_err(),"bad marker unexpectedly admitted: {tag}");assert!(!output.exists());Ok(())};
        oracle.lock().unwrap().objects.remove(&marker_key);reject("missing.bin",&seal)?;
        oracle.lock().unwrap().objects.insert(marker_key.clone(),(saved.0.clone(),"\"different-etag\"".into()));reject("drift-etag.bin",&seal)?;
        let mut damaged=saved.0.clone();damaged[0]^=1;
        oracle.lock().unwrap().objects.insert(marker_key.clone(),(damaged,saved.1.clone()));reject("drift-body.bin",&seal)?;
        oracle.lock().unwrap().objects.insert(marker_key.clone(),saved.clone());
        // A separately sealed synthetic envelope names a foreign physical
        // marker with exactly the original bytes/ETag. The authentic V4
        // manifest still names the original deterministic proposal member.
        let mut foreign=env.clone();let item=foreign.members.iter_mut().find(|m|m.role==PhysicalMemberRole::CommitMarker).unwrap();
        item.s3_key=format!("{}/proposals/foreign/members/000000-{}",session.namespace(),item.blake3);
        let foreign_marker=format!("/fixture/route/{}",item.s3_key);
        let bytes=serde_json::to_vec(&foreign)?;let digest=blake3::hash(&bytes).to_hex().to_string();
        let foreign_seal=HistoricalSeal{generation:seal.generation,digest:digest.clone(),bytes:bytes.len() as u64,etag:"\"foreign-envelope\"".into()};
        let foreign_env=format!("{}{}",env_key.strip_suffix(&seal.digest).context("owned envelope suffix")?,digest);
        let before={let mut state=oracle.lock().unwrap();state.objects.insert(foreign_marker.clone(),saved);state.objects.insert(foreign_env,(bytes,foreign_seal.etag.clone()));state.split_get_keys.len()};
        reject("foreign.bin",&foreign_seal)?;
        let state=oracle.lock().unwrap();assert!(!state.split_get_keys[before..].contains(&foreign_marker),"foreign marker must be rejected before its GET");assert_eq!(state.mutation_request_counts(),mutations);
    }
    Ok(())
}

#[cfg(windows)]
#[test]
fn split_files_with_the_three_checksum_marks_of_older_builds_are_read_by_their_blake3()->Result<()>{
    use cloudsync_formats::large_file_streaming_chunk::{self,CombinedTransformSpec,ExternalChunkFormat,LargeChunkManifestCodecV4,LargeScaleLimits,LargeSplitConfig,LargeSplitMode,PhysicalMemberRole};
    use cloudsync_formats::large_file_chunk_policy::{ExternalHashCompatibility as C,SplitFormatV2 as F};
    use crate::remote_store::direct_s3_pack_split::{RemoteSplitGenerationEnvelope,SplitFaultBoundary,SplitPublishOutcome};
    use crate::remote_store::s3_data_pack_scope::HistoricalSeal;
    use cloudsync_base::upload_source::{ContentDigest,StableUploadSource};
    let dir=tempfile::tempdir()?;let(adapter,oracle)=fixture(&dir.path().join("state"))?;
    let root=dir.path().join("root");fs::create_dir_all(&root)?;let source=root.join("source.bin");
    let plain=(0..128*1024+13).map(|i|(i%251) as u8).collect::<Vec<_>>();fs::write(&source,&plain)?;
    let expected=blake3::hash(&plain);let held=Arc::new(StableUploadSource::open(&source)?);let open=held.clone();let guard=held.clone();
    let(master,params)=adapter.require_key_material()?;
    let codec=LargeChunkManifestCodecV4::new(master,params,&adapter.config.binding,&adapter.config.repo_id)?;
    let limits=LargeScaleLimits::custom_bounded(4*1024*1024,4*1024*1024,1024,1024*1024,128,0)?;
    let mode=LargeSplitMode::Explicit(LargeSplitConfig{format:ExternalChunkFormat::for_cloudsync(F::OpenListFolder,C::RcloneMd5OpenListSha256),threshold_bytes:64*1024,part_bytes:64*1024});
    let prepared=large_file_streaming_chunk::prepare_remote_split_v4("source.bin",transform::ExpectedLogical{len:plain.len() as u64,blake3:*expected.as_bytes()},CombinedTransformSpec::raw(),None,&mode,limits,&adapter.config.binding,&adapter.config.repo_id,&codec,move||Ok(open.open_reader()?),move||Ok(guard.verify_unchanged()?))?;
    let session=adapter.open_split_session()?;
    let SplitPublishOutcome::Committed(receipt)=session.publish_remote_split_v4(&prepared,limits,&codec,SplitFaultBoundary::None,&||Ok(held.verify_no_body_content(ContentDigest{bytes:plain.len() as u64,blake3:*expected.as_bytes()})?))? else{bail!("owned fixture split did not commit")};
    let seal=receipt.envelope_seal;
    let env_suffix=format!("/generations/{:020}/{}",seal.generation,seal.digest);
    let(env_key,env)={let state=oracle.lock().unwrap();let(key,(bytes,_))=state.objects.iter().find(|(k,_)|k.ends_with(&env_suffix)).context("actual owned envelope absent")?;
        (key.clone(),serde_json::from_slice::<RemoteSplitGenerationEnvelope>(bytes)?)};
    // The same parts, sealed as the older builds did: the layout without a
    // chosen checksum, MD5 and SHA1 of the stored bytes, and one mark per checksum.
    let old_form=|marks:&[String]|->Result<HistoricalSeal>{
        let mut manifest=codec.open(&env.sealed_manifest_v4,limits)?;let mut env=env.clone();
        let LargeSplitMode::Explicit(LargeSplitConfig{format:ExternalChunkFormat::OpenListFolder{checksum_marker,..},..})=&mut manifest.split_mode else{bail!("fixture layout")};
        *checksum_marker=None;
        manifest.data_group.wire_md5="1".repeat(32);manifest.data_group.wire_sha1="2".repeat(40);
        let sealed=manifest.data_group.members.iter().position(|m|m.role==PhysicalMemberRole::CommitMarker).context("fixture mark")?;
        ensure!(sealed+1==manifest.data_group.members.len()&&env.members.len()==sealed+1,"fixture mark is the last member");
        let(mark,object)=(manifest.data_group.members.remove(sealed),env.members.remove(sealed));
        let folder=mark.relative_path.split_once('/').context("fixture folder")?.0.to_owned();
        for (i,name) in marks.iter().enumerate(){
            let(mut mark,mut object)=(mark.clone(),object.clone());
            mark.relative_path=format!("{folder}/{name}");object.relative_path=mark.relative_path.clone();
            object.s3_key=format!("{}/proposals/{}/members/{:06}-{}",session.namespace(),env.proposal_id,sealed+i,object.blake3);
            manifest.data_group.members.push(mark);env.members.push(object);
        }
        env.sealed_manifest_v4=codec.seal(&manifest,limits)?;
        let bytes=serde_json::to_vec(&env)?;let digest=blake3::hash(&bytes).to_hex().to_string();
        let old=HistoricalSeal{generation:seal.generation,digest:digest.clone(),bytes:bytes.len() as u64,etag:"\"older-build\"".into()};
        let key=format!("{}{digest}",env_key.strip_suffix(&seal.digest).context("owned envelope suffix")?);
        oracle.lock().unwrap().objects.insert(key,(bytes,old.etag.clone()));Ok(old)
    };
    let names=[format!("hash_md5_{}.cschunk","1".repeat(32)),format!("hash_sha1_{}.cschunk","2".repeat(40)),format!("hash_sha256_{}.cschunk","3".repeat(64))];
    let old=old_form(&names)?;
    let mutations=oracle.lock().unwrap().mutation_request_counts();
    let good=dir.path().join("read.bin");
    session.cold_read_split_v4_to_path(Some(&old),None,&codec,&good,limits)?;
    assert_eq!(fs::read(good)?,plain);
    let reject=|tag:&str,target:&HistoricalSeal|{let output=dir.path().join(tag);assert!(session.cold_read_split_v4_to_path(Some(target),None,&codec,&output,limits).is_err(),"{tag}");assert!(!output.exists());};
    reject("two-marks.bin",&old_form(&names[..2])?);
    // The checksums in the names prove nothing: a changed part is refused by its BLAKE3.
    let part=env.members.iter().find(|m|m.role==PhysicalMemberRole::DataChunk).context("fixture part")?;
    oracle.lock().unwrap().objects.get_mut(&format!("/fixture/route/{}",part.s3_key)).context("stored part")?.0[0]^=1;
    reject("changed-part.bin",&old);
    assert_eq!(oracle.lock().unwrap().mutation_request_counts(),mutations);
    Ok(())
}

#[path = "direct_s3_maintenance_tests.rs"]
mod maintenance;


// Large synthetic metadata only. Seed a sealed authenticated ReferenceManifest
// and exact settled local baseline in the existing owned HTTP oracle; no
// pack object or user payload is created/read. This measures page costs,
// NOT a product history mutation, restore qualification or physical GC.
#[test]
fn reference_readonly_large_authenticated_metadata_pages_owned_loopback()->Result<()>{
    use cloudsync_formats::immutable_pack::{self,Domain,Format,Identity,Placement,PackClass,PackInfo,Entry,Manifest};
    use cloudsync_formats::immutable_pack::reference_lifecycle::{ReferenceClass,ReferenceManifest,PackReferenceCatalog,MemberReference};
    use cloudsync_formats::immutable_pack::reference_readonly::{ReferencePageQuery as Q,ReferenceMetadataRow as R,take_reference_page_work};
    use crate::remote_store::s3_data_pack_scope::{Head,HistoricalSeal};
    use crate::remote_store::direct_s3_pack_split::PackBaselineRecord;
    use std::collections::{BTreeMap,BTreeSet};
    use std::time::Instant;
    let dir=tempfile::tempdir()?;
    let(adapter,oracle)=fixture(dir.path())?;
    let codec=adapter.pack_codec()?;
    let binding=pack_binding(&adapter.config.binding)?;
    let parent=hash_b3(b"large metadata parent");
    let directory=hash_b3(b"large metadata directory");
    let pack_id=hash_b3(b"synthetic pack descriptor only, no payload present");
    let total_history=1500usize;
    let total_groups=128usize;
    let refs_count=total_history+2*total_groups;
    let pack=PackInfo{domain:Domain::Data,class:PackClass{domain:Domain::Data,binding_id:binding.clone(),parent_id:parent.clone(),
        directory_id:Some(directory.clone()),policy_revision:1,key_version:None,encrypted:false,temperature:1},
        id:pack_id.clone(),len:(refs_count*4+128) as u64,payload_len:(refs_count*4) as u64};
    let mut refs=Vec::with_capacity(refs_count);
    let mut claimed=BTreeSet::new();
    let mut add=|id:String,revision:u64,relative:String,class:ReferenceClass|{
        let label=format!("{id}/{revision}");
        let digest=hash_b3(label.as_bytes());
        claimed.insert(id.clone());
        let offset=(refs.len()*4) as u64;
        refs.push(MemberReference{relative,class,member:Entry{identity:Identity{logical_id:id,source_version:digest.clone(),
            logical_revision:revision,binding_id:binding.clone(),directory_id:directory.clone(),policy_revision:1,domain:Domain::Data,
            format:Format::Raw,encrypted:false,key_version:None,plain_len:4,plain_digest:digest.clone()},
            placement:Placement{parent_id:parent.clone(),temperature:1},pack_id:pack_id.clone(),offset,stored_len:4,stored_digest:digest}});
    };
    for i in 0..15{
        let id=hash_b3(format!("history-{i:03}").as_bytes());
        for rev in 1..=100{add(id.clone(),rev,format!("history/file-{i:03}.bin"),ReferenceClass::History);}
    }
    for i in 0..total_groups{
        let id=hash_b3(format!("trash-{i:03}").as_bytes());
        let group_id=hash_b3(format!("group-{i:03}").as_bytes());
        for rev in 1..=2{add(id.clone(),rev,format!("trash/file-{i:03}.bin"),ReferenceClass::Trash{group_id:group_id.clone(),was_current:rev==2});}
    }
    drop(add);
    let packs=BTreeMap::from([(pack.id.clone(),pack)]);
    let generation=2;
    let manifest=Manifest{generation,binding_id:binding.clone(),entries:BTreeMap::new(),packs,tombstones:BTreeMap::new()};
    let refs=PackReferenceCatalog::from_complete_observation(binding.clone(),generation,generation,refs,claimed,&manifest.packs,true)?;
    let combined=ReferenceManifest::new(manifest,refs)?;
    let sealed=codec.seal_reference_manifest(&combined)?;
    // Every page reads and checks the whole list, so its time grows with the square.
    ensure!(sealed.len()>1024*1024,"fixture must exceed one range of a cold read");
    ensure!(sealed.len()<=16*1024*1024,"large fixture within existing metadata limit");
    let seal=HistoricalSeal{generation,digest:hash_b3(&sealed),bytes:sealed.len() as u64,etag:"\"large-manifest-v2\"".into()};
    let pack_etags=BTreeMap::from([(pack_id,"\"synthetic-descriptor-only\"".into())]);
    let wire=RemoteDataPackHeadWire{schema:1,domain:"data-pack-v1".into(),repo_id:adapter.config.repo_id.clone(),binding_id:binding.clone(),
        generation,manifest:seal.clone(),predecessor_head_etag:Some("\"synthetic-prior\"".into()),
        predecessor_manifest_digest:Some(hash_b3(b"synthetic prior metadata")),pack_etags:pack_etags.clone(),reference_schema:Some(2)};
    let raw=wire.bounded_bytes()?;
    let head=Head{etag:"\"large-head-v2\"".into(),pointer_digest:hash_b3(&raw),pointer_bytes:raw.len() as u64,manifest:seal.clone()};
    ensure!(head.valid(),"synthetic metadata head valid");
    let namespace=format!("/fixture/route/data-pack/{binding}/{}",adapter.config.repo_id);
    {let mut o=oracle.lock().unwrap();
     o.objects.insert(format!("{namespace}/head"),(raw,head.etag.clone()));
     o.objects.insert(format!("{namespace}/generations/{generation:020}/{}",seal.digest),(sealed,seal.etag.clone()));
     assert_eq!(o.objects.len(),2,"only authenticated metadata objects, no pack payload");}
    let mut catalog=PersistedAdapterCatalog::default();catalog.schema=ROUTE_CATALOG_SCHEMA;
    catalog.binding_digest=binding;catalog.repo_id=adapter.config.repo_id.clone();
    write_json_atomic_replace(&adapter.catalog_path(),&catalog)?;
    let journal=adapter.pack_state_dir().join("s3-data-pack-journal");fs::create_dir_all(&journal)?;
    let baseline=PackBaselineRecord{schema:1,proposal_id:hash_b3(b"synthetic metadata fixture"),generation,head:head.clone(),
        pack_etags,committed_logical_ids:Vec::new()};
    write_json_atomic_replace(&journal.join("latest-baseline.json"),&baseline)?;
    let owner_scope=hash_b3(b"owned metadata large fixture scope");
    let all=cloudsync_base::allow_roots::Selection::All;
    let snapshot=||{let o=oracle.lock().unwrap();(o.reference_page_head_stats,o.reference_page_head_gets,o.manifest_gets,o.reference_page_pack_gets,o.puts,o.deletes.len())};
    let observe=|query:&Q,cursor:Option<&str>,limit:u16,label:&str|->Result<_>{
        let before=snapshot();let t=Instant::now();
        let page=adapter.observe_reference_page(&adapter.config,&all,&owner_scope,query,cursor,limit)?.context("actual reference large page absent")?;
        let work=take_reference_page_work().context("actual reference page counters missing")?;
        let after=snapshot();
        assert_eq!((after.0-before.0,after.1-before.1,after.2-before.2),(2,2,1),"exact per-page readback envelope");
        assert_eq!((after.3-before.3,after.4-before.4,after.5-before.5),(0,0,0),"no pack body, writes or deletion");
        assert_eq!(work.census_records,refs_count);assert_eq!(work.census_groups,total_groups);
        assert!(work.candidate_rows<=limit as usize+1);
        // Optimized second-stage projection only; complete global census and
        // authenticated HTTP/local fences are still asserted above.
        match label{
            "history-first"|"history-next"|"history-late"=>{
                assert_eq!(work.count_visits,0);
                // Complete census locates exact authenticated cursor raw
                // offset; no second replay from beginning. At most this
                // page's rows plus all non-history refs can be scanned.
                assert!(work.projection_visits<=limit as usize+1+2*total_groups);
            },
            "logical-filter"|"logical-filter-next"=>{
                assert_eq!(work.count_visits,100);
                assert!(work.projection_visits<=100);
            },
            "logical-detail"=>{
                assert_eq!(work.count_visits,100);
                assert_eq!(work.projection_visits,1);
            },
            "trash-last-member-first"|"trash-last-member-next"=>{
                assert_eq!(work.count_visits,0);
                assert!(work.projection_visits<=2);
                assert_eq!(work.group_token_checks,total_groups,"single last group-token lookup");
            },
            _=>{},
        }
        assert!(!page.content_preview_qualified&&!page.restore_qualified&&!page.permanent_delete_qualified);

        assert_eq!((page.selected_history_versions,page.selected_trash_groups,page.selected_trash_members),(total_history,total_groups,2*total_groups));
        println!("REFERENCE_PAGE_METADATA label={label} elapsed_ms={} head_stats=2 head_gets=2 manifest_gets=1 pack_gets=0 work={work:?} rows={}",t.elapsed().as_millis(),page.rows.len());
        Ok(page)
    };
    let q=Q::HistoryVersions{logical_id:None};
    let mut first=observe(&q,None,128,"history-first")?;
    assert_eq!(first.rows.len(),128);
    let mut observed=first.rows.len();let mut previous=first.rows.last().cloned();
    // Traverse every true cursor, never manufacture a late offset. Same
    // logical revision order is exact independent of timestamp.
    while let Some(cursor)=first.next_cursor.clone(){
        let label=if observed+128>=total_history{"history-late"}else{"history-next"};
        let next=observe(&q,Some(&cursor),128,label)?;
        if let (Some(R::HistoryVersion{logical_id:a,revision:ar,..}),Some(R::HistoryVersion{logical_id:b,revision:br,..}))=(previous.as_ref(),next.rows.first()){
            assert!((a,ar)<(b,br));
        }
        observed+=next.rows.len();previous=next.rows.last().cloned();first=next;
    }
    assert_eq!(observed,total_history);
    let id=hash_b3(b"history-007");
    let q=Q::HistoryVersions{logical_id:Some(id.clone())};
    let page=observe(&q,None,32,"logical-filter")?;
    assert_eq!(page.rows.len(),32);
    assert!(page.rows.iter().enumerate().all(|(i,r)|matches!(r,R::HistoryVersion{logical_id,revision,..} if logical_id==&id&&*revision==i as u64+1)));
    let Some(R::HistoryVersion{logical_id,version_token,..})=page.rows.last()else{bail!("exact logical history row missing")};
    let selected=observe(&Q::HistoryMember{logical_id:logical_id.clone(),version_token:version_token.clone()},None,1,"logical-detail")?;
    assert_eq!(selected.rows,vec![page.rows.last().unwrap().clone()]);
    let cursor=page.next_cursor.as_deref().context("filter next cursor")?;
    let next=observe(&q,Some(cursor),32,"logical-filter-next")?;
    assert!(matches!(next.rows.first(),Some(R::HistoryVersion{revision:33,..})));
    assert!(adapter.observe_reference_page(&adapter.config,&all,&hash_b3(b"foreign owner"),&q,Some(cursor),32).is_err());
    assert!(adapter.observe_reference_page(&adapter.config,&all,&owner_scope,&Q::HistoryVersions{logical_id:None},Some(cursor),32).is_err());
    let excluded=cloudsync_base::allow_roots::Selection::Only(vec!["trash".into()]);
    assert!(adapter.observe_reference_page(&adapter.config,&excluded,&owner_scope,&q,Some(cursor),32).is_err());
    let groups=observe(&Q::TrashGroups,None,128,"trash-groups")?;
    assert_eq!(groups.rows.len(),128);
    let Some(R::TrashGroup{group_token,recycled_unix_ms,stored_bytes,..})=groups.rows.last()else{bail!("late group metadata missing")};
    assert!(recycled_unix_ms.is_none()&&stored_bytes.is_none());
    let members=observe(&Q::TrashMembers{group_token:group_token.clone()},None,1,"trash-last-member-first")?;
    assert_eq!(members.rows.len(),1);
    let second=observe(&Q::TrashMembers{group_token:group_token.clone()},members.next_cursor.as_deref(),1,"trash-last-member-next")?;
    assert!(matches!(second.rows.as_slice(),[R::TrashMember{was_current:true,revision:2,..}]));
    // Change only the remote head validator, without changing selected metadata.
    // Exact old local baseline/token must fail closed, never return stale rows.
    {let mut o=oracle.lock().unwrap();o.objects.get_mut(&format!("{namespace}/head")).context("fixture head missing")?.1="\"changed-head\"".into();}
    assert!(adapter.observe_reference_page(&adapter.config,&all,&owner_scope,&q,Some(cursor),32).is_err());
    let o=oracle.lock().unwrap();assert_eq!(o.objects.len(),2);assert_eq!(o.reference_page_pack_gets,0);assert_eq!(o.puts,0);assert!(o.deletes.is_empty());
    Ok(())
}
