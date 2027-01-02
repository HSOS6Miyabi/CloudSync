// Test-only fixed loopback transport, no provider registration, credentials or
// original-file operation. It validates a single contiguous range per request.
use super::*;
use cloudsync_base::{allow_roots::Binding,managed_local_security as security};
use crate::local_managed_repository::{Authority,LocalManagedRepository};
use cloudsync_formats::repository_key_codec::{KeySuite,PublicParameters};
use std::{io::{Cursor,Read,Write},net::{TcpListener,TcpStream},path::PathBuf,
    sync::{Arc,Mutex,atomic::{AtomicBool,AtomicU8,Ordering}},time::Duration,cell::RefCell};

fn h(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
struct Grant{root:PathBuf,binding:Binding,repo:String}
impl Authority for Grant{
 fn root(&self,b:&Binding,r:&str,p:&Path)->bool{b==&self.binding&&r==self.repo&&p==self.root}
 fn local_atomic(&self,p:&Path)->bool{p==self.root&&security::local_ntfs(p).is_ok()}
 fn create_repository_root(&self,p:&Path)->Result<()>{ensure!(p==self.root&&!p.exists(),"fixture root mismatch");security::create_private(p)}
 fn all_packs(&self,b:&Binding)->bool{b==&self.binding}
}
struct Index(BTreeMap<String,CurrentPreview>);
impl AuthorizedPreviewIndex for Index{
 fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{self.0.get(path).filter(|c|&c.profile==p).cloned()}
}
fn fixture_png(mut seed:u64)->Result<Vec<u8>>{
 let im=image::RgbaImage::from_fn(256,256,|_,_|{seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;
    image::Rgba((seed as u32).to_le_bytes())});
 let mut out=Cursor::new(Vec::new());
 image::DynamicImage::ImageRgba8(im).write_to(&mut out,image::ImageFormat::Png)?;
 Ok(out.into_inner())
}
const TOKEN:&str="synthetic-preview-http-only-fixed-token";
#[derive(Clone,Debug)]
struct Offer{key:String,range:String,status:u16,offered:usize}
#[derive(Clone,Debug)]
struct ReadLog{key:String,range:String,status:u16,consumed:usize}
struct OwnServer{url:String,stop:Arc<AtomicBool>,mode:Arc<AtomicU8>,log:Arc<Mutex<Vec<Offer>>>,thread:Option<std::thread::JoinHandle<()>>}
impl Drop for OwnServer{
 fn drop(&mut self){self.stop.store(true,Ordering::SeqCst);if let Some(t)=self.thread.take(){let _=t.join();}}
}
fn serve_one(mut s:TcpStream,objects:&BTreeMap<String,Vec<u8>>,mode:u8,log:&Mutex<Vec<Offer>>)->Result<()>{
 // Keep listener polling independent from bounded, blocking connection IO on Windows.
 s.set_nonblocking(false)?;
 s.set_read_timeout(Some(Duration::from_secs(2)))?;s.set_write_timeout(Some(Duration::from_secs(2)))?;
 let mut input=Vec::new();let mut b=[0u8;1];
 while input.len()<8192{if s.read(&mut b)?==0{break}input.push(b[0]);if input.ends_with(b"\r\n\r\n"){break}}
 ensure!(input.ends_with(b"\r\n\r\n"),"fixture request bounds");
 let text=std::str::from_utf8(&input)?;let mut lines=text.split("\r\n");
 let head=lines.next().context("request")?;let parts:Vec<_>=head.split_whitespace().collect();
 ensure!(parts.len()==3&&parts[0]=="GET","fixture method");
 let key=parts[1].to_owned();let mut range=String::new();let mut auth=false;
 for line in lines{if let Some((k,v))=line.split_once(':'){
    if k.eq_ignore_ascii_case("range"){ensure!(range.is_empty(),"multiple range headers");range=v.trim().into()}
    if k.eq_ignore_ascii_case("authorization"){auth=v.trim()==format!("Bearer {TOKEN}")}
 }}
 let Some(data)=objects.get(&key).filter(|_|auth) else{
    log.lock().unwrap().push(Offer{key,range,status:404,offered:0});
    s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;return Ok(())
 };
 if key=="/manifest/1"{
    ensure!(range.is_empty(),"unexpected manifest range");
    log.lock().unwrap().push(Offer{key,range,status:200,offered:data.len()});
    write!(s,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",data.len())?;
    s.write_all(data)?;return Ok(())
 }
 let (a,z)=range.strip_prefix("bytes=").and_then(|x|x.split_once('-')).context("single range")?;
 let a:usize=a.parse()?;let z:usize=z.parse()?;
 ensure!(a<=z&&z<data.len(),"fixture range");
 let correct=&data[a..=z];
 let status=if mode==1{200}else{206};
 let mut body=if mode==1{data.clone()}else{correct.to_vec()};
 if mode==2{body.pop();}else if mode==3{body.push(0x55);}
 let start=if mode==4{a+1}else{a};
 log.lock().unwrap().push(Offer{key,range,status,offered:body.len()});
 // Deliberately no Content-Length in short/extra cases: actual body read cap
 // rather than a declared length must detect both.
 if status==200{write!(s,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len())?;}
 else{
    write!(s,"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\n",start,z,data.len())?;
    if mode==0||mode==4{write!(s,"Content-Length: {}\r\n",body.len())?;}
    write!(s,"Connection: close\r\n\r\n")?;
 }
 // Ignored-range clients may close before consuming the offered body.
 let _=s.write_all(&body);Ok(())
}
impl OwnServer{
 fn start(objects:BTreeMap<String,Vec<u8>>)->Result<Self>{
    let listener=TcpListener::bind(("127.0.0.1",0))?;listener.set_nonblocking(true)?;
    let url=format!("http://{}",listener.local_addr()?);
    let stop=Arc::new(AtomicBool::new(false));let mode=Arc::new(AtomicU8::new(0));let log=Arc::new(Mutex::new(Vec::new()));
    let (a,b,c)=(stop.clone(),mode.clone(),log.clone());
    let thread=std::thread::spawn(move||{while !a.load(Ordering::SeqCst){
       match listener.accept(){Ok((s,_))=>{let _=serve_one(s,&objects,b.load(Ordering::SeqCst),&c);}
       Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),Err(_)=>break}
    }});
    Ok(Self{url,stop,mode,log,thread:Some(thread)})
 }
 fn reset(&self,mode:u8){self.log.lock().unwrap().clear();self.mode.store(mode,Ordering::SeqCst);}
}
struct HttpFixture{
 client:reqwest::blocking::Client,url:String,binding:String,folder:String,
 manifest_len:u64,manifest_hash:String,spans:BTreeMap<(String,u64,u64),PackInfo>,
 log:RefCell<Vec<ReadLog>>,
}
impl HttpFixture{
 fn get(&self,key:&str,extent:Option<(u64,u64,u64)>,len:u64)->Result<Vec<u8>>{
    let mut req=self.client.get(format!("{}{}",self.url,key)).bearer_auth(TOKEN).header(reqwest::header::ACCEPT_ENCODING,"identity");
    let range=if let Some((off,n,_))=extent{let end=off.checked_add(n).context("range")?-1;let text=format!("bytes={off}-{end}");req=req.header(reqwest::header::RANGE,text.clone());text}else{String::new()};
    let mut response=req.send()?;let status=response.status().as_u16();
    let pos=self.log.borrow().len();self.log.borrow_mut().push(ReadLog{key:key.into(),range,status,consumed:0});
    ensure!(response.headers().get(reqwest::header::CONTENT_ENCODING).is_none_or(|v|v.to_str().ok()==Some("identity")),"unexpected encoding");
    if let Some((off,n,total))=extent{
       ensure!(status==206,"range not honored");
       let end=off.checked_add(n).context("range")?-1;let expected=format!("bytes {off}-{end}/{total}");
       ensure!(response.headers().get(reqwest::header::CONTENT_RANGE).and_then(|v|v.to_str().ok())==Some(expected.as_str()),"content range mismatch");
    }else{ensure!(status==200,"manifest status");}
    if let Some(cl)=response.headers().get(reqwest::header::CONTENT_LENGTH){ensure!(cl.to_str()?.parse::<u64>()?==len,"declared length mismatch")}
    ensure!(len<=16*1024*1024+65536,"fixture body bound");
    let mut body=Vec::new();let read=(&mut response).take(len.checked_add(1).context("read bound")?).read_to_end(&mut body);
    self.log.borrow_mut()[pos].consumed=body.len();read?;
    ensure!(body.len() as u64==len,"actual response length mismatch");Ok(body)
 }
}
impl PackStore for HttpFixture{
 fn permits_binding(&self,b:&str)->bool{b==self.binding}
 fn permits(&self,b:&str,d:&str)->bool{b==self.binding&&d==self.folder}
 fn create_immutable(&self,_:&PackInfo,_:&Path)->Result<()>{anyhow::bail!("read only fixture")}
 fn publish_manifest(&self,_:u64,_:&[u8])->Result<()>{anyhow::bail!("read only fixture")}
 fn read_manifest(&self,g:u64)->Result<Vec<u8>>{
    ensure!(g==1,"fixture generation");let bytes=self.get("/manifest/1",None,self.manifest_len)?;
    ensure!(h(&bytes)==self.manifest_hash,"manifest identity");Ok(bytes)
 }
 fn read_range(&self,p:&PackInfo,off:u64,len:u64)->Result<Vec<u8>>{
    ensure!(self.spans.get(&(p.id.clone(),off,len))==Some(p)&&p.class.directory_id.as_ref()==Some(&self.folder)&&len<=1024*1024,"explicit fixture range unavailable");
    self.get(&format!("/pack/{}",p.id),Some((off,len,p.len)),len)
 }
}
#[test]
fn first_folder_encrypted_viewport_real_http_contiguous_ranges_bounded_body()->Result<()>{
 first_folder_http_fixture(immutable_pack::DEFAULT_PREVIEW_SOFT,false)
}
#[test]
fn repeated_permuted_and_gapped_viewport_exact_range_budget()->Result<()>{
 // Larger supported target fits three ~256KiB records in one pack.
 first_folder_http_fixture(immutable_pack::DEFAULT_PREVIEW_HARD,true)
}
fn first_folder_http_fixture(target:usize,repeat_gap:bool)->Result<()>{
 ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"synthetic scope required");
 let parent=std::env::temp_dir().canonicalize()?;security::local_ntfs(&parent)?;
 let unique=tempfile::tempdir_in(&parent)?;let root=unique.path().canonicalize()?.join("private");
 security::create_private(&root)?;
 let repo_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
 let repo_id=h(b"synthetic first folder HTTP");let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("binding"))?;
 let grant=Grant{root:repo_path.clone(),binding:binding.clone(),repo:repo_id.clone()};
 let store=LocalManagedRepository::initialize(&repo_path,binding.clone(),&repo_id,&grant)?;
 let key=KeySuite::new("synthetic first folder key only",&PublicParameters{scheme:1,salt:[73;32],key_version:1},&binding)?;
 let binding_id=cloudsync_formats::repository_key_codec::pack_binding(&binding)?;
 let profile=ProfileBinding{profile:"fixture-b".into(),root_identity:"fixture-root-b".into()};
 let folder_a=h(b"folder-a");let folder_b=h(b"folder-b");let mut idx=Index(BTreeMap::new());let mut pngs=BTreeMap::new();
 for j in 0..6{let path=format!("{}/item-{j}.png",if j<4{"first"}else{"other"});let png=fixture_png(0xa735c1_u64+(j as u64)*137)?;
    let digest=h(&png);let logical=h(path.as_bytes());let dir=if j<4{folder_a.clone()}else{folder_b.clone()};
    let current=CurrentPreview{profile:profile.clone(),relative_path:path.clone(),binding_id:binding_id.clone(),directory_id:dir,parent_id:h(b"parent"),logical_id:logical,
       content_version:digest.clone(),source:Version{modified:"1".into(),size:png.len() as u64,hash:digest},policy_revision:1,key_version:1,renderer_version:1,max_edge:256,self_hosted:true};
    idx.0.insert(path.clone(),current);pngs.insert(path,png);
 }
 let mut encoded=Vec::new();let mut class_keys=Vec::new();for (path,c) in &idx.0{let t=capture(&idx,&profile,path)?;class_keys.push((c.binding_id.clone(),c.directory_id.clone(),c.parent_id.clone(),c.policy_revision,c.key_version));
   encoded.push(immutable_pack::prepare_scoped(c.logical_id.clone(),source_identity(&t)?,1,1,binding_id.clone(),c.directory_id.clone(),
     Placement{parent_id:c.parent_id.clone(),temperature:1},Domain::Preview,Format::Raw,true,Some(1),&pngs[path],&key)?);
 }
 // Directory mode is one exact class. Preserve the observed mixed-folder denial,
 // then build one group per the publisher's identity tuple (plus binding).
 let builder=PackBuilder::new(stage,target)?;
 let rejected=builder.build(Domain::Preview,&encoded,GroupMode::Directory,&key).err().context("mixed directory input unexpectedly accepted")?;
 ensure!(rejected.to_string()=="pack authorization/policy/key/domain/placement boundary mismatch","wrong mixed-folder rejection");
 ensure!(class_keys.len()==encoded.len(),"fixture grouping cardinality");
 let mut groups=BTreeMap::<(String,String,String,u64,u32),Vec<_>>::new();
 for (class,r) in class_keys.into_iter().zip(encoded){groups.entry(class).or_default().push(r);}
 let class_a=(binding_id.clone(),folder_a.clone(),h(b"parent"),1,1);
 let class_b=(binding_id.clone(),folder_b.clone(),h(b"parent"),1,1);
 ensure!(groups.len()==2&&groups.get(&class_a).is_some_and(|g|g.len()==4)&&groups.get(&class_b).is_some_and(|g|g.len()==2),"exact fixture folder groups");
 let (mut packs,mut entries)=(Vec::new(),Vec::new());
 for group in groups.values(){let(p,e)=builder.build(Domain::Preview,group,GroupMode::Directory,&key)?;packs.extend(p);entries.extend(e);}
 let zero=Manifest{generation:0,binding_id:binding_id.clone(),entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};
 let m=immutable_pack::append_generation(&store,&zero,&packs,entries,&key)?;
 let mut by_pack=BTreeMap::<String,Vec<(u64,u64)>>::new();
 for c in idx.0.values().filter(|c|c.directory_id==folder_a){let e=m.entries.get(&format!("preview:{}",c.logical_id)).context("first-folder entry")?;
    by_pack.entry(e.pack_id.clone()).or_default().push((e.offset,e.stored_len));
 }
 ensure!(by_pack.len()==2&&m.packs.values().any(|p|p.class.directory_id.as_ref()==Some(&folder_b)),"fixture must span two first-folder packs and one unrelated folder");
 let mut spans=BTreeMap::new();let mut wanted=0u64;
 for (id,mut rs) in by_pack{rs.sort_unstable();let p=m.packs.get(&id).context("pack")?;
    ensure!(p.class.directory_id.as_ref()==Some(&folder_a),"unexpected folder pack");
    let mut cursor=0;while cursor<rs.len(){let (start,len)=rs[cursor];let mut end=start+len;cursor+=1;
       while cursor<rs.len()&&rs[cursor].0==end{end+=rs[cursor].1;cursor+=1}
       wanted+=end-start;spans.insert((id.clone(),start,end-start),p.clone());
    }
 }
 let sealed=store.read_manifest(1)?;let manifest_len=sealed.len() as u64;let manifest_hash=h(&sealed);
 let mut objects=BTreeMap::from([("/manifest/1".into(),sealed)]);
 for p in m.packs.values(){objects.insert(format!("/pack/{}",p.id),store.read_range(p,0,p.len)?);}
 ensure!(fs::read_dir(repo_path.join("logical"))?.next().is_none(),"fixture original object unexpectedly present");
 let server=OwnServer::start(objects)?;
 let mut http=HttpFixture{client:reqwest::blocking::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(10)).build()?,
    url:server.url.clone(),binding:binding_id,folder:folder_a.clone(),manifest_len,manifest_hash,spans,log:RefCell::new(Vec::new())};
 let tickets=idx.0.values().filter(|c|c.directory_id==folder_a).map(|c|capture(&idx,&profile,&c.relative_path)).collect::<Result<Vec<_>>>()?;
 let refs:Vec<_>=tickets.iter().collect();
 let read=read_preview_batch(&http,&idx,&refs,1,&key)?;
 ensure!(read.len()==4,"first viewport item count");
 for c in idx.0.values().filter(|c|c.directory_id==folder_a){ensure!(read.get(&c.logical_id).context("preview")?.bytes==pngs[&c.relative_path],"preview bytes mismatch");}
 let positive=http.log.borrow().clone();let offered=server.log.lock().unwrap().clone();
 ensure!(positive.len()==http.spans.len()+1&&offered.len()==positive.len(),"actual request count");
 ensure!(positive.iter().map(|r|r.consumed as u64).sum::<u64>()==manifest_len+wanted,"actual consumed bytes");
 for (a,b) in positive.iter().zip(&offered){ensure!(a.key==b.key&&a.range==b.range&&a.status==b.status&&a.consumed==b.offered,"actual request/response mismatch");}
 let expected:std::collections::BTreeSet<_>=http.spans.keys().map(|(id,start,len)|(format!("/pack/{id}"),format!("bytes={start}-{}",start+len-1))).collect();
 let actual:std::collections::BTreeSet<_>=positive.iter().filter(|r|r.key.starts_with("/pack/")).map(|r|(r.key.clone(),r.range.clone())).collect();
 ensure!(expected==actual&&expected.len()+1==positive.len()&&positive[0].key=="/manifest/1","exact authorized contiguous request set mismatch");
 let mut negative_raw=Vec::new();
 for mode in [1,2,3,4]{server.reset(mode);http.log.borrow_mut().clear();
    ensure!(read_preview_batch(&http,&idx,&refs,1,&key).is_err(),"bad HTTP range returned a batch");
    let logs=http.log.borrow();ensure!(logs.len()==2&&logs[0].consumed as u64==manifest_len&&logs[1].key.starts_with("/pack/"),"negative request count");
    let offered=server.log.lock().unwrap();ensure!(offered.len()==2,"negative server requests");
    if mode==1||mode==4{ensure!(logs[1].consumed==0,"rejected status/header body materialized");}
    else{
       let (start,end)=logs[1].range.strip_prefix("bytes=").and_then(|x|x.split_once('-')).context("negative range")?;
       let exact=end.parse::<usize>()?.checked_sub(start.parse::<usize>()?).context("range")?+1;
       ensure!(logs[1].consumed==offered[1].offered&&logs[1].consumed==if mode==2{exact-1}else{exact+1},"actual short/extra body count mismatch");
    }
    negative_raw.push(serde_json::json!({"mode":mode,"key":logs[1].key,"range":logs[1].range,
       "status":logs[1].status,"server_offered":offered[1].offered,"client_consumed":logs[1].consumed}));
 }
 ensure!(fs::read_dir(repo_path.join("logical"))?.next().is_none(),"fixture original touched");
 println!("FIRST_FOLDER_HTTP {}",serde_json::json!({"manifest_bytes":manifest_len,"range_bytes":wanted,"range_requests":http.spans.len(),
    "actual_keys":positive.iter().map(|x|x.key.as_str()).collect::<Vec<_>>(),"actual_ranges":positive.iter().map(|x|x.range.as_str()).collect::<Vec<_>>(),
    "actual_status":positive.iter().map(|x|x.status).collect::<Vec<_>>(),"actual_reads":positive.iter().map(|x|x.consumed).collect::<Vec<_>>(),
    "server_offered":offered.iter().map(|x|x.offered).collect::<Vec<_>>(),
    "unrelated_requests":0,"original_requests":0,"negative_206_200_cases":negative_raw}));
 if repeat_gap{
    // Independently authenticate and fetch the same exact spans once each.
    server.reset(0);http.log.borrow_mut().clear();
    let mut permuted=refs.clone();permuted.reverse();
    let repeated=read_preview_batch(&http,&idx,&permuted,1,&key)?;
    ensure!(repeated.len()==read.len(),"permuted result count");
    for (id,p) in &read{ensure!(repeated.get(id).is_some_and(|q|q.bytes==p.bytes&&q.width==p.width&&q.height==p.height),"permuted bytes changed");}
    let repeat=http.log.borrow().clone();let repeat_offered=server.log.lock().unwrap().clone();
    ensure!(repeat.len()==positive.len()&&repeat_offered.len()==repeat.len(),"repeat request count");
    for ((a,b),o) in repeat.iter().zip(&positive).zip(&repeat_offered){ensure!(a.key==b.key&&a.range==b.range&&a.status==b.status&&a.consumed==b.consumed&&a.key==o.key&&a.range==o.range&&a.status==o.status&&a.consumed==o.offered,"repeat exact HTTP bytes");}
    // Two nonadjacent selections in the same pack, omitting the middle
    // record. Pack-wide/gap-merging reads are outside the exact allowlist.
    let mut packed=BTreeMap::<String,Vec<(&CurrentPreview,&immutable_pack::Entry)>>::new();
    for c in idx.0.values().filter(|c|c.directory_id==folder_a){let e=&m.entries[&format!("preview:{}",c.logical_id)];packed.entry(e.pack_id.clone()).or_default().push((c,e));}
    let (id,group)=packed.iter_mut().find(|(_,g)|g.len()>=3).context("fixture needs three same-pack records")?;
    group.sort_unstable_by_key(|(_,e)|e.offset);
    let (first,a)=group[0];let (_,gap)=group[1];let (last,b)=group[2];
    ensure!(a.offset+a.stored_len==gap.offset&&gap.offset+gap.stored_len==b.offset,"fixture gap must be exact omitted record");
    let pack=&m.packs[id];http.spans=BTreeMap::from([((id.clone(),a.offset,a.stored_len),pack.clone()),((id.clone(),b.offset,b.stored_len),pack.clone())]);
    let selected=[capture(&idx,&profile,&first.relative_path)?,capture(&idx,&profile,&last.relative_path)?];
    let selected_refs=[&selected[1],&selected[0]];
    server.reset(0);http.log.borrow_mut().clear();
    let gapped=read_preview_batch(&http,&idx,&selected_refs,1,&key)?;
    ensure!(gapped.len()==2&&[first,last].iter().all(|c|gapped.get(&c.logical_id).is_some_and(|p|p.bytes==pngs[&c.relative_path])),"gapped selected bytes mismatch");
    let actual=http.log.borrow().clone();let offered=server.log.lock().unwrap().clone();
    ensure!(actual.len()==3&&offered.len()==3&&actual[0].key=="/manifest/1"&&actual[0].consumed as u64==manifest_len,"gapped request count");
    for ((r,o),e) in actual[1..].iter().zip(&offered[1..]).zip([a,b]){ensure!(r.key==format!("/pack/{id}")&&r.range==format!("bytes={}-{}",e.offset,e.offset+e.stored_len-1)&&r.status==206&&r.consumed as u64==e.stored_len&&r.key==o.key&&r.range==o.range&&r.status==o.status&&r.consumed==o.offered,"gap transferred or unexpected range");}
    // Revocation after successful reads must not reuse cached bytes.
    let mut revoked=Index(idx.0.clone());revoked.0.remove(&first.relative_path);
    server.reset(0);http.log.borrow_mut().clear();
    ensure!(read_preview_batch(&http,&revoked,&selected_refs,1,&key).is_err()&&http.log.borrow().is_empty()&&server.log.lock().unwrap().is_empty(),"revoked viewport read or cached bytes returned");
    println!("REPEATED_GAPPED_VIEWPORT_PASS full_manifest_requests=2 full_range_requests={} full_range_bytes={} gapped_manifest_requests=1 gapped_range_requests=2 selected_ciphertext_bytes={} omitted_ciphertext_bytes={} revoked_requests=0",2*(positive.len()-1),2*wanted,a.stored_len+b.stored_len,gap.stored_len);
 }
 Ok(())
}

// Opt-in two-process transport/reference fixture. No renderer or installation is
// authorized here: the inputs are independently produced, pinned synthetic media
// and PNG reference bytes. Reader receives metadata only over the inherited pipe.
#[derive(Clone,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeReferenceItem {path:String,source_size:u64,source_hash:String,png_hash:String,entry:immutable_pack::Entry,pack:PackInfo}
#[derive(serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeReferencePlan {url:String,manifest_len:u64,manifest_hash:String,items:Vec<NativeReferenceItem>}
struct NativeReferenceIndex { index:Index, shared:[u8;32] }
impl AuthorizedPreviewIndex for NativeReferenceIndex {
 fn current(&self,p:&ProfileBinding,path:&str)->Option<CurrentPreview>{self.index.current(p,path)}
 fn current_preview_worker_authority(&self,p:&ProfileBinding,path:&str)->PreviewWorkerAuthority{
  if self.current(p,path).is_some(){PreviewWorkerAuthority::NativeRequired(Some(self.shared))}else{PreviewWorkerAuthority::NotAuthorized}
 }
}
fn native_reference_binding()->Result<Binding>{let id=h(b"isolated two-process reference fixture only v1");Binding::new("managed-local",&id,&id).map_err(|_|anyhow::anyhow!("fixture binding"))}
fn native_reference_codec(b:&Binding)->Result<KeySuite>{KeySuite::new("isolated synthetic native reference v1",&PublicParameters{scheme:1,salt:[82;32],key_version:1},b)}
fn native_reference_index(b:&Binding,profile:ProfileBinding,items:&[(String,u64,String)])->Result<NativeReferenceIndex>{
 let mut map=BTreeMap::new();for(path,size,digest)in items{ensure!(matches!(path.as_str(),"media/owned-pattern.pdf"|"media/owned-pattern.mp4"),"unexpected fixture path");
 let c=CurrentPreview{profile:profile.clone(),relative_path:path.clone(),binding_id:cloudsync_formats::repository_key_codec::pack_binding(b)?,directory_id:h(b"fixture media folder"),parent_id:h(b"fixture parent"),logical_id:h(path.as_bytes()),content_version:digest.clone(),source:Version{modified:"1".into(),size:*size,hash:digest.clone()},policy_revision:1,key_version:1,renderer_version:1,max_edge:256,self_hosted:true};ensure!(map.insert(path.clone(),c).is_none(),"duplicate fixture path");}
 ensure!(map.len()==2,"fixture media count");
 Ok(NativeReferenceIndex{index:Index(map),shared:native_shared_publication_reference(&h(b"synthetic scope"),1,&h(b"synthetic shared policy"),&h(b"synthetic package marker only"))?})
}
struct NativeReferenceHttp{transport:HttpFixture,selected:immutable_pack::Entry}
impl PackStore for NativeReferenceHttp{
 fn permits_binding(&self,b:&str)->bool{self.transport.permits_binding(b)}
 fn permits(&self,b:&str,d:&str)->bool{self.transport.permits(b,d)}
 fn permits_selected_record_v1(&self,e:&immutable_pack::Entry,p:&PackInfo)->bool{e==&self.selected&&self.transport.spans.get(&(p.id.clone(),e.offset,e.stored_len))==Some(p)}
 fn create_immutable(&self,_:&PackInfo,_:&Path)->Result<()>{anyhow::bail!("read only fixture")}
 fn publish_manifest(&self,_:u64,_:&[u8])->Result<()>{anyhow::bail!("read only fixture")}
 fn read_manifest(&self,g:u64)->Result<Vec<u8>>{self.transport.read_manifest(g)}
 fn read_range(&self,p:&PackInfo,o:u64,n:u64)->Result<Vec<u8>>{self.transport.read_range(p,o,n)}
}
fn native_reference_child(plan:NativeReferencePlan)->Result<()>{
 let addr:std::net::SocketAddr=plan.url.strip_prefix("http://").context("fixture endpoint")?.parse()?;
 ensure!(addr.ip()==std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)&&addr.port()>0,"non-owned fixture endpoint");
 ensure!(plan.items.len()==2,"fixture item count");let b=native_reference_binding()?;let codec=native_reference_codec(&b)?;
 let profile=ProfileBinding{profile:"reference-reader-b".into(),root_identity:"reference-root-b".into()};
 let specs=plan.items.iter().map(|i|(i.path.clone(),i.source_size,i.source_hash.clone())).collect::<Vec<_>>();let idx=native_reference_index(&b,profile.clone(),&specs)?;
 for i in plan.items{let c=idx.current(&profile,&i.path).context("fixture item")?;
  ensure!(i.entry.identity.logical_id==c.logical_id&&i.entry.identity.encrypted&&i.entry.identity.domain==Domain::Preview&&i.entry.pack_id==i.pack.id,"fixture logical identity");
  let ticket=capture(&idx,&profile,&i.path)?;ensure!(idx.current_native_worker_local_reference(&profile,&i.path).is_none(),"unexpected local Worker grant");
  let http=NativeReferenceHttp{transport:HttpFixture{client:reqwest::blocking::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(10)).build()?,url:plan.url.clone(),binding:c.binding_id,folder:c.directory_id,manifest_len:plan.manifest_len,manifest_hash:plan.manifest_hash.clone(),spans:BTreeMap::from([((i.pack.id.clone(),i.entry.offset,i.entry.stored_len),i.pack.clone())]),log:RefCell::new(Vec::new())},selected:i.entry.clone()};
  let got=read_preview(&http,&idx,&ticket,1,&codec)?;ensure!(got.source==Source::Cloud&&h(&got.bytes)==i.png_hash,"cold reference identity mismatch");
  let logs=http.transport.log.borrow();ensure!(logs.len()==2&&logs[0].key=="/manifest/1"&&logs[0].status==200&&logs[0].consumed as u64==plan.manifest_len&&logs[1].status==206&&logs[1].consumed as u64==i.entry.stored_len,"unexpected cold reference reads");
  println!("COLD_REFERENCE_CHILD {}",serde_json::json!({"pid":std::process::id(),"path":i.path,"png_blake3":i.png_hash,"width":got.width,"height":got.height,"range":logs[1].range,"consumed":logs[1].consumed}));
 }
 Ok(())
}
fn native_reference_file(var:&str,len:usize,sha:&str)->Result<Vec<u8>>{
 use protocol_digest::{Digest,Sha256};let path=PathBuf::from(std::env::var_os(var).context("explicit fixture path required")?);let file=File::open(path)?;let mut bytes=Vec::new();file.take(len as u64+1).read_to_end(&mut bytes)?;
 ensure!(bytes.len()==len&&::hex::encode(Sha256::digest(&bytes))==sha,"fixture source/reference pin mismatch");Ok(bytes)
}
#[test]
#[ignore = "explicitly pinned owned media and independent reference PNGs required; not a Worker acceptance test"]
fn native_reference_pdf_mp4_two_process_exact_range_cold_read()->Result<()>{
 ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"synthetic scope required");
 if std::env::var("CLOUDSYNC_NATIVE_REFERENCE_CHILD").as_deref()==Ok("1"){
  let mut bytes=Vec::new();std::io::stdin().take(65537).read_to_end(&mut bytes)?;ensure!(bytes.len()<=65536,"oversized child metadata");return native_reference_child(serde_json::from_slice(&bytes)?);
 }
 let pdf=native_reference_file("CLOUDSYNC_REFERENCE_PDF",548,"2e1e39e3a17f5faeec16d04a3852ec9ee3cdd6f7f97f5d4e396b122a5f5a6350")?;
 let mp4=native_reference_file("CLOUDSYNC_REFERENCE_MP4",33020,"90cc8d5726acab5a634ac357f6a7e2aca25aeb3b188084c96c9225d5da5f6021")?;
 let png_pdf=native_reference_file("CLOUDSYNC_REFERENCE_PDF_PNG",788,"6066c3e7142fa84ef570e702cba9fbebd7c56de48a7bb3d416286635761cc687")?;
 let png_mp4=native_reference_file("CLOUDSYNC_REFERENCE_MP4_PNG",17040,"4f3f7d68b036c7b2aff345fd1df02af6adaccb21880e0816ed6996e0e9198683")?;
 let input=[("media/owned-pattern.pdf",pdf,png_pdf),("media/owned-pattern.mp4",mp4,png_mp4)];
 let b=native_reference_binding()?;let codec=native_reference_codec(&b)?;let specs=input.iter().map(|(p,s,_)|((*p).to_owned(),s.len() as u64,h(s))).collect::<Vec<_>>();
 let profile=ProfileBinding{profile:"reference-publisher-a".into(),root_identity:"reference-root-a".into()};let idx=native_reference_index(&b,profile.clone(),&specs)?;
 let temp=tempfile::tempdir()?;let root=temp.path().canonicalize()?;security::local_ntfs(&root)?;let store_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
 let id=h(b"isolated two-process reference fixture only v1");let grant=Grant{root:store_path.clone(),binding:b.clone(),repo:id.clone()};let store=LocalManagedRepository::initialize(&store_path,b.clone(),&id,&grant)?;
 let mut encoded=Vec::new();let mut expected=BTreeMap::new();for(path,_,png) in &input{let t=capture(&idx,&profile,path)?;encoded.push(seed_native_reference_preview_for_cold_test(&idx,&t,png,&codec)?);expected.insert((*path).to_owned(),h(png));}
 let (packs,entries)=PackBuilder::new(stage,immutable_pack::DEFAULT_PREVIEW_SOFT)?.build(Domain::Preview,&encoded,GroupMode::Directory,&codec)?;
 let zero=Manifest{generation:0,binding_id:cloudsync_formats::repository_key_codec::pack_binding(&b)?,entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};let m=immutable_pack::append_generation(&store,&zero,&packs,entries,&codec)?;
 ensure!(m.entries.len()==2&&m.entries.values().all(|e|e.identity.encrypted),"expected encrypted references only");let sealed=store.read_manifest(1)?;
 let mut plan=NativeReferencePlan{url:String::new(),manifest_len:sealed.len() as u64,manifest_hash:h(&sealed),items:Vec::new()};let mut objects=BTreeMap::from([("/manifest/1".into(),sealed)]);
 for p in m.packs.values(){objects.insert(format!("/pack/{}",p.id),store.read_range(p,0,p.len)?);}
 for(path,size,digest)in specs{let e=m.entries.get(&format!("preview:{}",h(path.as_bytes()))).context("fixture record")?.clone();let p=m.packs.get(&e.pack_id).context("fixture pack")?.clone();plan.items.push(NativeReferenceItem{png_hash:expected[&path].clone(),path,source_size:size,source_hash:digest,entry:e,pack:p});}
 ensure!(fs::read_dir(store_path.join("logical"))?.next().is_none(),"original source unexpectedly present in fixture repository");drop(input);drop(store);let server=OwnServer::start(objects)?;plan.url=server.url.clone();
 let test=format!("{}::native_reference_pdf_mp4_two_process_exact_range_cold_read",module_path!().split_once("::").context("test module")?.1);
 let child_root=root.join("reader-local");security::create_private(&child_root)?;ensure!(fs::read_dir(&child_root)?.next().is_none(),"reader state not empty");
 let mut cmd=std::process::Command::new(std::env::current_exe()?);cmd.args(["--exact",&test,"--ignored","--nocapture"]).env_clear().env("CLOUDSYNC_NATIVE_REFERENCE_CHILD","1").env("CLOUDSYNC_USN_ACCESS","off").current_dir(&child_root).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
 for var in ["SystemRoot","WINDIR","COMSPEC","PATHEXT"]{if let Some(v)=std::env::var_os(var){cmd.env(var,v);}}
 for var in ["TEMP","TMP","USERPROFILE","APPDATA","LOCALAPPDATA"]{cmd.env(var,&child_root);}
 let mut child=cmd.spawn()?;let pid=child.id();let mut stdin=child.stdin.take().context("child pipe")?;stdin.write_all(&serde_json::to_vec(&plan)?)?;drop(stdin);let out=child.wait_with_output()?;
 println!("COLD_REFERENCE_PARENT pid={} child_pid={} stdout={} stderr={}",std::process::id(),pid,String::from_utf8_lossy(&out.stdout),String::from_utf8_lossy(&out.stderr));
 ensure!(pid!=std::process::id()&&out.status.success()&&String::from_utf8_lossy(&out.stdout).matches("COLD_REFERENCE_CHILD ").count()==2,"independent child did not complete both items");
 let log=server.log.lock().unwrap();ensure!(log.len()==4,"unexpected request count");for (i,pair) in plan.items.iter().zip(log.chunks_exact(2)){ensure!(pair[0].key=="/manifest/1"&&pair[0].range.is_empty()&&pair[0].status==200&&pair[0].offered as u64==plan.manifest_len&&pair[1].key==format!("/pack/{}",i.pack.id)&&pair[1].range==format!("bytes={}-{}",i.entry.offset,i.entry.offset+i.entry.stored_len-1)&&pair[1].status==206&&pair[1].offered as u64==i.entry.stored_len,"exact server range receipt mismatch");}
 ensure!(fs::read_dir(store_path.join("logical"))?.next().is_none(),"fixture original touched");Ok(())
}


// Owned reference-only invalidation fixture. The source metadata and PNGs
// are synthetic, not renderer output or authority for a real media file.
#[test]
fn native_reference_pdf_mp4_parent_move_version_delete_refuse_before_range()->Result<()>{
 ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"synthetic scope required");
 let b=native_reference_binding()?;let codec=native_reference_codec(&b)?;
 let specs=vec![("media/owned-pattern.pdf".to_owned(),548,h(b"synthetic PDF source metadata only")),("media/owned-pattern.mp4".to_owned(),33020,h(b"synthetic MP4 source metadata only"))];
 let profile_a=ProfileBinding{profile:"invalidation-publisher-a".into(),root_identity:"invalidation-root-a".into()};let idx_a=native_reference_index(&b,profile_a.clone(),&specs)?;
 let temp=tempfile::tempdir()?;let root=temp.path().canonicalize()?;security::local_ntfs(&root)?;let store_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
 let id=h(b"isolated two-process reference fixture only v1");let grant=Grant{root:store_path.clone(),binding:b.clone(),repo:id.clone()};let store=LocalManagedRepository::initialize(&store_path,b.clone(),&id,&grant)?;
 let mut records=Vec::new();let mut pngs=BTreeMap::new();for(i,(path,_,_))in specs.iter().enumerate(){let png=fixture_png(0x1215+(i as u64)*13)?;let t=capture(&idx_a,&profile_a,path)?;records.push(seed_native_reference_preview_for_cold_test(&idx_a,&t,&png,&codec)?);pngs.insert(path.clone(),png);}
 let builder=PackBuilder::new(stage.clone(),immutable_pack::DEFAULT_PREVIEW_SOFT)?;let(packs,entries)=builder.build(Domain::Preview,&records,GroupMode::Directory,&codec)?;
 let zero=Manifest{generation:0,binding_id:cloudsync_formats::repository_key_codec::pack_binding(&b)?,entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};let mut m=immutable_pack::append_generation(&store,&zero,&packs,entries,&codec)?;
 ensure!(m.entries.len()==2&&m.entries.values().all(|e|e.identity.encrypted),"expected encrypted reference records");drop(store);drop(codec);
 let remote=LocalManagedRepository::open(&store_path,b.clone(),&id,&grant)?;let reader=native_reference_codec(&b)?;
 let profile=ProfileBinding{profile:"invalidation-reader-b".into(),root_identity:"invalidation-root-b".into()};let idx=native_reference_index(&b,profile.clone(),&specs)?;
 let make_index=|c:CurrentPreview|NativeReferenceIndex{shared:idx.shared,index:Index(BTreeMap::from([(c.relative_path.clone(),c)]))};
 use crate::local_managed_repository::{fixture_reset_preview_access_counts as reset,fixture_preview_access_counts as counts};
 // Real loopback selected-range reader must reject a parent-only move from
 // the authenticated manifest before *any* pack HTTP request for either item.
 let sealed=remote.read_manifest(1)?;let manifest_len=sealed.len() as u64;let manifest_hash=h(&sealed);let mut objects=BTreeMap::from([("/manifest/1".into(),sealed)]);
 for pack in m.packs.values(){objects.insert(format!("/pack/{}",pack.id),remote.read_range(pack,0,pack.len)?);}
 let server=OwnServer::start(objects)?;
 for(path,_,_)in &specs{
  let mut moved=idx.current(&profile,path).context("fixture remote item")?;let e=m.entries.get(&format!("preview:{}",moved.logical_id)).context("fixture remote record")?.clone();let p=m.packs.get(&e.pack_id).context("fixture remote pack")?.clone();
  moved.parent_id=h(b"different parent with same directory identity");let moved_index=make_index(moved.clone());let t=capture(&moved_index,&profile,path)?;
  let http=NativeReferenceHttp{transport:HttpFixture{client:reqwest::blocking::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(10)).build()?,url:server.url.clone(),binding:moved.binding_id,folder:moved.directory_id,manifest_len,manifest_hash:manifest_hash.clone(),spans:BTreeMap::from([((p.id.clone(),e.offset,e.stored_len),p)]),log:RefCell::new(Vec::new())},selected:e};
  ensure!(read_preview(&http,&moved_index,&t,1,&reader).is_err(),"remote parent-only move read single");ensure!(read_preview_batch(&http,&moved_index,&[&t],1,&reader).is_err(),"remote parent-only move read batch");
  let log=http.transport.log.borrow();ensure!(log.len()==2&&log.iter().all(|r|r.key=="/manifest/1"&&r.status==200&&r.consumed as u64==manifest_len),"remote parent move touched pack range");
 }
 {let log=server.log.lock().unwrap();ensure!(log.len()==4&&log.iter().all(|r|r.key=="/manifest/1"&&r.range.is_empty()),"remote parent invalidation server requests");}drop(server);
 for(path,_,_)in &specs{
  let current=idx.current(&profile,path).context("fixture item")?;let old=capture(&idx,&profile,path)?;
  reset();ensure!(read_preview(&remote,&idx,&old,m.generation,&reader)?.bytes==pngs[path],"current reference mismatch");ensure!(counts().0==0&&counts().1>0,"current reference access accounting");
  let mut rename=current.clone();let ext=renderer_extension(path)?;rename.relative_path=format!("media/renamed.{ext}");let renamed_path=rename.relative_path.clone();let renamed_index=make_index(rename);let renamed=capture(&renamed_index,&profile,&renamed_path)?;
  ensure!(source_identity(&old)?==source_identity(&renamed)?,"same parent/extension rename must preserve content identity");
  reset();ensure!(read_preview(&remote,&renamed_index,&old,m.generation,&reader).is_err()&&counts()==(0,0),"old path ticket read after rename");
  reset();ensure!(read_preview_batch(&remote,&renamed_index,&[&renamed],m.generation,&reader)?[&current.logical_id].bytes==pngs[path]&&counts().0==0&&counts().1>0,"same parent rename must retain reference");
  for mode in 0..4{
   let mut changed=current.clone();match mode{
    0=>{changed.parent_id=h(b"new containing-folder parent");changed.relative_path=format!("new-parent/media/owned-pattern.{ext}");},
    1=>{changed.directory_id=h(b"different containing directory");changed.relative_path=format!("other/owned-pattern.{ext}");},
    2=>{changed.content_version=h(b"new logical source version");},
    _=>{changed.source.hash=h(b"new source digest");},
   }
   let moved_path=changed.relative_path.clone();let changed_index=make_index(changed);let changed_ticket=capture(&changed_index,&profile,&moved_path)?;
   if mode<2{ensure!(source_identity(&changed_ticket)?==source_identity(&old)?,"fixture move unexpectedly changed portable digest");}
   for batch in [false,true]{reset();let result=if batch{read_preview_batch(&remote,&changed_index,&[&changed_ticket],m.generation,&reader).map(|_|())}else{read_preview(&remote,&changed_index,&changed_ticket,m.generation,&reader).map(|_|())};
    let error=result.err().context("stale current reference unexpectedly returned")?;ensure!(error.to_string()==if batch{"viewport preview version/scope mismatch"}else{"preview record is stale or outside current authority"},"wrong invalidation reason");ensure!(counts()==(0,0),"stale/moved reference touched original or range");}
  }
  // Owner removes the current item: old ticket must fail before any pack read.
  let absent=NativeReferenceIndex{shared:idx.shared,index:Index(BTreeMap::new())};reset();ensure!(capture(&absent,&profile,path).is_err()&&read_preview(&remote,&absent,&old,m.generation,&reader).is_err()&&counts()==(0,0),"deleted owner item remained readable");
  // Explicit authenticated pack deletion on current head, no original or range
  // reads for the deleted reference even with an otherwise unchanged fixture index.
  let prior=m.entries.get(&format!("preview:{}",current.logical_id)).context("live record")?.identity.logical_revision;m=immutable_pack::delete_entry(&remote,&m,&current.logical_id,Domain::Preview,prior,&reader)?;
  for batch in [false,true]{reset();let r=if batch{read_preview_batch(&remote,&idx,&[&old],m.generation,&reader).map(|_|())}else{read_preview(&remote,&idx,&old,m.generation,&reader).map(|_|())};ensure!(r.is_err()&&counts()==(0,0),"current tombstone read old range");}
  let next=seed_native_reference_preview_for_cold_test(&idx,&old,&fixture_png(0x9f095+prior)?,&reader)?;let(p,e)=builder.build(Domain::Preview,&[next],GroupMode::Directory,&reader)?;
  let rejected=immutable_pack::append_generation(&remote,&m,&p,e,&reader).err().context("offline revival accepted")?;ensure!(rejected.to_string()=="tombstoned logical identity cannot be reused by offline update","wrong tombstone denial");ensure!(remote.latest_pack()?==m.generation,"tombstone head changed on refused revival");
 }
 ensure!(m.generation==3&&m.entries.is_empty()&&m.tombstones.len()==2&&fs::read_dir(store_path.join("logical"))?.next().is_none(),"fixture tombstone/original boundary");
 println!("NATIVE_REFERENCE_INVALIDATION_PASS pdf_mp4=2 same_parent_rename=2 parent_directory_version_digest_denied=16 current_tombstones=2 no_revival=2 stale_ranges=0 remote_parent_manifest_only=4");Ok(())
}


// Positive parent relocation is explicit immutable repacking, not accepting
// a stale old-placement record. Reference-only fixture, no source renderer.
#[test]
fn native_reference_pdf_mp4_parent_relocation_preserves_ciphertext_and_old_pin()->Result<()>{
 ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"synthetic scope required");
 let b=native_reference_binding()?;let writer=native_reference_codec(&b)?;
 let specs=vec![("media/owned-pattern.pdf".to_owned(),548,h(b"PDF relocation reference metadata")),("media/owned-pattern.mp4".to_owned(),33020,h(b"MP4 relocation reference metadata"))];
 let profile_a=ProfileBinding{profile:"relocation-publisher-a".into(),root_identity:"relocation-root-a".into()};let idx_a=native_reference_index(&b,profile_a.clone(),&specs)?;
 let temp=tempfile::tempdir()?;let root=temp.path().canonicalize()?;security::local_ntfs(&root)?;let store_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
 let id=h(b"isolated two-process reference fixture only v1");let grant=Grant{root:store_path.clone(),binding:b.clone(),repo:id.clone()};let store=LocalManagedRepository::initialize(&store_path,b.clone(),&id,&grant)?;
 let mut records=Vec::new();let mut pngs=BTreeMap::new();for(i,(path,_,_))in specs.iter().enumerate(){let png=fixture_png(0x8117+(i as u64)*17)?;let t=capture(&idx_a,&profile_a,path)?;records.push(seed_native_reference_preview_for_cold_test(&idx_a,&t,&png,&writer)?);pngs.insert(path.clone(),png);}
 let builder=PackBuilder::new(stage,immutable_pack::DEFAULT_PREVIEW_SOFT)?;let(packs,entries)=builder.build(Domain::Preview,&records,GroupMode::Directory,&writer)?;
 let zero=Manifest{generation:0,binding_id:cloudsync_formats::repository_key_codec::pack_binding(&b)?,entries:BTreeMap::new(),packs:BTreeMap::new(),tombstones:BTreeMap::new()};let first=immutable_pack::append_generation(&store,&zero,&packs,entries,&writer)?;
 ensure!(first.entries.len()==2&&first.entries.values().all(|e|e.identity.encrypted),"fixture encrypted references unavailable");drop(store);drop(writer);
 let remote=LocalManagedRepository::open(&store_path,b.clone(),&id,&grant)?;let reader=native_reference_codec(&b)?;
 let profile=ProfileBinding{profile:"relocation-reader-b".into(),root_identity:"relocation-root-b".into()};let old_idx=native_reference_index(&b,profile.clone(),&specs)?;
 let new_parent=h(b"fixture independently changed containing-folder parent");let mut new_map=BTreeMap::new();let mut new_paths=BTreeMap::new();let mut relocated=Vec::new();let mut historical_ranges=BTreeMap::new();
 use crate::local_managed_repository::{fixture_reset_preview_access_counts as reset,fixture_preview_access_counts as counts};
 for(path,_,_)in &specs{
  let c=old_idx.current(&profile,path).context("old reference")?;let e=first.entries.get(&format!("preview:{}",c.logical_id)).context("old record")?;let p=first.packs.get(&e.pack_id).context("old pack")?;
  ensure!(c.parent_id!=new_parent&&e.placement.parent_id==c.parent_id,"fixture old parent placement mismatch");
  historical_ranges.insert(c.logical_id.clone(),remote.read_range(p,e.offset,e.stored_len)?);
  let mut moved=c.clone();moved.parent_id=new_parent.clone();moved.relative_path=format!("new-parent/{path}");new_paths.insert(path.clone(),moved.relative_path.clone());new_map.insert(moved.relative_path.clone(),moved);
  // The stored encrypted record is copied and only placement is changed.
  relocated.push(immutable_pack::copy_committed_live_record(&remote,&first.binding_id,first.generation,&c.logical_id,Domain::Preview,&reader)?.with_placement(Placement{parent_id:new_parent.clone(),temperature:e.placement.temperature})?);
 }
 let new_idx=NativeReferenceIndex{shared:old_idx.shared,index:Index(new_map)};
 for(path,_,_)in &specs{let old=capture(&old_idx,&profile,path)?;let new=capture(&new_idx,&profile,&new_paths[path])?;ensure!(source_identity(&old)?==source_identity(&new)?,"parent relocation changed portable source identity");reset();ensure!(read_preview(&remote,&new_idx,&new,first.generation,&reader).is_err()&&counts()==(0,0),"old manifest readable under new parent before relocation");}
 let(p,e)=builder.build(Domain::Preview,&relocated,GroupMode::Directory,&reader)?;let second=immutable_pack::relocate_generation(&remote,&first,&p,e,&reader)?;
 ensure!(second.generation==2&&second.tombstones==first.tombstones&&second.entries.len()==2&&remote.latest_pack()?==2,"relocated manifest/head mismatch");
 let old_packs=first.entries.values().map(|e|e.pack_id.clone()).collect::<std::collections::BTreeSet<_>>();let new_packs=second.entries.values().map(|e|e.pack_id.clone()).collect::<std::collections::BTreeSet<_>>();ensure!(old_packs.is_disjoint(&new_packs),"relocation must publish new immutable packs");
 for(path,_,_)in &specs{
  let old=capture(&old_idx,&profile,path)?;let new=capture(&new_idx,&profile,&new_paths[path])?;let logical=&new.current.logical_id;let key=format!("preview:{logical}");let a=&first.entries[&key];let z=&second.entries[&key];let p=second.packs.get(&z.pack_id).context("relocated pack")?;
  ensure!(a.identity==z.identity&&a.stored_digest==z.stored_digest&&a.stored_len==z.stored_len&&z.placement.parent_id==new_parent&&p.class.parent_id==new_parent,"relocation changed source identity/revision/ciphertext or placement");
  let bytes=remote.read_range(p,z.offset,z.stored_len)?;ensure!(bytes==historical_ranges[logical]&&h(&bytes)==z.stored_digest,"relocation changed actual encrypted bytes");
  reset();ensure!(read_preview(&remote,&new_idx,&new,second.generation,&reader)?.bytes==pngs[path]&&counts().0==0&&counts().1>0,"new parent reference unavailable");
  reset();ensure!(read_preview_batch(&remote,&new_idx,&[&new],second.generation,&reader)?[logical].bytes==pngs[path]&&counts().0==0&&counts().1>0,"new parent batch unavailable");
  reset();ensure!(read_preview(&remote,&new_idx,&old,second.generation,&reader).is_err()&&read_preview(&remote,&new_idx,&new,first.generation,&reader).is_err()&&counts()==(0,0),"stale old ticket or manifest touched record range under new authority");
  reset();ensure!(read_preview(&remote,&old_idx,&old,first.generation,&reader)?.bytes==pngs[path]&&counts().0==0&&counts().1>0,"historical pinned generation lost its reference");
 }
 // Pure plans: both generations pinned, then only current pinned. Physical
 // inventory here is complete only for this owned fixture. Never delete bytes.
 let pinned=immutable_pack::global_prune_plan(&second.packs,&[second.clone(),first.clone()],true,0,u64::MAX,u64::MAX)?;
 ensure!(pinned.whole_dead.is_empty()&&pinned.repack.iter().all(|r|!old_packs.contains(&r.pack_id)),"old pinned pack planned dead or relocation credit");
 let current_only=immutable_pack::global_prune_plan(&second.packs,&[second.clone()],true,0,u64::MAX,u64::MAX)?;
 ensure!(current_only.whole_dead==old_packs,"released old pin not represented by pure plan");
 ensure!(old_packs.iter().all(|id|store_path.join("packs").join(id).is_file())&&fs::read_dir(store_path.join("logical"))?.next().is_none(),"planner changed physical pack or original object");
 println!("NATIVE_REFERENCE_RELOCATION_PASS pdf_mp4=2 encrypted_bytes_preserved=2 new_parent_single_and_batch=4 old_authority_denied=4 historical_refs=2 physical_gc=0");Ok(())
}
