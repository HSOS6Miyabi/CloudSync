// Test-only fixed loopback transport, no provider registration, credentials or
// original-file operation. It validates a single contiguous range per request.
use super::*;
use crate::{allow_roots::Binding,local_managed_repository::{Authority,LocalManagedRepository},
    repository_key_codec::{KeySuite,PublicParameters},managed_local_security as security};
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
 ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"synthetic scope required");
 let parent=std::env::temp_dir().canonicalize()?;security::local_ntfs(&parent)?;
 let unique=tempfile::tempdir_in(&parent)?;let root=unique.path().canonicalize()?.join("private");
 security::create_private(&root)?;
 let repo_path=root.join("repo");let stage=root.join("stage");security::create_private(&stage)?;
 let repo_id=h(b"synthetic first folder HTTP");let binding=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("binding"))?;
 let grant=Grant{root:repo_path.clone(),binding:binding.clone(),repo:repo_id.clone()};
 let store=LocalManagedRepository::initialize(&repo_path,binding.clone(),&repo_id,&grant)?;
 let key=KeySuite::new("synthetic first folder key only",&PublicParameters{scheme:1,salt:[73;32],key_version:1},&binding)?;
 let binding_id=crate::repository_key_codec::pack_binding(&binding)?;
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
 let builder=PackBuilder::new(stage,immutable_pack::DEFAULT_PREVIEW_SOFT)?;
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
 let http=HttpFixture{client:reqwest::blocking::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(10)).build()?,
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
 Ok(())
}
