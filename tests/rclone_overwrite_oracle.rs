//! Independent, intentionally opt-in official rclone interoperability oracle.
//! Do not infer a passing result when the executable is inaccessible. Pin the
//! approved absolute official executable, SHA256 and version explicitly. All
//! configuration, passphrases, paths and data below are synthetic and local.
use sha2::{Digest,Sha256};
use std::{fs,io::{Read,Write},path::{Path,PathBuf},process::{Command,Output,Stdio}};
use wps365_sdk::transform::{compress_rclone_parts,compress_rclone_zstd_parts,decompress_rclone_parts_bounded,rclone_compress_data_name,RcloneCrypt,RcloneObjectMetadata,RcloneCompressedParts};
const NAME:&str="fixture.txt";const PASSWORD:&str="fixture-only-rclone-oracle-password";const SALT:&str="fixture-only-rclone-oracle-salt";const LIMIT:usize=8*1024*1024;
#[derive(Clone,Copy,Debug)]enum Compression{Gzip,Zstd}
impl Compression{fn name(self)->&'static str{match self{Self::Gzip=>"gzip",Self::Zstd=>"zstd"}}fn expected_mode(self)->u8{match self{Self::Gzip=>2,Self::Zstd=>4}}fn encode(self,bytes:&[u8])->RcloneCompressedParts{match self{Self::Gzip=>compress_rclone_parts(NAME,bytes,6),Self::Zstd=>compress_rclone_zstd_parts(NAME,bytes,3)}.unwrap()}}
struct Oracle{root:PathBuf,cli:PathBuf,config:PathBuf,wire:PathBuf,crypt:bool,key:RcloneCrypt,mode:Compression}
fn file_sha(path:&Path)->String{let mut f=fs::File::open(path).expect("approved rclone binary must be readable");let mut h=Sha256::new();let mut block=[0u8;65536];loop{let n=f.read(&mut block).unwrap();if n==0{break}h.update(&block[..n]);}format!("{:x}",h.finalize())}
fn slash(p:&Path)->String{p.to_string_lossy().replace('\\',"/")}
impl Oracle{
    fn new(mode:Compression,crypt:bool)->Self{
        let cli=PathBuf::from(std::env::var_os("RCLONE_BIN").expect("explicit approved official RCLONE_BIN required"));assert!(cli.is_absolute());
        let hash=std::env::var("RCLONE_BIN_SHA256").expect("official pinned SHA256 required");assert!(hash.len()==64&&hash.bytes().all(|x|x.is_ascii_hexdigit()));assert!(file_sha(&cli).eq_ignore_ascii_case(&hash),"rclone binary hash mismatch");
        let version=std::env::var("RCLONE_VERSION").expect("explicit official version required");
        let root=tempfile::Builder::new().prefix("cs-rclone-overwrite-fixture-").tempdir().unwrap().keep();println!("synthetic oracle evidence: {}",root.display());let wire=root.join("wire");fs::create_dir(&wire).unwrap();let config=root.join("rclone.conf");fs::write(&config,b"").unwrap();
        let o=Self{root,cli,config,wire,crypt,key:RcloneCrypt::new(PASSWORD,Some(SALT)).unwrap(),mode};
        let out=o.run(&["version"]);assert!(String::from_utf8_lossy(&out.stdout).lines().next()==Some(version.as_str()),"rclone version mismatch");
        let src=slash(&o.wire);let mut conf=String::new();let remote=if crypt{let pw=String::from_utf8(o.run(&["obscure",PASSWORD]).stdout).unwrap();let salt=String::from_utf8(o.run(&["obscure",SALT]).stdout).unwrap();conf.push_str(&format!("[encrypted]\ntype = crypt\nremote = {src}\nfilename_encryption = off\ndirectory_name_encryption = false\nsuffix = .bin\npassword = {}\npassword2 = {}\n",pw.trim(),salt.trim()));"encrypted:".to_string()}else{src};
        let level=if mode.expected_mode()==4{2}else{-1};conf.push_str(&format!("[logical]\ntype = compress\nremote = {remote}\nmode = {}\nlevel = {level}\n",mode.name()));fs::write(&o.config,conf).unwrap();o
    }
    fn command(&self,args:&[&str])->Output{
        let mut c=Command::new(&self.cli);c.env_clear();for key in ["SystemRoot","WINDIR"]{if let Some(value)=std::env::var_os(key){c.env(key,value);}}
        c.env("TEMP",&self.root).env("TMP",&self.root).current_dir(&self.root).arg("--config").arg(&self.config).args(["--retries","1","--low-level-retries","1","--stats","0"]).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child=c.spawn().expect("approved fixed official rclone execution failed");let stdout=child.stdout.take().unwrap();let stderr=child.stderr.take().unwrap();
        let read=|input:Box<dyn Read+Send>|{std::thread::spawn(move||{let mut output=Vec::new();input.take(16*1024*1024).read_to_end(&mut output).unwrap();output})};let out=read(Box::new(stdout));let err=read(Box::new(stderr));
        let deadline=std::time::Instant::now()+std::time::Duration::from_secs(45);let status=loop{if let Some(status)=child.try_wait().unwrap(){break status}if std::time::Instant::now()>=deadline{let _=child.kill();let _=child.wait();let _=out.join();let _=err.join();panic!("approved rclone synthetic fixture timed out")}std::thread::sleep(std::time::Duration::from_millis(50));};
        Output{status,stdout:out.join().unwrap(),stderr:err.join().unwrap()}
    }
    fn run(&self,args:&[&str])->Output{let out=self.command(args);assert!(out.status.success(),"official rclone fixture stage failed: {}",args.first().unwrap_or(&"unknown"));out}
    fn name(&self,plain:&str)->String{if self.crypt{format!("{plain}.bin")}else{plain.into()}}
    fn wrap(&self,bytes:&[u8])->Vec<u8>{if self.crypt{let mut output=Vec::new();self.key.encrypt(bytes,&mut output).unwrap();output}else{bytes.to_vec()}}
    fn unwrap(&self,bytes:&[u8])->Vec<u8>{if self.crypt{let mut output=Vec::new();self.key.decrypt(bytes,&mut output).unwrap();output}else{bytes.to_vec()}}
    fn sdk_pair(&self,plain:&[u8])->Pair{let p=self.mode.encode(plain);assert_eq!(p.metadata_struct.mode,self.mode.expected_mode(),"fixture must use compressed data rather than raw fallback");Pair{data_name:p.data_name,metadata_name:p.metadata_name,data:self.wrap(&p.data),metadata:self.wrap(&p.metadata)}}
    fn metadata_path(&self)->PathBuf{self.wire.join(self.name(&format!("{NAME}.json")))}
    fn official_pair(&self)->Pair{
        let metadata=fs::read(self.metadata_path()).unwrap();let decoded=self.unwrap(&metadata);let m:RcloneObjectMetadata=serde_json::from_slice(&decoded).unwrap();assert!(m.size>=0&&m.size as usize<=LIMIT);assert_eq!(m.mode,self.mode.expected_mode(),"official fixture must use requested compressed mode");let data_name=rclone_compress_data_name(NAME,m.size as u64,m.mode).unwrap();let data=fs::read(self.wire.join(self.name(&data_name))).unwrap();Pair{data_name,metadata_name:format!("{NAME}.json"),data,metadata}
    }
    fn data_only(&self,p:&Pair){fs::write(self.wire.join(self.name(&p.data_name)),&p.data).unwrap();}
    fn metadata_only(&self,p:&Pair){fs::write(self.wire.join(self.name(&p.metadata_name)),&p.metadata).unwrap();}
    fn complete(&self,p:&Pair){self.data_only(p);self.metadata_only(p);}
    fn decode_pair(&self,p:&Pair)->anyhow::Result<Vec<u8>>{decompress_rclone_parts_bounded(&p.data_name,&self.unwrap(&p.data),&self.unwrap(&p.metadata),LIMIT,1024*1024)}
    fn official_cat(&self)->Output{self.command(&["cat","logical:fixture.txt"])}
    fn exact_cat(&self,expected:&[u8]){let out=self.official_cat();assert!(out.status.success()&&out.stdout==expected,"official rclone did not return exact complete logical generation");}
    // Every logical reader view is independently verified. Reading or copying
    // a single correct object cannot prove the entire logical root is unique.
    fn views(&self)->[Output;3]{[self.command(&["lsjson","logical:"]),self.command(&["lsjson","logical:","--recursive"]),self.command(&["lsjson","logical:fixture.txt","--stat"])]}
    fn official_copy(&self)->Output{
        let check=tempfile::Builder::new().prefix("copy-observation-").tempdir_in(&self.root).unwrap().keep();
        assert!(!check.starts_with(&self.wire));let path=check.join("download.txt");assert!(!path.exists());
        let out=self.command(&["copyto","logical:fixture.txt",path.to_str().unwrap(),"--ignore-times"]);
        let bytes=if path.is_file(){fs::read(&path).unwrap()}else{Vec::new()};
        Output{status:out.status,stdout:bytes,stderr:out.stderr}
    }
    fn exact_visible(&self,expected:&[u8]){
        let [plain,recursive,stat]=self.views();
        for (view,is_stat) in [(plain,false),(recursive,false),(stat,true)]{
            let entries=listing_rows(view,is_stat).expect("complete logical listing/stat must succeed");assert_eq!(entries,vec![expected.len()]);
        }
        self.exact_cat(expected);let copy=self.official_copy();assert!(copy.status.success()&&copy.stdout==expected,"official logical copy did not reproduce exact completed bytes");
    }
    fn observed_views(&self,old:&[u8],new:&[u8])->[&'static str;5]{
        let [plain,recursive,stat]=self.views();[
          classify_view(plain,false,old.len(),new.len()),classify_view(recursive,false,old.len(),new.len()),classify_view(stat,true,old.len(),new.len()),
          classify(self.official_cat(),old,new),classify(self.official_copy(),old,new)]
    }
    fn archive_history(&self,p:&Pair,generation:usize)->PathBuf{
        let base=self.root.join("outside-visible-history");fs::create_dir_all(&base).unwrap();
        let path=base.join(format!("generation-{generation:02}"));fs::create_dir(&path).unwrap();
        assert!(!fs::canonicalize(&path).unwrap().starts_with(fs::canonicalize(&self.wire).unwrap()));
        fs::write(path.join(self.name(&p.data_name)),&p.data).unwrap();fs::write(path.join(self.name(&p.metadata_name)),&p.metadata).unwrap();path
    }
    fn verified_history(&self,path:&Path,old:&Pair,expected:&[u8]){
        assert!(!fs::canonicalize(path).unwrap().starts_with(fs::canonicalize(&self.wire).unwrap()));
        let p=Pair{data_name:old.data_name.clone(),metadata_name:old.metadata_name.clone(),data:fs::read(path.join(self.name(&old.data_name))).unwrap(),metadata:fs::read(path.join(self.name(&old.metadata_name))).unwrap()};
        assert!(p.data==old.data&&p.metadata==old.metadata);assert_eq!(self.decode_pair(&p).unwrap(),expected);
        // Open the history generation via a wholly separate temporary visible
        // root, never expose old objects in the current logical root.
        let recovered=Oracle::new(self.mode,self.crypt);assert_ne!(recovered.wire,self.wire);recovered.complete(&p);recovered.exact_visible(expected);
    }
    fn official_write(&self,bytes:&[u8])->Pair{let path=self.root.join("input-fixture.txt");fs::write(&path,bytes).unwrap();self.run(&["copyto",path.to_str().unwrap(),"logical:fixture.txt","--ignore-times"]);self.official_pair()}
    fn discard_old(&self,old:&Pair,new:&Pair){
        // Same physical key has no independently retireable old object. Its
        // actual old bytes only exist in the already-frozen outside history.
        if old.data_name==new.data_name{return;}
        assert_ne!(old.data_name,old.metadata_name);assert_ne!(old.data_name,new.metadata_name);
        assert!(old.data_name.starts_with(&format!("{NAME}."))&&!old.data_name.contains(['/', '\\']));
        let path=self.wire.join(self.name(&old.data_name));let current=self.official_pair();assert!(current.data==new.data&&current.metadata==new.metadata);
        if path.exists(){let info=fs::symlink_metadata(&path).unwrap();assert!(info.is_file()&&!info.file_type().is_symlink());
            #[cfg(windows)] {use std::os::windows::fs::MetadataExt;assert_eq!(info.file_attributes()&0x400,0);}
            assert_eq!(fs::canonicalize(&path).unwrap().parent(),Some(fs::canonicalize(&self.wire).unwrap().as_path()));assert_eq!(fs::read(&path).unwrap(),old.data);
            // Exact synthetic old *physical* object only, no logical Remove,
            // no shared metadata deletion, no history deletion.
            fs::remove_file(&path).unwrap();}
        assert!(!path.exists());
    }
}
#[derive(Clone)]struct Pair{data_name:String,metadata_name:String,data:Vec<u8>,metadata:Vec<u8>}
fn data(which:u8,len:usize)->Vec<u8>{let pattern=match which{0=>b"old generation repeated printable row\n".as_slice(),1=>b"same length replacement distinct row\n".as_slice(),_=>b"different length replacement new bytes\n".as_slice()};pattern.iter().cycle().copied().take(len).collect()}
fn versions()->[Vec<u8>;3]{[data(0,128*1024+31),data(1,128*1024+31),data(2,256*1024+19)]}
fn exact_sdk(o:&Oracle,expected:&[u8]){assert_eq!(o.decode_pair(&o.official_pair()).unwrap(),expected);}
fn classify(out:Output,old:&[u8],next:&[u8])->&'static str{
    if !out.status.success(){if out.stdout.is_empty(){"explicit-error"}else{"error-with-output"}}
    else if out.stdout==old{"old"}else if out.stdout==next{"new"}
    else if out.stdout.len()==old.len()+next.len()&&out.stdout.starts_with(next)&&out.stdout.ends_with(old){"new-then-old"}
    else if out.stdout.len()==old.len()+next.len()&&out.stdout.starts_with(old)&&out.stdout.ends_with(next){"old-then-new"}
    else{"unexpected-bytes"}
}

fn listing_rows(out:Output,stat:bool)->Result<Vec<usize>,&'static str>{
    if !out.status.success(){return Err(if out.stdout.is_empty(){"explicit-error"}else{"error-with-output"});}
    let parsed:serde_json::Value=serde_json::from_slice(&out.stdout).map_err(|_|"unexpected-list-json")?;
    let values=if stat{vec![parsed]}else{parsed.as_array().ok_or("unexpected-list-json")?.clone()};
    let mut lengths=Vec::new();for v in values{
        if v.get("Path").and_then(|x|x.as_str())!=Some(NAME)||v.get("Name").and_then(|x|x.as_str())!=Some(NAME)||v.get("IsDir").and_then(|x|x.as_bool())!=Some(false){return Err("unexpected-logical-entry");}
        let len=v.get("Size").and_then(|x|x.as_u64()).and_then(|n|usize::try_from(n).ok()).ok_or("unknown-logical-size")?;lengths.push(len);
    }Ok(lengths)
}
fn classify_view(out:Output,stat:bool,old:usize,new:usize)->&'static str{
    match listing_rows(out,stat){Err(e)=>e,Ok(v) if v.len()>1=>"duplicate-logical-entry",Ok(v) if v.len()!=1=>"missing-logical-entry",Ok(v) if old==new&&v[0]==old=>"same-length-uninformative",Ok(v) if v[0]==old=>"old",Ok(v) if v[0]==new=>"new",Ok(_)=>"unexpected-logical-size"}
}
#[test]
#[ignore="requires readable, approved, SHA256/version pinned official rclone; never count as passing when unavailable"]
fn pinned_completed_overwrites_both_directions_gzip_zstd_crypt(){
    let vs=versions();let mut completed=0;for mode in [Compression::Gzip,Compression::Zstd]{for crypt in [false,true]{
        // Real SDK pair bytes -> actual official rclone complete reads and
        // overwrite/retry. Same logical size reuses wire data name; different
        // size creates a different compressed wire name.
        let o=Oracle::new(mode,crypt);let mut old=o.sdk_pair(&vs[0]);o.complete(&old);o.exact_visible(&vs[0]);
        for (i,bytes) in vs.iter().enumerate().skip(1){let next=o.sdk_pair(bytes);assert_eq!(old.data_name==next.data_name,i==1);let history=o.archive_history(&old,i);o.complete(&next);exact_sdk(&o,bytes);o.discard_old(&old,&next);o.exact_visible(bytes);o.complete(&next);o.exact_visible(bytes);exact_sdk(&o,bytes);o.verified_history(&history,&old,&vs[i-1]);old=next;completed+=1;}
        // Real official copyto, forced even for same-size names, -> SDK decode.
        let o=Oracle::new(mode,crypt);let mut old=o.official_write(&vs[0]);assert_eq!(o.decode_pair(&old).unwrap(),vs[0]);o.exact_visible(&vs[0]);
        for (i,bytes) in vs.iter().enumerate().skip(1){let history=o.archive_history(&old,i);let next=o.official_write(bytes);assert_eq!(old.data_name==next.data_name,i==1);assert_eq!(o.decode_pair(&next).unwrap(),*bytes);o.exact_visible(bytes);if old.data_name!=next.data_name{assert!(!o.wire.join(o.name(&old.data_name)).exists(),"official completed overwrite leaves obsolete object");}let retry=o.official_write(bytes);assert_eq!(retry.data_name,next.data_name);assert_eq!(o.decode_pair(&retry).unwrap(),*bytes);o.exact_visible(bytes);o.verified_history(&history,&old,&vs[i-1]);old=retry;completed+=1;}
        println!("external completed overwrite oracle passed {:?} crypt={crypt}: two lengths in both directions, including retry",mode);
    }} assert_eq!(completed,16,"eight distinct compression/crypt/length combinations in both directions");
}
#[test]
#[ignore="requires approved pinned official rclone; no external atomic-visibility guarantee presumed"]
fn pinned_pair_interruption_and_retry_visibility(){
    let vs=versions();let mut findings=Vec::new();for mode in [Compression::Gzip,Compression::Zstd]{for crypt in [false,true]{
        // Both SDK-generated and independently official-produced wire objects.
        for independent in [false,true]{let producer=Oracle::new(mode,crypt);let pairs=if independent{vs.iter().map(|b|producer.official_write(b)).collect::<Vec<_>>()}else{vs.iter().map(|b|producer.sdk_pair(b)).collect()};
            for i in 1..pairs.len(){let o=Oracle::new(mode,crypt);let old=&pairs[i-1];let next=&pairs[i];o.complete(old);o.exact_visible(&vs[i-1]);exact_sdk(&o,&vs[i-1]);let history=o.archive_history(old,i);
                // Deliberate synthetic interruption after publishing the next
                // data object, before publishing its metadata sidecar. This is
                // NOT an actual writer-crash test or a production algorithm.
                o.data_only(next);
                if old.data_name==next.data_name{
                    let mismatched=Pair{data_name:old.data_name.clone(),metadata_name:old.metadata_name.clone(),data:next.data.clone(),metadata:old.metadata.clone()};
                    assert!(o.decode_pair(&mismatched).is_err(),"SDK accepted mismatched same-name payload/sidecar");
                }else{exact_sdk(&o,&vs[i-1]);}
                let outcomes=o.observed_views(&vs[i-1],&vs[i]);findings.push((mode,crypt,independent,i,"data-only",outcomes));
                // A full retry must restore exact completed generation. Never
                // delete the old differently named object before confirmation.
                o.complete(next);exact_sdk(&o,&vs[i]);if old.data_name!=next.data_name{let outcomes=o.observed_views(&vs[i-1],&vs[i]);findings.push((mode,crypt,independent,i,"metadata-published-before-retirement",outcomes));}o.discard_old(old,next);o.exact_visible(&vs[i]);o.complete(next);o.exact_visible(&vs[i]);exact_sdk(&o,&vs[i]);o.verified_history(&history,old,&vs[i-1]);
            }
        }
    }}
    assert_eq!(findings.iter().filter(|item|item.4=="data-only").count(),16);assert_eq!(findings.iter().filter(|item|item.4=="metadata-published-before-retirement").count(),8);for item in &findings{println!("interrupted independent reader outcome: {item:?}");}
        assert!(findings.iter().all(|item|item.5.iter().enumerate().all(|(method,outcome)|{
        if item.4=="data-only"{matches!(*outcome,"old"|"explicit-error")||(method<3&&*outcome=="same-length-uninformative")}
        else{matches!(*outcome,"old"|"new"|"explicit-error")}
    })),"ordinary rclone-visible layout did not provide safe whole-root overwrite visibility; do not represent it as an atomic overwrite protocol");
}
