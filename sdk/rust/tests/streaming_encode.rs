use wps365_sdk::transform::*;
use anyhow::Result;
use std::{cell::Cell,fs::{self,File},io::{Read,Seek,SeekFrom,Cursor},path::{Path,PathBuf}};
const MIB:usize=1024*1024;
fn root(label:&str)->PathBuf{let mut r=[0u8;8];getrandom::fill(&mut r).unwrap();let p=std::env::temp_dir().join(format!("dot-cs-encode-{}-{:016x}-{label}",std::process::id(),u64::from_le_bytes(r)));fs::create_dir(&p).unwrap();fs::create_dir(p.join("stage")).unwrap();p}
fn fixture(n:usize)->Vec<u8>{b"synthetic streaming pair fixture contents\n".iter().cycle().copied().take(n).collect()}
fn random(n:usize)->Vec<u8>{let mut data=vec![0u8;n];let mut x=0x1234_5678_90ab_cdefu64;for bytes in data.chunks_mut(8){x^=x<<13;x^=x>>7;x^=x<<17;bytes.copy_from_slice(&x.to_le_bytes()[..bytes.len()]);}data}
fn expected(b:&[u8])->ExpectedLogical{ExpectedLogical{len:b.len() as u64,blake3:*blake3::hash(b).as_bytes()}}
fn limits()->DecodeStageLimits{DecodeStageLimits{max_plain:128*MIB as u64,max_stored:128*MIB as u64,max_metadata:MIB}}
fn hash_file(p:&Path)->Result<(u64,[u8;32])>{let mut f=File::open(p)?;let mut h=blake3::Hasher::new();let mut n=0u64;let mut b=[0u8;65536];loop{let k=f.read(&mut b)?;if k==0{break}h.update(&b[..k]);n+=k as u64;}Ok((n,*h.finalize().as_bytes()))}
struct Observed<'a>{f:File,max:&'a Cell<usize>,total:&'a Cell<u64>}
impl Read for Observed<'_>{fn read(&mut self,b:&mut[u8])->std::io::Result<usize>{self.max.set(self.max.get().max(b.len()));let n=self.f.read(b)?;self.total.set(self.total.get()+n as u64);Ok(n)}}
impl Seek for Observed<'_>{fn seek(&mut self,p:SeekFrom)->std::io::Result<u64>{self.f.seek(p)}}
fn check_pair(r:&Path,path:&Path,e:ExpectedLogical,m:CompressModeV2,level:u32,old:&RcloneCompressedParts)->Result<(usize,u64)>{
 let max=Cell::new(0);let total=Cell::new(0);let pair=encode_rclone_pair_to_private_stage_v2("synthetic.txt",Observed{f:File::open(path)?,max:&max,total:&total},e,m,level,limits(),&r.join("stage"))?;
 assert_eq!(pair.data_name,old.data_name);assert_eq!(pair.metadata_name,old.metadata_name);assert_eq!(pair.metadata_struct,old.metadata_struct);assert_eq!(pair.metadata,old.metadata);
 assert_eq!(hash_file(pair.data_path())?,(pair.data_len,pair.data_blake3));assert_eq!(pair.data_blake3,*blake3::hash(&old.data).as_bytes());assert_eq!(pair.data_len,old.data.len() as u64);
 let decoded=decode_rclone_pair_to_private_stage(&pair.data_name,File::open(pair.data_path())?,&pair.metadata,e,limits(),&r.join("stage"))?;
 assert_eq!(hash_file(decoded.path())?,(e.len,e.blake3));drop(decoded);drop(pair);assert_eq!(fs::read_dir(r.join("stage"))?.count(),0);assert!(max.get()<=MIB);Ok((max.get(),total.get()))
}
// Two reads: one measures the compressed size, one writes the single stage.
#[test]fn actual_large_stream_pair_matches_existing_buffered_format(){
 let r=root("large");let plain=fixture(32*MIB+17);let e=expected(&plain);let path=r.join("plain.fixture");fs::write(&path,&plain).unwrap();
 let gz=compress_rclone_parts("synthetic.txt",&plain,6).unwrap();assert_eq!(gz.metadata_struct.mode,RCLONE_COMPRESS_MODE_GZIP);let g=check_pair(&r,&path,e,CompressModeV2::Gzip,6,&gz).unwrap();assert_eq!(g.1,e.len*2);
 let z=compress_rclone_zstd_parts("synthetic.txt",&plain,3).unwrap();assert_eq!(z.metadata_struct.mode,RCLONE_COMPRESS_MODE_ZSTD);let zz=check_pair(&r,&path,e,CompressModeV2::Zstd,3,&z).unwrap();assert_eq!(zz.1,e.len*2);
 println!("actual 32MiB+17 stream encoder old wire byte/hash equality gzip={g:?} zstd={zz:?} evidence={}",r.display());
}
struct ChangedOnRetry{c:Cursor<Vec<u8>>,starts:u32}
impl Read for ChangedOnRetry{fn read(&mut self,b:&mut[u8])->std::io::Result<usize>{let start=self.c.position();let n=self.c.read(b)?;if self.starts>=2&&start==0&&n>0{b[0]^=1;}Ok(n)}}
impl Seek for ChangedOnRetry{fn seek(&mut self,p:SeekFrom)->std::io::Result<u64>{if matches!(p,SeekFrom::Start(0)){self.starts+=1;}self.c.seek(p)}}
#[test]fn incompressible_raw_fallback_revalidates_source(){
 let r=root("fallback");let plain=random(16*MIB+19);let e=expected(&plain);let path=r.join("random.fixture");fs::write(&path,&plain).unwrap();
 let gz=compress_rclone_parts("synthetic.txt",&plain,6).unwrap();assert_eq!(gz.metadata_struct.mode,RCLONE_COMPRESS_MODE_UNCOMPRESSED);let g=check_pair(&r,&path,e,CompressModeV2::Gzip,6,&gz).unwrap();assert_eq!(g.1,2*e.len);
 let z=compress_rclone_zstd_parts("synthetic.txt",&plain,3).unwrap();assert_eq!(z.metadata_struct.mode,RCLONE_COMPRESS_MODE_UNCOMPRESSED);let zz=check_pair(&r,&path,e,CompressModeV2::Zstd,3,&z).unwrap();assert_eq!(zz.1,2*e.len);
 let fail=encode_rclone_pair_to_private_stage_v2("synthetic.txt",ChangedOnRetry{c:Cursor::new(plain),starts:0},e,CompressModeV2::Zstd,3,limits(),&r.join("stage"));
 assert!(fail.is_err());assert_eq!(fs::read_dir(r.join("stage")).unwrap().count(),0);
 println!("actual 16MiB+19 raw fallback two reads and mutated second read rejection gzip={g:?} zstd={zz:?} evidence={}",r.display());
}
#[test]fn encoder_limits_hash_empty_and_source_size(){
 let r=root("limits");let p=fixture(4*MIB+3);let e=expected(&p);let stage=r.join("stage");
 let invoke=|name:&str,expected:ExpectedLogical,limits:DecodeStageLimits|{assert!(encode_rclone_pair_to_private_stage_v2(name,Cursor::new(&p),expected,CompressModeV2::Zstd,3,limits,&stage).is_err());assert_eq!(fs::read_dir(&stage).unwrap().count(),0);};
 let mut bad=e;bad.blake3=[17;32];invoke("fixture.txt",bad,limits());bad=e;bad.len-=1;invoke("fixture.txt",bad,limits());invoke("../fixture.txt",e,limits());
 let mut lim=limits();lim.max_plain=e.len-1;invoke("fixture.txt",e,lim);let mut lim=limits();lim.max_stored=1;invoke("fixture.txt",e,lim);let mut lim=limits();lim.max_metadata=10;invoke("fixture.txt",e,lim);
 let raw=encode_rclone_pair_to_private_stage_v2("fixture.txt",Cursor::new(&p),e,CompressModeV2::Off,3,limits(),&stage).unwrap();assert_eq!(raw.metadata_struct.mode,RCLONE_COMPRESS_MODE_UNCOMPRESSED);assert_eq!(hash_file(raw.data_path()).unwrap(),(e.len,e.blake3));drop(raw);
 let ep=expected(&[]);let empty=encode_rclone_pair_to_private_stage_v2("empty.txt",Cursor::new([]),ep,CompressModeV2::Gzip,6,limits(),&stage).unwrap();assert_eq!(empty.data_len,0);assert_eq!(empty.metadata_struct.mode,RCLONE_COMPRESS_MODE_UNCOMPRESSED);drop(empty);assert_eq!(fs::read_dir(stage).unwrap().count(),0);
 println!("actual encode limits, source strong identity, empty/raw stage evidence={}",r.display());
}
#[test]fn actual_stream_upload_compress_then_crypt_then_decode(){
 let r=root("crypt");let plain=fixture(24*MIB+33);let e=expected(&plain);let stage=r.join("stage");
 let pair=encode_rclone_pair_to_private_stage_v2("fixture.txt",Cursor::new(&plain),e,CompressModeV2::Zstd,3,limits(),&stage).unwrap();
 let key=RcloneCrypt::new("synthetic stream master",Some("synthetic rclone crypt salt")).unwrap();
 let enc=r.join("encrypted.fixture");key.encrypt(File::open(pair.data_path()).unwrap(),File::create(&enc).unwrap()).unwrap();
 let mut meta=vec![];key.encrypt(&pair.metadata[..],&mut meta).unwrap();let path=r.join("decrypted-pair.fixture");key.decrypt(File::open(enc).unwrap(),File::create(&path).unwrap()).unwrap();let mut decoded_meta=vec![];key.decrypt(&meta[..],&mut decoded_meta).unwrap();
 let output=decode_rclone_pair_to_private_stage(&pair.data_name,File::open(path).unwrap(),&decoded_meta,e,limits(),&stage).unwrap();assert_eq!(hash_file(output.path()).unwrap(),(e.len,e.blake3));drop(output);drop(pair);assert_eq!(fs::read_dir(stage).unwrap().count(),0);
 println!("actual 24MiB+33 stream encoder + outer Crypt + decoder evidence={}",r.display());
}
