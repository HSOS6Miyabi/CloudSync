use wps365_sdk::transform::*;
use anyhow::Result;
use md5::Digest;
use std::{cell::Cell,fs::{self,File},io::{Read,Seek,SeekFrom},path::{Path,PathBuf}};
const MIB:usize=1024*1024;
fn root(label:&str)->PathBuf{let mut r=[0u8;8];getrandom::fill(&mut r).unwrap();let p=std::env::temp_dir().join(format!("dot-cs-stream-{}-{:016x}-{label}",std::process::id(),u64::from_le_bytes(r)));fs::create_dir(&p).unwrap();fs::create_dir(p.join("stage")).unwrap();p}
fn fixture(n:usize)->Vec<u8>{let pattern=b"synthetic file lines for streaming rclone-compatible data checks\r\n";pattern.iter().cycle().copied().take(n).collect()}
fn expected(b:&[u8])->ExpectedLogical{ExpectedLogical{len:b.len() as u64,blake3:*blake3::hash(b).as_bytes()}}
fn limits()->DecodeStageLimits{DecodeStageLimits{max_plain:128*MIB as u64,max_stored:128*MIB as u64,max_metadata:1024*1024}}
fn md5hex(b:&[u8])->String{md5::Md5::digest(b).iter().map(|x|format!("{x:02x}")).collect()}
fn hash_file(p:&Path)->Result<(u64,[u8;32])>{let mut f=File::open(p)?;let mut h=blake3::Hasher::new();let mut n=0u64;let mut buf=[0u8;65536];loop{let r=f.read(&mut buf)?;if r==0{break}h.update(&buf[..r]);n+=r as u64;}Ok((n,*h.finalize().as_bytes()))}
struct CountRead<'a>{f:File,max:&'a Cell<usize>,total:&'a Cell<u64>}
impl Read for CountRead<'_>{fn read(&mut self,b:&mut[u8])->std::io::Result<usize>{self.max.set(self.max.get().max(b.len()));let n=self.f.read(b)?;self.total.set(self.total.get()+n as u64);Ok(n)}}
impl Seek for CountRead<'_>{fn seek(&mut self,p:SeekFrom)->std::io::Result<u64>{self.f.seek(p)}}
fn run(root:&Path,name:&str,data:&[u8],meta:&[u8],e:ExpectedLogical)->Result<(usize,u64)>{
 let p=root.join(format!("{name}.fixture"));fs::write(&p,data)?;let max=Cell::new(0);let subtotal=Cell::new(0);
 let stage=decode_rclone_pair_to_private_stage(name,CountRead{f:File::open(p)?,max:&max,total:&subtotal},meta,e,limits(),&root.join("stage"))?;
 assert_eq!(stage.len(),e.len);assert_eq!(stage.digest(),e.blake3);assert_eq!(hash_file(stage.path())?,(e.len,e.blake3));assert!(max.get()<=8*MIB);
 drop(stage);assert_eq!(fs::read_dir(root.join("stage"))?.count(),0);Ok((max.get(),subtotal.get()))
}
#[test]fn actual_large_raw_gzip_zstd_stream_stage(){
 let r=root("large");let plain=fixture(64*MIB+23);let e=expected(&plain);
 let raw=RcloneObjectMetadata{mode:RCLONE_COMPRESS_MODE_UNCOMPRESSED,size:plain.len() as i64,md5:md5hex(&plain),mime_type:"application/octet-stream".into(),gzip:None,zstd:None};
 let a=run(&r,"synthetic.bin",&plain,&serde_json::to_vec(&raw).unwrap(),e).unwrap();assert!(a.0<=256*1024);assert_eq!(a.1,e.len);
 let gz=compress_rclone_parts("synthetic.txt",&plain,6).unwrap();assert_eq!(gz.metadata_struct.mode,RCLONE_COMPRESS_MODE_GZIP);let g=run(&r,&gz.data_name,&gz.data,&gz.metadata,e).unwrap();assert!(g.0<=256*1024);
 let z=compress_rclone_zstd_parts("synthetic.txt",&plain,3).unwrap();assert_eq!(z.metadata_struct.mode,RCLONE_COMPRESS_MODE_ZSTD);let b=run(&r,&z.data_name,&z.data,&z.metadata,e).unwrap();
 println!("actual 64MiB raw/gzip/zstd staged stream evidence={} read_request_max={:?}, {:?}, {:?} stored_gz={} stored_zstd={}",r.display(),a,g,b,gz.data.len(),z.data.len());
}
#[test]fn truncated_corrupt_wrong_digest_or_limits_never_return_stage(){
 let r=root("errors");let plain=fixture(12*MIB+31);let e=expected(&plain);let gz=compress_rclone_parts("fixture.txt",&plain,6).unwrap();let z=compress_rclone_zstd_parts("fixture.txt",&plain,3).unwrap();let dest=r.join("stage");
 let invoke=|name:&str,bytes:&[u8],meta:&[u8],e:ExpectedLogical,limits:DecodeStageLimits|{let result=decode_rclone_pair_to_private_stage(name,std::io::Cursor::new(bytes),meta,e,limits,&dest);assert!(result.is_err());assert_eq!(fs::read_dir(&dest).unwrap().count(),0)};
 invoke(&gz.data_name,&gz.data[..gz.data.len()-1],&gz.metadata,e,limits());
 invoke(&z.data_name,&z.data[..z.data.len()-1],&z.metadata,e,limits());
 let mut bad=z.data.clone();let idx=bad.len()-13;bad[idx]^=1;invoke(&z.data_name,&bad,&z.metadata,e,limits());
 let mut wrong=e;wrong.blake3=[9;32];invoke(&z.data_name,&z.data,&z.metadata,wrong,limits());
 let mut meta=gz.metadata_struct.clone();meta.md5="00000000000000000000000000000000".into();invoke(&gz.data_name,&gz.data,&serde_json::to_vec(&meta).unwrap(),e,limits());
 let mut gz_extra=gz.data.clone();gz_extra.push(0);let mut meta=gz.metadata_struct.clone();*meta.gzip.as_mut().unwrap().block_data.as_mut().unwrap().last_mut().unwrap()+=1;
 invoke(&gz.data_name,&gz_extra,&serde_json::to_vec(&meta).unwrap(),e,limits());
 let mut cap=limits();cap.max_plain=e.len-1;invoke(&z.data_name,&z.data,&z.metadata,e,cap);let mut cap=limits();cap.max_stored=z.data.len() as u64-1;invoke(&z.data_name,&z.data,&z.metadata,e,cap);
 let mut cap=limits();cap.max_metadata=z.metadata.len()-1;invoke(&z.data_name,&z.data,&z.metadata,e,cap);
 println!("truncation/corruption/digest/limit no stage evidence={}",r.display());
}
#[test]fn actual_crypt_then_stream_decompression(){
 let r=root("crypt");let plain=fixture(32*MIB+7);let e=expected(&plain);let z=compress_rclone_zstd_parts("fixture.txt",&plain,3).unwrap();let key=RcloneCrypt::new("synthetic stream master",Some("synthetic compatible data salt")).unwrap();
 let encrypted=r.join("encrypted.fixture");key.encrypt(&z.data[..],File::create(&encrypted).unwrap()).unwrap();let mut meta=vec![];key.encrypt(&z.metadata[..],&mut meta).unwrap();
 let source=r.join("authorized-private-source");key.decrypt(File::open(&encrypted).unwrap(),File::create(&source).unwrap()).unwrap();let mut decoded_meta=vec![];key.decrypt(&meta[..],&mut decoded_meta).unwrap();
 let stage=decode_rclone_pair_to_private_stage(&z.data_name,File::open(source).unwrap(),&decoded_meta,e,limits(),&r.join("stage")).unwrap();
 assert_eq!(hash_file(stage.path()).unwrap(),(e.len,e.blake3));drop(stage);
 assert_eq!(fs::read_dir(r.join("stage")).unwrap().count(),0);println!("actual crypt outer stream + seekable Zstd staged output evidence={}",r.display());
}
#[test]fn legacy_empty_md5_raw_gzip_with_authenticated_strong_digest(){
 let r=root("legacy");let plain=fixture(8*MIB+19);let e=expected(&plain);
 let raw=RcloneObjectMetadata{mode:RCLONE_COMPRESS_MODE_UNCOMPRESSED,size:plain.len() as i64,md5:String::new(),mime_type:"application/octet-stream".into(),gzip:None,zstd:None};
 run(&r,"legacy.bin",&plain,&serde_json::to_vec(&raw).unwrap(),e).unwrap();
 let gz=compress_rclone_parts("legacy.txt",&plain,6).unwrap();let mut gm=gz.metadata_struct;gm.md5.clear();run(&r,&gz.data_name,&gz.data,&serde_json::to_vec(&gm).unwrap(),e).unwrap();
 let z=compress_rclone_zstd_parts("legacy.txt",&plain,3).unwrap();let mut zm=z.metadata_struct;zm.md5.clear();assert!(decode_rclone_pair_to_private_stage(&z.data_name,std::io::Cursor::new(&z.data),&serde_json::to_vec(&zm).unwrap(),e,limits(),&r.join("stage")).is_err());
 let mut empty=raw;empty.size=0;let stage=decode_rclone_pair_to_private_stage("empty.bin",std::io::Cursor::new([]),&serde_json::to_vec(&empty).unwrap(),expected(&[]),limits(),&r.join("stage")).unwrap();assert!(stage.is_empty());drop(stage);assert_eq!(fs::read_dir(r.join("stage")).unwrap().count(),0);
 println!("legacy optional MD5 but required authenticated strong hash evidence={}",r.display());
}
#[test]fn mixed_entropy_zstd_actual_large_frame_is_bounded(){
 let r=root("mixed");let mut data=fixture(16*MIB+15);let mut x=0x1234_5678_90ab_cdefu64;
 for (index,block) in data.chunks_mut(MIB).enumerate(){if index%2==1{for bytes in block.chunks_mut(8){x^=x<<13;x^=x>>7;x^=x<<17;bytes.copy_from_slice(&x.to_le_bytes()[..bytes.len()]);}}}
 let z=compress_rclone_zstd_parts("mixed.bin",&data,3).unwrap();assert_eq!(z.metadata_struct.mode,RCLONE_COMPRESS_MODE_ZSTD);
 let (max,total)=run(&r,&z.data_name,&z.data,&z.metadata,expected(&data)).unwrap();assert!(max>512*1024&&max<=8*MIB);
 println!("mixed-entropy actual Zstd frame reading max={max} total={total} stored={} evidence={}",z.data.len(),r.display());
}
