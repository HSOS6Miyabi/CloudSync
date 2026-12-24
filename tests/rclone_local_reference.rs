#![cfg(windows)]
// Detached test-only SDK reference seam. No rclone process, network, user config, or real credentials.
// The operator supplies only the previously generated, pinned synthetic local reference root.
use serde_json::Value;
use sha2::{Digest,Sha256};
use std::{collections::BTreeSet,fs,path::{Path,PathBuf}};
use wps365_sdk::transform::{RcloneCrypt,compress_rclone_parts,compress_rclone_zstd_parts,decompress_rclone_parts_bounded,parse_rclone_compress_data_name};
fn pin(name:&str)->String{std::env::var(name).expect("explicit reviewed synthetic fixture runner pin")}
fn nonce(s:&str){assert!(s.len()==32&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)));}
fn digest(s:&str){assert!(s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||(b'A'..=b'F').contains(&b)));}
const CASES:[&str;7]=["plain","crypt-bin","crypt-none","gzip","zstd","gzip-crypt-none","zstd-crypt-none"];
const NAMES:[&str;5]=["block-exact.bin","block-minus.bin","block-plus.bin","empty.bin","name.with.dots.txt"];
fn sha(b:&[u8])->String{format!("{:X}",Sha256::digest(b))}
fn ordinary_meta(m:&fs::Metadata,dir:bool){let ty=m.file_type();assert!(!ty.is_symlink());assert_eq!(m.is_dir(),dir);if !dir{assert!(m.is_file());}
 use std::os::windows::fs::MetadataExt;assert_eq!(m.file_attributes()&0x400,0,"reparse fixture");}
fn ordinary(p:&Path,dir:bool){ordinary_meta(&fs::symlink_metadata(p).expect("owned fixture metadata"),dir);}
fn ordinary_ancestors(p:&Path){assert!(p.is_absolute());for ancestor in p.ancestors(){ordinary(ancestor,true);}}
fn leaf(s:&str){assert!(!s.is_empty()&&s.len()<256&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'-'|b'_'))&&s!="."&&s!="..");}
#[derive(Debug,PartialEq,Eq)]
struct HandleIdentity{volume:u32,index:u64,links:u32,size:u64,modified:u64}
fn handle_identity(f:&fs::File)->HandleIdentity{
 use std::os::windows::io::AsRawHandle;
 use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
 let mut v:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
 assert_ne!(unsafe{GetFileInformationByHandle(f.as_raw_handle() as _,&mut v)},0,"fixture file handle identity unavailable");
 assert_eq!(v.dwFileAttributes&0x410,0,"fixture handle must be an ordinary file");
 assert_eq!(v.nNumberOfLinks,1,"fixture must have a distinct file identity");
 HandleIdentity{volume:v.dwVolumeSerialNumber,index:(u64::from(v.nFileIndexHigh)<<32)|u64::from(v.nFileIndexLow),links:v.nNumberOfLinks,size:(u64::from(v.nFileSizeHigh)<<32)|u64::from(v.nFileSizeLow),modified:(u64::from(v.ftLastWriteTime.dwHighDateTime)<<32)|u64::from(v.ftLastWriteTime.dwLowDateTime)}
}
fn read_bounded(p:&Path,cap:u64,expected_sha:&str)->Vec<u8>{
 use std::{io::Read,os::windows::fs::OpenOptionsExt};
 use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT};
 ordinary_ancestors(p.parent().expect("fixture parent"));ordinary(p,false);
 // No following a final reparse, and deny concurrent write/delete while read.
 let mut f=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p).expect("owned ordinary fixture");
 ordinary_meta(&f.metadata().unwrap(),false);let before=handle_identity(&f);assert!(before.size<=cap);
 let mut b=Vec::new();(&mut f).take(cap.checked_add(1).unwrap()).read_to_end(&mut b).unwrap();
 let after=handle_identity(&f);assert_eq!(before,after);assert_eq!(b.len() as u64,before.size);assert!(b.len() as u64<=cap);
 ordinary_ancestors(p.parent().unwrap());ordinary(p,false);
 assert!(sha(&b)==expected_sha,"pinned fixture digest differs");b
}
fn field<'a>(v:&'a Value,k:&str)->&'a str{v[k].as_str().expect("fixture field")}
fn verified(dir:&Path,v:&Value)->Vec<u8>{let name=field(v,"name");leaf(name);let b=read_bounded(&dir.join(name),128*1024+4096,field(v,"sha256"));assert_eq!(b.len() as u64,v["bytes"].as_u64().unwrap());b}
fn seal(k:&RcloneCrypt,b:&[u8])->Vec<u8>{let mut o=Vec::new();k.encrypt(b,&mut o).unwrap();o}
fn open(k:&RcloneCrypt,b:&[u8])->Vec<u8>{let mut o=Vec::new();k.decrypt(b,&mut o).unwrap();o}
fn write_new(dir:&Path,name:&str,b:&[u8])->Value{
 use std::io::Write;leaf(name);ordinary_ancestors(dir);
 let mut f=fs::OpenOptions::new().write(true).create_new(true).open(dir.join(name)).unwrap();
 f.write_all(b).unwrap();f.sync_all().unwrap();drop(f);
 let hash=sha(b);let readback=read_bounded(&dir.join(name),128*1024+4096,&hash);assert_eq!(readback,b);
 serde_json::json!({"name":name,"bytes":b.len(),"sha256":hash})
}
#[test]
#[ignore="requires explicitly prepared official rclone v1.76.1 local synthetic reference; no ordinary suite access"]
fn official_rclone_reference_import_and_sdk_wire_export(){
// Generic ignored test: reviewed runner selects independently verified synthetic inputs.
 let root_nonce=pin("CS_RCLONE_ROOT_NONCE");nonce(&root_nonce);
 let reference_sha=pin("CS_RCLONE_REFERENCE_SHA256");digest(&reference_sha);
 let owner_sha=pin("CS_RCLONE_OWNER_RECEIPT_SHA256");digest(&owner_sha);
 let expected_export_name=pin("CS_RCLONE_EXPORT_BASENAME");leaf(&expected_export_name);
 let export_nonce=expected_export_name.strip_prefix("cs-rclone-sdk-export-v1761-").expect("owned export basename");
 nonce(export_nonce);assert_ne!(export_nonce,root_nonce.as_str());
 let temp=std::env::temp_dir();ordinary_ancestors(&temp);let temp=temp.canonicalize().unwrap();
 let root=PathBuf::from(pin("CS_RCLONE_SYNTHETIC_ROOT"));ordinary_ancestors(&root);
 let root=root.canonicalize().unwrap();assert_eq!(root.parent(),Some(temp.as_path()));
 let reference_basename=format!("cs-rclone-reference-v1761-{root_nonce}");
 assert_eq!(root.file_name().and_then(|s|s.to_str()),Some(reference_basename.as_str()));
 let owner_path=PathBuf::from(pin("CS_RCLONE_OWNER_RECEIPT"));ordinary_ancestors(owner_path.parent().expect("owner receipt directory"));
 ordinary(&owner_path,false);let owner_path=owner_path.canonicalize().unwrap();
 assert_eq!(owner_path.file_name().and_then(|s|s.to_str()),Some("owner-receipt.json"));
 let owner_dir=owner_path.parent().unwrap();assert_eq!(owner_dir.parent(),Some(temp.as_path()));
 let owner_dir_name=owner_dir.file_name().and_then(|s|s.to_str()).expect("independent owner directory");
 let owner_nonce=owner_dir_name.strip_prefix("dot-rclone-independent-owner-").expect("independent owner directory");nonce(owner_nonce);
 assert_ne!(owner_nonce,root_nonce.as_str());assert_ne!(owner_nonce,export_nonce);
 assert!(!owner_path.starts_with(&root),"owner receipt must be independent of reference root");
 let owner:Value=serde_json::from_slice(&read_bounded(&owner_path,64*1024,&owner_sha)).unwrap();
 assert_eq!(field(&owner,"scope"),"owned synthetic rclone reference; SDK export only");
 assert_eq!(field(&owner,"root_nonce"),root_nonce.as_str());assert_eq!(field(&owner,"reference_sha256"),reference_sha.as_str());
 assert_eq!(field(&owner,"canonical_root"),root.to_str().expect("canonical fixture root"));
 let export_name=field(&owner,"export_basename");assert_eq!(export_name,expected_export_name.as_str());
 assert!(!temp.join(export_name).exists(),"new independent export only");
 let marker:Value=serde_json::from_slice(&read_bounded(&root.join("owner-marker.json"),64*1024,field(&owner,"owner_marker_sha256"))).unwrap();
 assert_eq!(field(&marker,"scope"),"new synthetic local rclone reference only");assert_eq!(field(&marker,"root_nonce"),root_nonce.as_str());
 assert_eq!(field(&marker,"tool_sha256"),field(&owner,"tool_sha256"));assert_eq!(owner["independent_actual_record_count"].as_u64(),Some(90));assert_eq!(owner["verified_wire"].as_u64(),Some(55));assert_eq!(owner["verified_logical"].as_u64(),Some(35));
 let receipt=read_bounded(&root.join("reference.json"),128*1024,&reference_sha);let receipt:Value=serde_json::from_slice(&receipt).unwrap();
 assert_eq!(field(&receipt,"scope"),"rclone self-roundtrip synthetic local only; no CS interoperability");
 let cases=receipt["cases"].as_array().unwrap();assert_eq!(cases.len(),CASES.len());
 let key_bytes=read_bounded(&root.join("fixture-key.txt"),128,field(&owner,"synthetic_fixture_key_sha256"));
 assert_eq!(key_bytes.len() as u64,owner["synthetic_fixture_key_bytes"].as_u64().expect("synthetic key receipt length"));
 let key=std::str::from_utf8(&key_bytes).unwrap();let suffix=key.strip_prefix("cs-synthetic-only-").expect("not own synthetic key");assert!(suffix.len()==32&&suffix.bytes().all(|b|b.is_ascii_hexdigit()));let k=RcloneCrypt::new(key,None).unwrap();
 let plain_dir=root.join("wire-plain");ordinary(&plain_dir,true);let plain_case=cases.iter().find(|c|field(c,"case")=="plain").unwrap();let plain_refs=plain_case["wire"].as_array().unwrap();assert_eq!(plain_refs.len(),NAMES.len());
 // Every exact case reads only pinned reference files. Do not infer identity from an arbitrary directory listing.
 for name in CASES{let case=cases.iter().find(|c|field(c,"case")==name).expect("unique known case");assert_eq!(cases.iter().filter(|c|field(c,"case")==name).count(),1);let wire=case["wire"].as_array().unwrap();let restored=case["restored"].as_array().unwrap();let packed=name.contains("gzip")||name.contains("zstd");let crypt=name.starts_with("crypt-")||name.ends_with("crypt-none");assert_eq!(wire.len(),NAMES.len()*if packed{2}else{1});assert_eq!(restored.len(),NAMES.len());let dir=root.join(format!("wire-{name}"));ordinary(&dir,true);let mut consumed=BTreeSet::new();
  for logical in NAMES{let pr=plain_refs.iter().find(|v|field(v,"name")==logical).unwrap();let expected=verified(&plain_dir,pr);let rr=restored.iter().find(|v|field(v,"name")==logical).unwrap();assert_eq!(expected.len() as u64,rr["bytes"].as_u64().unwrap());assert_eq!(sha(&expected),field(rr,"sha256"));
   let decoded=if packed{let marker=format!("{logical}.json");let meta=wire.iter().find(|v|field(v,"name")==marker).unwrap();let data:Vec<_>=wire.iter().filter(|v|parse_rclone_compress_data_name(field(v,"name")).is_some_and(|(n,_)|n==logical)).collect();assert_eq!(data.len(),1);let dn=field(data[0],"name");assert!(consumed.insert(dn.to_owned())&&consumed.insert(marker));let d=verified(&dir,data[0]);let m=verified(&dir,meta);let(d,m)=if crypt{(open(&k,&d),open(&k,&m))}else{(d,m)};decompress_rclone_parts_bounded(dn,&d,&m,128*1024,4096).unwrap()}
   else{let filename=if name=="crypt-bin"{format!("{logical}.bin")}else{logical.to_owned()};let r=wire.iter().find(|v|field(v,"name")==filename).unwrap();assert!(consumed.insert(filename));let d=verified(&dir,r);if crypt{open(&k,&d)}else{d}};
   assert_eq!(decoded,expected,"official rclone data did not decode to original");
  }
  assert_eq!(consumed.len(),wire.len());
 }
 // Export only after *all* official-reference inputs pass. Actual rclone must independently consume these directories in a separate step.
 let out=temp.join(export_name);fs::create_dir(&out).expect("new independent SDK export directory only");ordinary_ancestors(&out);let mut exports=Vec::new();
 for name in CASES{let dir=out.join(name);fs::create_dir(&dir).unwrap();let packed=name.contains("gzip")||name.contains("zstd");let crypt=name.starts_with("crypt-")||name.ends_with("crypt-none");let mut names=BTreeSet::new();let mut records=Vec::new();
  for logical in NAMES{let pr=plain_refs.iter().find(|v|field(v,"name")==logical).unwrap();let b=verified(&plain_dir,pr);
   if packed{let pair=if name.contains("gzip"){compress_rclone_parts(logical,&b,6).unwrap()}else{compress_rclone_zstd_parts(logical,&b,3).unwrap()};assert!(names.insert(pair.data_name.clone())&&names.insert(pair.metadata_name.clone()));let (data,meta)=if crypt{(seal(&k,&pair.data),seal(&k,&pair.metadata))}else{(pair.data,pair.metadata)};records.push(write_new(&dir,&pair.data_name,&data));records.push(write_new(&dir,&pair.metadata_name,&meta));}
   else{let wire=if name=="crypt-bin"{format!("{logical}.bin")}else{logical.to_owned()};assert!(names.insert(wire.clone()));let b=if crypt{seal(&k,&b)}else{b};records.push(write_new(&dir,&wire,&b));}
  }
  let reference_names:BTreeSet<_>=cases.iter().find(|c|field(c,"case")==name).unwrap()["wire"].as_array().unwrap().iter().map(|v|field(v,"name").to_owned()).collect();assert_eq!(names,reference_names,"SDK wire naming differs from pinned official reference");
  records.sort_by(|a,b|field(a,"name").cmp(field(b,"name")));exports.push(serde_json::json!({"case":name,"wire":records}));
 }
 let export_receipt=serde_json::json!({"scope":"SDK export only; independent official rclone consumption not yet established","reference_sha256":reference_sha,"owner_receipt_sha256":owner_sha,"root_nonce":root_nonce,"export_basename":export_name,"cases":exports});
 let bytes=serde_json::to_vec_pretty(&export_receipt).unwrap();let _=write_new(&out,"sdk-export-receipt.json",&bytes);
}