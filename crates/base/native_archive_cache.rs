//! Trusted optional native artifact cache. An embedded receipt is a corruption
//! fence, not a signature for an untrusted cache owner. No bare filename is an
//! authority and no writer replaces a shared cache entry.
use std::{fs::{self, File}, io::{self, Read, Write}, path::Path};
const MAGIC:&[u8;8]=b"CSNATV2\0";
const HEADER:u64=8+64+8+64;
// Native C++ archives are small; oversized artifacts are ordinary misses.
const MAX_ARCHIVE:u64=1024*1024*1024;
fn invalid(msg:&'static str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,msg)}
fn hex(v:&str)->bool{v.len()==64&&v.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn nonreparse(meta:&fs::Metadata)->bool{
    if meta.file_type().is_symlink(){return false}
    #[cfg(windows)]{
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes()&0x400!=0{return false}
    }
    true
}
fn ordinary(path:&Path)->io::Result<File>{
    let meta=fs::symlink_metadata(path)?;if !meta.is_file()||!nonreparse(&meta){return Err(invalid("non-regular or reparse native archive cache file"))}
    let f=File::open(path)?;let meta=f.metadata()?;if !meta.is_file()||!nonreparse(&meta){return Err(invalid("non-regular or reparse native archive cache file"))}Ok(f)
}
fn directory(path:&Path)->io::Result<()>{
    if !path.is_absolute()||path.components().any(|c|matches!(c,std::path::Component::ParentDir)){return Err(invalid("invalid native archive cache directory path"))}
    for ancestor in path.ancestors().filter(|p|p.is_absolute()){
        let meta=fs::symlink_metadata(ancestor)?;
        if !meta.is_dir()||!nonreparse(&meta){return Err(invalid("non-directory or reparse native archive cache ancestor"))}
    }Ok(())
}
fn optional_regular(path:&Path)->io::Result<()>{
    match fs::symlink_metadata(path){
        Ok(meta) if meta.is_file()&&nonreparse(&meta)=>Ok(()),
        Ok(_)=>Err(invalid("non-regular or reparse native archive destination")),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(()),Err(e)=>Err(e)
    }
}
fn cache_directory(path:&Path)->io::Result<()>{
    match directory(path){
        Ok(())=>Ok(()),
        Err(e) if e.kind()==io::ErrorKind::NotFound=>{
            directory(parent(path)?)?;
            match fs::create_dir(path){Ok(())=>{},Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>{},Err(e)=>return Err(e)}
            directory(path)
        },Err(e)=>Err(e)
    }
}
fn read_exact_or_invalid(f:&mut File,buf:&mut [u8],msg:&'static str)->io::Result<()>{
    match f.read_exact(buf){
        Ok(())=>Ok(()),
        Err(e) if e.kind()==io::ErrorKind::UnexpectedEof=>Err(invalid(msg)),
        Err(e)=>Err(e),
    }
}
fn receipt(f:&mut File,key:&str)->io::Result<(u64,String)>{
    if !hex(key){return Err(invalid("invalid native archive cache key"))}
    let mut magic=[0;8];let mut bound=[0;64];let mut len=[0;8];let mut digest=[0;64];
    read_exact_or_invalid(f,&mut magic,"truncated native archive receipt header")?;
    read_exact_or_invalid(f,&mut bound,"truncated native archive receipt header")?;
    read_exact_or_invalid(f,&mut len,"truncated native archive receipt header")?;
    read_exact_or_invalid(f,&mut digest,"truncated native archive receipt header")?;
    let len=u64::from_le_bytes(len);let digest=String::from_utf8(digest.to_vec()).map_err(|_|invalid("invalid native archive receipt digest encoding"))?;
    if &magic!=MAGIC{return Err(invalid("invalid native archive receipt magic"))}
    if bound.as_slice()!=key.as_bytes(){return Err(invalid("native archive receipt key mismatch"))}
    if !hex(&digest){return Err(invalid("invalid native archive receipt digest"))}
    if len==0||len>MAX_ARCHIVE||HEADER.checked_add(len)!=Some(f.metadata()?.len()){
        return Err(invalid("invalid or truncated native archive receipt extent"));
    }
    Ok((len,digest))
}
fn copy_checked(input:&mut File,output:&mut impl Write,len:u64,digest:&str)->io::Result<()>{
    let mut hash=blake3::Hasher::new();let mut left=len;let mut buf=[0u8;64*1024];
    while left>0{
        let n=left.min(buf.len()as u64)as usize;
        read_exact_or_invalid(input,&mut buf[..n],"truncated native archive payload")?;
        output.write_all(&buf[..n])?;hash.update(&buf[..n]);left-=n as u64;
    }
    let mut extra=[0u8;1];
    if input.read(&mut extra)?!=0{return Err(invalid("trailing bytes after native archive payload"))}
    if hash.finalize().to_hex().as_str()!=digest{return Err(invalid("native archive BLAKE3 digest mismatch"))}
    Ok(())
}
fn parent(path:&Path)->io::Result<&Path>{path.parent().ok_or_else(||invalid("missing native archive cache parent path"))}
/// Only verified producer content reaches the private OUT_DIR filename.
pub(super) fn restore(entry:&Path,destination:&Path,key:&str)->io::Result<String>{
    directory(parent(entry)?)?;directory(parent(destination)?)?;optional_regular(destination)?;
    let mut f=ordinary(entry)?;let (len,digest)=receipt(&mut f,key)?;
    let mut tmp=tempfile::NamedTempFile::new_in(parent(destination)?)?;
    copy_checked(&mut f,tmp.as_file_mut(),len,&digest)?;tmp.as_file().sync_all()?;
    directory(parent(destination)?)?;optional_regular(destination)?;
    tmp.persist(destination).map_err(|e|e.error)?;
    Ok(digest)
}
fn verify_existing(entry:&Path,key:&str)->io::Result<()>{
    let mut f=ordinary(entry)?;let (len,digest)=receipt(&mut f,key)?;
    copy_checked(&mut f,&mut io::sink(),len,&digest)
}
/// A completed bundle is atomically linked into the shared namespace without
/// overwrite. A partial or foreign incumbent remains undisturbed; no retry
/// replaces it. Filesystems without hard links simply miss the shared cache.
pub(super) fn publish(entry:&Path,archive:&Path,key:&str,digest:&str)->io::Result<()>{
    if !hex(key)||!hex(digest){return Err(invalid("invalid native archive cache key or digest"))}
    let dir=parent(entry)?;cache_directory(dir)?;
    match fs::symlink_metadata(entry){
        Ok(_)=>return verify_existing(entry,key),
        Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
        Err(e)=>return Err(e),
    }
    let mut input=ordinary(archive)?;let len=input.metadata()?.len();if len==0||len>MAX_ARCHIVE{return Err(invalid("invalid native archive size"))}
    let mut tmp=tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(MAGIC)?;tmp.write_all(key.as_bytes())?;tmp.write_all(&len.to_le_bytes())?;tmp.write_all(digest.as_bytes())?;
    copy_checked(&mut input,tmp.as_file_mut(),len,digest)?;tmp.as_file().sync_all()?;
    directory(dir)?;
    match fs::hard_link(tmp.path(),entry){
        Ok(())=>verify_existing(entry,key),
        Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>verify_existing(entry,key),
        Err(e)=>Err(e),
    }
}
#[cfg(test)] mod tests{
    use super::*;
    fn digest(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
    #[test] fn native_cache_requires_complete_receipt_and_exact_key()->io::Result<()>{
        let d=tempfile::tempdir()?;let src=d.path().join("private.lib");let entry=d.path().join("cache.archive-v2");let out=d.path().join("output.lib");
        let good=b"actual complete native fixture";let key=digest(b"source+target+compiler+flags");let wrong=digest(b"source+target+compiler+different flags");
        fs::write(&src,good)?;fs::write(&out,b"previous owned output")?;fs::write(&entry,good)?;
        assert!(restore(&entry,&out,&key).is_err());assert_eq!(fs::read(&out)?,b"previous owned output");
        assert!(publish(&entry,&src,&key,&digest(good)).is_err());assert_eq!(fs::read(&entry)?,good);
        let entry=d.path().join("good.archive-v2");assert!(publish(&entry,&src,&key,&wrong).is_err());assert!(!entry.exists());
        publish(&entry,&src,&key,&digest(good))?;
        assert!(restore(&entry,&out,&wrong).is_err());assert_eq!(fs::read(&out)?,b"previous owned output");
        assert_eq!(restore(&entry,&out,&key)?,digest(good));assert_eq!(fs::read(&out)?,good);
        let mut corrupt=fs::read(&entry)?;let last=corrupt.len()-1;corrupt[last]^=1;fs::write(&entry,&corrupt)?;
        assert!(restore(&entry,&out,&key).is_err());assert_eq!(fs::read(&out)?,good);
        assert!(publish(&entry,&src,&key,&digest(good)).is_err());assert_eq!(fs::read(&entry)?,corrupt);
        fs::write(&entry,&corrupt[..corrupt.len()-1])?;assert!(restore(&entry,&out,&key).is_err());
        let mut oversized=corrupt;oversized[72..80].copy_from_slice(&(MAX_ARCHIVE+1).to_le_bytes());fs::write(&entry,&oversized)?;
        assert!(restore(&entry,&out,&key).is_err());assert_eq!(fs::read(&out)?,good);
        let wrong_target=d.path().join("directory.lib");fs::create_dir(&wrong_target)?;
        assert!(restore(&entry,&wrong_target,&key).is_err());assert!(wrong_target.is_dir());Ok(())
    }
    #[test] fn native_cache_concurrent_publish_never_exposes_partial_bundle()->io::Result<()>{
        let d=tempfile::tempdir()?;let a=d.path().join("a.lib");let b=d.path().join("b.lib");let entry=d.path().join("shared.archive-v2");
        let left=vec![0x31;1024*1024];let right=vec![0x42;1024*1024];let key=digest(b"identical compiler inputs");
        fs::write(&a,&left)?;fs::write(&b,&right)?;
        let start=std::sync::Barrier::new(3);
        std::thread::scope(|s|->io::Result<()>{
            let p=s.spawn(||{start.wait();publish(&entry,&a,&key,&digest(&left))});
            let q=s.spawn(||{start.wait();publish(&entry,&b,&key,&digest(&right))});
            start.wait();
            // NotFound while no publication is visible is fine. Once visible,
            // every read must contain one whole producer's digest and bytes.
            for n in 0..32 { let out=d.path().join(format!("reader-{n}.lib"));
                match restore(&entry,&out,&key){Ok(h)=>{let bytes=fs::read(out)?;assert!(bytes==left||bytes==right);assert_eq!(h,digest(&bytes))},Err(e) if e.kind()==io::ErrorKind::NotFound=>{},Err(e)=>return Err(e)}
            }
            p.join().unwrap()?;q.join().unwrap()?;Ok(())
        })?;
        let out=d.path().join("final.lib");let h=restore(&entry,&out,&key)?;let bytes=fs::read(out)?;
        assert!(bytes==left||bytes==right);assert_eq!(h,digest(&bytes));Ok(())
    }
}
