//! Release discovery and fail-closed Authenticode update verification.
use anyhow::{ensure,Context,Result};
use cloudsync_transfer_io::http::RequestIo;
use reqwest::{Client,redirect::Policy,Url};
use serde::{Deserialize,Serialize};
use protocol_digest::{Digest,Sha256};
use std::{io::{Read,Write},path::Path,time::Duration};

const REPO:&str="https://github.com/HSOS6Miyabi/CloudSync";
const API:&str="https://api.github.com/repos/HSOS6Miyabi/CloudSync/releases/latest";
const MAX_INSTALLER:u64=512*1024*1024;
#[derive(Deserialize)]
struct Release{tag_name:String,draft:bool,prerelease:bool,assets:Vec<Asset>}
#[derive(Deserialize)]
struct Asset{name:String,browser_download_url:String,size:u64,#[serde(default)]digest:Option<String>}
#[derive(Serialize,Debug)]
pub struct UpdateInfo{
    pub version:String,pub available:bool,pub can_install:bool,pub release_url:String,
    pub installer:Option<String>,
    pub blake3:Option<String>,
}
fn version(s:&str)->Option<[u32;3]>{
    let mut parts=s.split('.');let mut n=[0;3];
    for v in &mut n{
        let p=parts.next()?;if p.is_empty()||p.len()>10||p.len()>1&&p.starts_with('0')||!p.bytes().all(|b|b.is_ascii_digit()){return None;}
        *v=p.parse().ok()?;
    }
    if parts.next().is_some(){return None;}Some(n)
}
fn asset<'a>(release:&'a Release,name:&str)->Result<&'a Asset>{
    let mut assets=release.assets.iter().filter(|a|a.name==name);
    let a=assets.next().context("release does not include the native installer")?;
    ensure!(assets.next().is_none(),"duplicate release asset");
    let expected=format!("{REPO}/releases/download/{}/{name}",release.tag_name);
    ensure!(a.browser_download_url==expected,"unexpected release asset origin");
    Ok(a)
}
fn select<'a>(r:&'a Release,current:&str,arch:&str)->Result<Option<(&'a Asset,&'a Asset,String)>>{
    ensure!(matches!(arch,"x64"|"arm64"),"unsupported update architecture");
    let v=r.tag_name.strip_prefix('v').context("invalid release tag")?;
    let next=version(v).context("invalid release version")?;
    if r.draft||r.prerelease||next<=version(current).context("invalid installed version")?{return Ok(None);}
    let name=format!("CloudSync-Setup-{v}-{arch}.exe");
    let exe=asset(r,&name)?;let sum=asset(r,&format!("{name}.blake3"))?;
    ensure!(exe.size>0&&exe.size<=MAX_INSTALLER&&sum.size>0&&sum.size<=1024,"invalid release asset size");
    Ok(Some((exe,sum,v.into())))
}
fn allowed_redirect(url:&Url)->bool{
    url.scheme()=="https"&&url.username().is_empty()&&url.password().is_none()
        &&url.port_or_known_default()==Some(443)
        &&matches!(url.host_str(),Some("github.com"|"api.github.com"|"release-assets.githubusercontent.com"|"objects.githubusercontent.com"))
}
fn client()->Result<Client>{
    Ok(Client::builder().user_agent(concat!("CloudSync/",env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(300))
        .redirect(Policy::custom(|a|{if a.previous().len()<5&&allowed_redirect(a.url()){a.follow()}else{a.error("untrusted release redirect")}})).build()?)
}
fn parse_checksum(text:&str,name:&str)->Result<String>{
    let mut fields=text.split_whitespace();
    let hash=fields.next().context("missing BLAKE3 checksum")?;
    let file=fields.next().context("missing checksum filename")?.trim_start_matches('*');
    ensure!(hash.len()==64&&hash.bytes().all(|b|b.is_ascii_hexdigit())&&file==name&&fields.next().is_none(),"invalid release checksum");
    Ok(hash.to_ascii_lowercase())
}
#[cfg(windows)]
fn signer(path:&Path)->Result<[u8;32]>{
    use std::os::windows::ffi::OsStrExt;
    extern "C"{fn cs_trusted_signer(path:*const u16,hash:*mut u8,len:u32)->i32;}
    let path:Vec<u16>=path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut hash=[0;32];let hr=unsafe{cs_trusted_signer(path.as_ptr(),hash.as_mut_ptr(),32)};
    ensure!(hr==0,"untrusted Authenticode signature (0x{:08x})",hr as u32);Ok(hash)
}
#[cfg(not(windows))]
fn signer(_: &Path)->Result<[u8;32]>{anyhow::bail!("Windows Authenticode is required")}
fn arch()->Result<&'static str>{
    #[cfg(all(windows,target_arch="aarch64"))]{return Ok("arm64");}
    #[cfg(all(windows,target_arch="x86_64"))]{return Ok("x64");}
    #[cfg(not(all(windows,any(target_arch="aarch64",target_arch="x86_64"))))]anyhow::bail!("Windows desktop updates require x64 or ARM64 Windows")
}
pub fn check(desktop:&Path,download:bool)->Result<UpdateInfo>{
    let arch=arch()?;
    let current=env!("CARGO_PKG_VERSION");
    let installed_signer=signer(desktop).ok();
    let mut out=UpdateInfo{version:current.into(),available:false,can_install:installed_signer.is_some(),release_url:format!("{REPO}/releases"),installer:None,blake3:None};
    let http=client()?;
    let response=http.get(API).header("Accept","application/vnd.github+json").send_io()?;
    if response.status()==reqwest::StatusCode::NOT_FOUND{return Ok(out);}
    let mut raw=Vec::new();response.error_for_status()?.take(4*1024*1024+1).read_to_end(&mut raw)?;
    ensure!(raw.len()<=4*1024*1024,"release metadata is too large");
    let release:Release=serde_json::from_slice(&raw)?;
    let Some((exe,sum,next))=select(&release,current,arch)?else{return Ok(out);};
    out.available=true;out.version=next;
    out.release_url=format!("{REPO}/releases/tag/{}",release.tag_name);
    if !download{return Ok(out);}
    let publisher=installed_signer.context("unsigned installations cannot automatically install updates")?;
    let (path,checksum)=prepare_download(exe,sum,publisher,|asset|{
        Ok(Box::new(http.get(&asset.browser_download_url).send_io()?.error_for_status()?) as Box<dyn Read>)
    })?;
    out.installer=Some(path);out.blake3=Some(checksum);Ok(out)
}
fn prepare_download(exe:&Asset,sum:&Asset,publisher:[u8;32],fetch:impl Fn(&Asset)->Result<Box<dyn Read>>)->Result<(String,String)>{
    let mut checksum=String::new();
    fetch(sum)?.take(1025).read_to_string(&mut checksum)?;
    ensure!(checksum.len()<=1024,"release checksum is too large");
    let expected=parse_checksum(&checksum,&exe.name)?;
    // GitHub's optional asset digest is an independent provider contract.
    // Check it alongside our BLAKE3 sidecar in a single download pass.
    let mut github_sha256=exe.digest.as_ref().map(|_|Sha256::new());
    let temp=tempfile::Builder::new().prefix("CloudSync-update-").tempdir()?;
    let path=temp.path().join(&exe.name);
    let file=std::fs::OpenOptions::new().create_new(true).write(true).open(&path)?;
    let mut output=cloudsync_transfer_io::file::Writer::new(&file,0)?;
    let mut response=fetch(exe)?;
    let mut hash=blake3::Hasher::new();let mut buffer=[0;128*1024];let mut total=0u64;
    loop{
        let n=response.read(&mut buffer)?;if n==0{break;}
        total=total.checked_add(n as u64).context("installer size overflow")?;
        ensure!(total<=exe.size&&total<=MAX_INSTALLER,"installer exceeds declared size");
        hash.update(&buffer[..n]);
        if let Some(h)=&mut github_sha256{h.update(&buffer[..n]);}
        output.write_all(&buffer[..n])?;
    }
    drop(output);file.sync_all()?;drop(file);
    ensure!(total==exe.size&&hash.finalize().to_hex().as_str()==expected,"installer BLAKE3 mismatch");
    if let Some(h)=github_sha256{
        let actual=format!("sha256:{}", ::hex::encode(h.finalize()));
        ensure!(exe.digest.as_ref()==Some(&actual),"GitHub release asset digest mismatch");
    }
    ensure!(signer(&path)?==publisher,"installer signer differs from the installed CloudSync publisher");
    let path=path.to_str().context("invalid installer filename")?.to_string();
    let _=temp.keep();Ok((path,expected))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn validates_version_and_architecture_specific_release(){
        let mut r:Release=serde_json::from_value(serde_json::json!({
            "tag_name":"v1.2.3","draft":false,"prerelease":false,"assets":[
                {"name":"CloudSync-Setup-1.2.3-arm64.exe","browser_download_url":format!("{REPO}/releases/download/v1.2.3/CloudSync-Setup-1.2.3-arm64.exe"),"size":100},
                {"name":"CloudSync-Setup-1.2.3-arm64.exe.blake3","browser_download_url":format!("{REPO}/releases/download/v1.2.3/CloudSync-Setup-1.2.3-arm64.exe.blake3"),"size":100}
            ]
        })).unwrap();
        assert!(select(&r,"1.2.2","arm64").unwrap().is_some());
        assert!(select(&r,"1.2.3","arm64").unwrap().is_none());
        assert!(select(&r,"2.0.0","arm64").unwrap().is_none());
        assert!(select(&r,"1.2.2","x64").is_err());
        r.assets[1].name=r.assets[1].name.replace(".blake3",".sha256");
        r.assets[1].browser_download_url=r.assets[1].browser_download_url.replace(".blake3",".sha256");
        assert!(select(&r,"1.2.2","arm64").is_err());
        assert!(version("1.02.3").is_none());
        assert!(!allowed_redirect(&Url::parse("https://github.com.example.com/").unwrap()));
        assert!(!allowed_redirect(&Url::parse("http://github.com/").unwrap()));
        assert!(parse_checksum(&format!("{}  CloudSync.exe","a".repeat(64)),"CloudSync.exe").is_ok());
        assert!(parse_checksum(&format!("{}  other.exe","a".repeat(64)),"CloudSync.exe").is_err());
    }
    #[test]
    fn update_requires_blake3_and_checks_github_digest_independently() {
        let bytes = b"abc";
        let b3 = blake3::hash(bytes).to_hex().to_string();
        let github = format!("sha256:{}", ::hex::encode(Sha256::digest(bytes)));
        let verify = |sidecar: &str, digest: Option<String>| {
            let exe = Asset {
                name: "CloudSync.exe".into(), browser_download_url: String::new(),
                size: bytes.len() as u64, digest,
            };
            let record = format!("{sidecar}  {}\n", exe.name);
            let sum = Asset {
                name: format!("{}.blake3", exe.name), browser_download_url: String::new(),
                size: record.len() as u64, digest: None,
            };
            prepare_download(&exe, &sum, [0; 32], |asset| {
                let body = if asset.name == exe.name { bytes.to_vec() } else { record.as_bytes().to_vec() };
                Ok(Box::new(std::io::Cursor::new(body)))
            }).unwrap_err().to_string()
        };
        assert_eq!(verify(&github[7..], Some(github.clone())), "installer BLAKE3 mismatch");
        assert_eq!(verify(&b3, Some(format!("sha256:{b3}"))), "GitHub release asset digest mismatch");
        // Even matching checksums cannot authorize unsigned content.
        for value in [Some(github), None] {
            assert!(verify(&b3, value).contains("Authenticode"));
        }
    }
    #[cfg(windows)]
    #[ignore = "needs CLOUDSYNC_SIGNED_TEST=1"]
    #[test]
    fn signed_update_fixture(){
        assert_eq!(std::env::var("CLOUDSYNC_SIGNED_TEST").as_deref(), Ok("1"), "CLOUDSYNC_SIGNED_TEST");
        use std::{fs::{self,File},path::PathBuf};
        let desktop=PathBuf::from(std::env::var_os("CLOUDSYNC_SIGNED_DESKTOP").unwrap());
        let setup=PathBuf::from(std::env::var_os("CLOUDSYNC_SIGNED_INSTALLER").unwrap());
        let foreign=PathBuf::from(std::env::var_os("CLOUDSYNC_FOREIGN_SIGNER").unwrap());
        let old=std::env::var("CLOUDSYNC_OLD_VERSION").unwrap();
        let next=std::env::var("CLOUDSYNC_NEW_VERSION").unwrap();
        let architecture=arch().unwrap();
        let name=format!("CloudSync-Setup-{next}-{architecture}.exe");
        let publisher=signer(&desktop).expect("trusted installed publisher");
        assert_eq!(signer(&setup).unwrap(),publisher);
        assert_ne!(signer(&foreign).expect("independently trusted signer"),publisher);
        let hash_file=|path:&Path|->String{
            let mut f=File::open(path).unwrap();let mut h=blake3::Hasher::new();
            h.update_reader(&mut f).unwrap();h.finalize().to_hex().to_string()
        };
        let prepare=|candidate:&Path,checksum:String|->Result<(String,String)>{
            let text=format!("{checksum}  {name}\n");
            let mut github=Sha256::new();
            std::io::copy(&mut File::open(candidate)?,&mut github)?;
            let r=Release{tag_name:format!("v{next}"),draft:false,prerelease:false,assets:vec![
                Asset{name:name.clone(),browser_download_url:format!("{REPO}/releases/download/v{next}/{name}"),size:fs::metadata(candidate)?.len(),digest:Some(format!("sha256:{}", ::hex::encode(github.finalize())))},
                Asset{name:format!("{name}.blake3"),browser_download_url:format!("{REPO}/releases/download/v{next}/{name}.blake3"),size:text.len() as u64,digest:None}
            ]};
            let (exe,sum,_)=select(&r,&old,architecture)?.context("new signed version is unavailable")?;
            prepare_download(exe,sum,publisher,|a|{
                if a.name==name{Ok(Box::new(File::open(candidate)?))}
                else{Ok(Box::new(std::io::Cursor::new(text.as_bytes().to_vec())))}
            })
        };
        let expected=hash_file(&setup);
        let (verified,b3)=prepare(&setup,expected.clone()).unwrap();assert_eq!(b3,expected);
        assert!(prepare(&setup,"0".repeat(64)).is_err(),"checksum mismatch accepted");
        assert!(prepare(&foreign,hash_file(&foreign)).is_err(),"different trusted publisher accepted");
        let t=tempfile::tempdir().unwrap();let tampered=t.path().join("tampered.exe");
        fs::copy(&setup,&tampered).unwrap();
        {
            use std::io::{Seek,SeekFrom};
            let mut f=fs::OpenOptions::new().read(true).write(true).open(&tampered).unwrap();
            f.seek(SeekFrom::Start(4096)).unwrap();let mut b=[0];f.read_exact(&mut b).unwrap();
            f.seek(SeekFrom::Start(4096)).unwrap();f.write_all(&[b[0]^0xff]).unwrap();
        }
        assert!(prepare(&tampered,hash_file(&tampered)).is_err(),"tampered signature accepted");
        use std::os::windows::ffi::OsStrExt;
        extern "C"{fn cs_lock_verified_update(desktop:*const u16,path:*const u16,expected:*const u8,locked:*mut *mut std::ffi::c_void)->i32;}
        let wide=|p:&Path|p.as_os_str().encode_wide().chain(Some(0)).collect::<Vec<u16>>();
        let p=Path::new(&verified);let mut handle=std::ptr::null_mut();
        let hr=unsafe{cs_lock_verified_update(wide(&desktop).as_ptr(),wide(p).as_ptr(),b3.as_ptr(),&mut handle)};
        assert_eq!(hr,0,"launch verification failed: 0x{:08x}",hr as u32);
        assert!(!handle.is_null());
        assert!(fs::OpenOptions::new().write(true).open(p).is_err(),"verified file can be modified while locked");
        unsafe{windows_sys::Win32::Foundation::CloseHandle(handle);}
        fs::write(std::env::var_os("CLOUDSYNC_VERIFIED_UPDATE_RESULT").unwrap(),verified).unwrap();
        println!("PASS: trusted update, rejected modified installer and unrelated trusted signer, verified again before launch");
    }
    #[cfg(windows)]
    #[test]
    fn rejects_unsigned_executable(){
        let t=tempfile::tempdir().unwrap();let path=t.path().join("invalid.exe");
        std::fs::write(&path,b"unsigned").unwrap();assert!(signer(&path).is_err());
    }
}
