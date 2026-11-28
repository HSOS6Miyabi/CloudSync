//! Release discovery and fail-closed Authenticode update verification.
use anyhow::{ensure,Context,Result};
use reqwest::{blocking::Client,redirect::Policy,Url};
use serde::{Deserialize,Serialize};
use sha2::{Digest,Sha256};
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
    let exe=asset(r,&name)?;let sum=asset(r,&format!("{name}.sha256"))?;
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
    let hash=fields.next().context("missing SHA-256 checksum")?;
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
    let mut out=UpdateInfo{version:current.into(),available:false,can_install:installed_signer.is_some(),release_url:format!("{REPO}/releases"),installer:None};
    let http=client()?;
    let response=http.get(API).header("Accept","application/vnd.github+json").send()?;
    if response.status()==reqwest::StatusCode::NOT_FOUND{return Ok(out);}
    let mut raw=Vec::new();response.error_for_status()?.take(4*1024*1024+1).read_to_end(&mut raw)?;
    ensure!(raw.len()<=4*1024*1024,"release metadata is too large");
    let release:Release=serde_json::from_slice(&raw)?;
    let Some((exe,sum,next))=select(&release,current,arch)?else{return Ok(out);};
    out.available=true;out.version=next;
    out.release_url=format!("{REPO}/releases/tag/{}",release.tag_name);
    if !download{return Ok(out);}
    let publisher=installed_signer.context("unsigned installations cannot automatically install updates")?;
    let mut checksum=String::new();
    http.get(&sum.browser_download_url).send()?.error_for_status()?.take(1025).read_to_string(&mut checksum)?;
    ensure!(checksum.len()<=1024,"release checksum is too large");
    let expected=parse_checksum(&checksum,&exe.name)?;
    if let Some(d)=&exe.digest{ensure!(d==&format!("sha256:{expected}"),"release asset digest differs from checksum");}
    let temp=tempfile::Builder::new().prefix("CloudSync-update-").tempdir()?;
    let path=temp.path().join(&exe.name);
    let mut file=std::fs::OpenOptions::new().create_new(true).write(true).open(&path)?;
    let mut response=http.get(&exe.browser_download_url).send()?.error_for_status()?;
    let mut hash=Sha256::new();let mut buffer=[0;128*1024];let mut total=0u64;
    loop{
        let n=response.read(&mut buffer)?;if n==0{break;}
        total=total.checked_add(n as u64).context("installer size overflow")?;
        ensure!(total<=exe.size&&total<=MAX_INSTALLER,"installer exceeds declared size");
        hash.update(&buffer[..n]);file.write_all(&buffer[..n])?;
    }
    file.sync_all()?;drop(file);
    ensure!(total==exe.size&&format!("{:x}",hash.finalize())==expected,"installer SHA-256 mismatch");
    ensure!(signer(&path)?==publisher,"installer signer differs from the installed CloudSync publisher");
    let path=path.to_str().context("invalid installer filename")?.to_string();
    let _=temp.keep();out.installer=Some(path);Ok(out)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn validates_version_and_architecture_specific_release(){
        let r:Release=serde_json::from_value(serde_json::json!({
            "tag_name":"v1.2.3","draft":false,"prerelease":false,"assets":[
                {"name":"CloudSync-Setup-1.2.3-arm64.exe","browser_download_url":format!("{REPO}/releases/download/v1.2.3/CloudSync-Setup-1.2.3-arm64.exe"),"size":100},
                {"name":"CloudSync-Setup-1.2.3-arm64.exe.sha256","browser_download_url":format!("{REPO}/releases/download/v1.2.3/CloudSync-Setup-1.2.3-arm64.exe.sha256"),"size":100}
            ]
        })).unwrap();
        assert!(select(&r,"1.2.2","arm64").unwrap().is_some());
        assert!(select(&r,"1.2.3","arm64").unwrap().is_none());
        assert!(select(&r,"2.0.0","arm64").unwrap().is_none());
        assert!(select(&r,"1.2.2","x64").is_err());
        assert!(version("1.02.3").is_none());
        assert!(!allowed_redirect(&Url::parse("https://github.com.example.com/").unwrap()));
        assert!(!allowed_redirect(&Url::parse("http://github.com/").unwrap()));
        assert!(parse_checksum(&format!("{}  CloudSync.exe","a".repeat(64)),"CloudSync.exe").is_ok());
        assert!(parse_checksum(&format!("{}  other.exe","a".repeat(64)),"CloudSync.exe").is_err());
    }
    #[cfg(windows)]
    #[test]
    fn rejects_unsigned_executable(){
        let t=tempfile::tempdir().unwrap();let path=t.path().join("invalid.exe");
        std::fs::write(&path,b"unsigned").unwrap();assert!(signer(&path).is_err());
    }
}
