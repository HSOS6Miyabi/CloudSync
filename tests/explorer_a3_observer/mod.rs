//! Test-only visual handoff for actual CloudSync operations. No status injection.
use anyhow::{ensure, Context, Result};
use cloudsync::cloud;
use serde_json::{json, Value};
use std::{fs::{self, OpenOptions}, io::Write, path::{Path, PathBuf}, time::{Duration, Instant}};
use std::os::windows::fs::MetadataExt;

#[derive(Clone)]
pub struct Observer { control: PathBuf, root: PathBuf, nonce: String, root_id: String }
impl Observer {
    pub fn from_env(root:&Path)->Result<Option<Self>> {
        let Some(control)=std::env::var_os("CLOUDSYNC_A3_CONTROL") else{return Ok(None)};
        ensure!(std::env::var("GITHUB_ACTIONS").as_deref()==Ok("true")&&std::env::var("RUNNER_ENVIRONMENT").as_deref()==Ok("github-hosted"),"A3 visual fixture requires explicit disposable hosted runner");
        let nonce=std::env::var("CLOUDSYNC_A3_NONCE")?;
        ensure!(nonce.len()==32&&nonce.bytes().all(|b|matches!(b,b'0'..=b'9'|b'a'..=b'f')),"invalid visual nonce");
        let supplied=PathBuf::from(control);let meta=fs::symlink_metadata(&supplied)?;ensure!(meta.is_dir()&&meta.file_attributes()&0x400==0,"visual control is not ordinary");let control=supplied.canonicalize()?;let runner=PathBuf::from(std::env::var_os("RUNNER_TEMP").context("runner temp")?).canonicalize()?;
        ensure!(control.parent()==Some(runner.as_path())&&control.file_name().and_then(|v|v.to_str())==Some(format!("cs-a3-{nonce}").as_str()),"wrong visual control directory");
        let meta=fs::symlink_metadata(&control)?;ensure!(meta.is_dir()&&meta.file_attributes()&0x400==0&&fs::read_dir(&control)?.next().is_none(),"visual control must be new ordinary empty directory");
        ensure!(root.canonicalize()?==root&&root.file_name().and_then(|s|s.to_str())==Some("workspace"),"wrong visual fixture root");
        Ok(Some(Self{control,root:root.to_owned(),nonce,root_id:cloud::file_id(root)?}))
    }
    fn snapshot(&self,relative:&str)->Result<Value>{
        ensure!(cloudsync::model::valid_path(relative),"invalid visual target");
        let path=self.root.join(relative);let id=cloud::file_id(&path)?;
        let p=cloud::shell_read_item_properties(&path)?;
        let glyphs:Vec<_>=p.custom_states.iter().map(|s|json!({"id":s.id,"resource":s.icon_reference.rsplit_once(',').and_then(|(_,n)|n.strip_prefix('-')).and_then(|n|n.parse::<u16>().ok())})).collect();
        let flags=cloud::shell_read_sync_flags(&path)?;
        let progress=cloud::shell_read_transfer_progress(&path)?;
        let online_bytes=if relative=="status-online.bin"{
            ensure!(cloud::is_placeholder(&path),"online control lost its actual placeholder");
            let n=cloud::placeholder_on_disk_bytes(&path)?;ensure!(n==Some(0),"online control hydrated during visual capture");n
        }else{None};
        ensure!(cloud::file_id(&path)?==id&&cloud::file_id(&self.root)?==self.root_id,"visual target physical identity changed");
        Ok(json!({"relative":relative,"physical":id,"glyphs":glyphs,"flags":flags,"progress":progress,"online_bytes":online_bytes}))
    }
    pub fn capture(&self,stage:&str,targets:&[&str],active:bool)->Result<()> {
        ensure!(!stage.is_empty()&&stage.bytes().all(|v|matches!(v,b'a'..=b'z'|b'-'))&&targets.len()>0&&targets.len()<=8,"invalid visual stage");
        ensure!(cloud::owned_root(&self.root)?&&cloud::shell_joint_schema_qualified(&self.root)?&&cloud::file_id(&self.root)?==self.root_id,"exact visual root no longer qualified");
        let before:Vec<Value>=targets.iter().map(|p|self.snapshot(p)).collect::<Result<_>>()?;
        let positive=|v:&Value|v["progress"].as_array().is_some_and(|a|a.len()==2&&a[0].as_u64().zip(a[1].as_u64()).is_some_and(|(d,t)|d>0&&d<t));
        if active{ensure!(before.iter().all(positive),"actual active progress not positively observed on both targets")}
        let marker=json!({"schema":1,"nonce":self.nonce,"pid":std::process::id(),"stage":stage,"root":self.root,"root_id":self.root_id,"active":active,"targets":before});
        let staging=self.control.join(format!("{stage}.ready.tmp"));let ready=self.control.join(format!("{stage}.ready.json"));
        ensure!(!ready.exists(),"duplicate visual ready marker");
        let mut out=OpenOptions::new().write(true).create_new(true).open(&staging)?;out.write_all(&serde_json::to_vec(&marker)?)?;out.sync_all()?;drop(out);fs::rename(&staging,&ready)?;
        let deadline=Instant::now()+Duration::from_secs(if active{35}else{90});let ack=self.control.join(format!("{stage}.ack.json"));
        let result=loop{
            match fs::read(&ack){
                Ok(v)=>{ensure!(v.len()<=64*1024,"visual ack exceeds bound");break serde_json::from_slice::<Value>(&v)?;}
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into()),
            }
            ensure!(Instant::now()<deadline,"actual visual observer timed out: {stage}");std::thread::sleep(Duration::from_millis(50));
        };
        ensure!(result["nonce"]==self.nonce&&result["pid"]==std::process::id()&&result["stage"]==stage&&result["captured"]==true,"visual capture not acknowledged; preserve evidence");
        let after:Vec<Value>=targets.iter().map(|p|self.snapshot(p)).collect::<Result<_>>()?;
        for (b,a) in before.iter().zip(&after){
            ensure!(b["physical"]==a["physical"]&&b["glyphs"]==a["glyphs"],"visual target glyph/physical identity changed during capture");
            if active{ensure!(positive(a)&&a["progress"][1]==b["progress"][1],"actual progress completed/changed during visual capture")}
            else{ensure!(a["flags"]==b["flags"]&&a["progress"]==b["progress"],"native status changed during static visual capture")}
        }
        let terminal=self.control.join(format!("{stage}.native-after.json"));
        let mut f=OpenOptions::new().write(true).create_new(true).open(terminal)?;f.write_all(&serde_json::to_vec(&json!({"schema":1,"nonce":self.nonce,"stage":stage,"targets":after}))?)?;f.sync_all()?;
        println!("A3_REAL_STAGE stage={stage} native_same_item=true active={active}");
        Ok(())
    }
}