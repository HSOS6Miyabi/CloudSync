//! Standalone physical-directory integration fixture for selection_dialog_test.
//! NOT a product CLI or server. Accepts no user directory, credentials, network
//! endpoint or existing config. Creates a new synthetic workspace/state only.
#[path="../sdk/rust/src/model.rs"] mod sdk_model;
mod model{
    pub use super::sdk_model::valid_path;
    pub fn sync_dir(p:&std::path::Path)->anyhow::Result<()>{
        #[cfg(unix)]{std::fs::File::open(p)?.sync_all()?;}
        #[cfg(not(unix))]let _=p;
        Ok(())
    }
}
#[path="../src/allow_roots.rs"] mod allow_roots;
#[path="../src/selection_tree.rs"] mod selection_tree;
use allow_roots::{Binding,LocalPolicyStore,Scope,Selection};
use selection_tree::{TreeSession,Query};
use serde_json::{json,Value};
use std::{fs,io::{self,BufRead,Write},path::PathBuf};

struct Fixture{root:PathBuf,state:PathBuf,binding:Binding,store:LocalPolicyStore,tree:TreeSession,fixture:PathBuf,stale_injected:bool}
impl Fixture{
    fn open()->anyhow::Result<Self>{
        let owned=tempfile::Builder::new().prefix("cloudsync-selector-physical-").tempdir()?;
        let base=owned.keep();let root=base.join("root");let state=base.join("state");
        fs::create_dir(&root)?;fs::create_dir(&state)?;
        for i in 0..520{fs::create_dir(root.join(format!("folder-{i:03}")))?;}
        fs::write(root.join("untouched.txt"),b"synthetic untouched")?;
        fs::write(state.join("exclusions.manual.txt"),b"path:manual\n")?;
        let binding=Binding::new("direct-local","synthetic-instance","authorized-root").map_err(|e|anyhow::anyhow!("{e:?}"))?;
        let store=LocalPolicyStore::open(state.clone(),binding.clone()).map_err(|e|anyhow::anyhow!("{e:?}"))?;
        let tree=TreeSession::open(&root,binding.clone(),"Workspace").map_err(|e|anyhow::anyhow!("{e:?}"))?;
        Ok(Self{root,state,binding,store,tree,fixture:base,stale_injected:false})
    }
    fn dispatch(&mut self,message:Value)->anyhow::Result<Value>{
        let op=message.get("op").and_then(Value::as_str).ok_or_else(||anyhow::anyhow!("missing operation"))?;
        match op{
            "hello"=>{
                let policy=self.tree.policy(&self.store).map_err(|e|anyhow::anyhow!("{e:?}"))?;
                Ok(json!({"binding":self.binding,"root":self.tree.root(),"revision":policy.revision().to_string(),"selection":policy.selection()}))
            }
            "load"=>{
                let b:Binding=serde_json::from_value(message["binding"].clone())?;
                let query:Query=serde_json::from_value(message["query"].clone())?;
                Ok(serde_json::to_value(self.tree.load(&b,query).map_err(|e|anyhow::anyhow!("{e:?}"))?)?)
            }
            "preview"|"commit"=>{
                let b:Binding=serde_json::from_value(message["binding"].clone())?;
                let expected=message["expected_revision"].as_str().ok_or_else(||anyhow::anyhow!("missing revision"))?.parse::<u64>()?;
                let selection:Selection=serde_json::from_value(message["selection"].clone())?;
                if op=="preview"{Ok(serde_json::to_value(self.tree.preview(&self.store,&b,expected,selection).map_err(|e|anyhow::anyhow!("{e:?}"))?)?)}
                else{Ok(serde_json::to_value(self.tree.commit(&self.store,&b,expected,selection).map_err(|e|anyhow::anyhow!("{e:?}"))?)?)}
            }
            "cancel"=>Ok(serde_json::to_value(self.tree.cancel())?),
            "inject_stale_test_only"=>{
                // Explicit test fault injection against our generated folder,
                // producing an actual file-identity replacement, not mocked error.
                anyhow::ensure!(!self.stale_injected,"already injected");
                fs::rename(self.root.join("folder-000"),self.root.join("fixture-retired-000"))?;
                fs::create_dir(self.root.join("folder-000"))?;self.stale_injected=true;
                Ok(json!({"injected":true}))
            }
            "verify"=>{
                let p=self.store.load().map_err(|e|anyhow::anyhow!("{e:?}"))?;
                let files=fs::read_dir(&self.state)?.collect::<std::result::Result<Vec<_>,_>>()?;
                let policy_files=files.iter().filter(|v|v.file_name().to_string_lossy().starts_with(".cloudsync-allowroots-")).count();
                let manual=fs::read(self.state.join("exclusions.manual.txt"))?==b"path:manual\n";
                let data_unchanged=fs::read(self.root.join("untouched.txt"))?==b"synthetic untouched";
                Ok(json!({"revision":p.revision().to_string(),"policy_files":policy_files,"state_files":files.len(),"manual_unchanged":manual,
                    "data_unchanged":data_unchanged,"folder_001_excluded":p.classify(&self.binding,"folder-001/file",false).map_err(|e|anyhow::anyhow!("{e:?}"))?==Scope::Exclude,
                    "folder_519_included":p.classify(&self.binding,"folder-519/file",false).map_err(|e|anyhow::anyhow!("{e:?}"))?==Scope::Include,
                    "fixture":self.fixture.to_string_lossy()}))
            }
            _=>anyhow::bail!("unknown test operation"),
        }
    }
}
fn main()->anyhow::Result<()>{
    anyhow::ensure!(std::env::args().skip(1).collect::<Vec<_>>()==["--synthetic-physical-selector"],"test fixture flag required");
    let mut fixture=Fixture::open()?;
    let stdin=io::stdin();let mut stdout=io::stdout().lock();
    for line in stdin.lock().lines(){
        let line=line?;
        if line.len()>2*1024*1024{anyhow::bail!("oversized test request")}
        let out=match serde_json::from_str::<Value>(&line){
            Ok(value)=>match fixture.dispatch(value){Ok(value)=>json!({"ok":true,"value":value}),Err(e)=>json!({"ok":false,"error":e.to_string()})},
            Err(_)=>json!({"ok":false,"error":"invalid JSON"}),
        };
        serde_json::to_writer(&mut stdout,&out)?;stdout.write_all(b"\n")?;stdout.flush()?;
    }
    Ok(())
}
