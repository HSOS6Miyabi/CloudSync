
#![cfg(windows)]
use cloudsync::managed_local_profile::{Action,ManagedSession,MASTER_ENV};
use std::{fs,path::{Path,PathBuf},process::{Command,Stdio}};
const MASTER:&str="synthetic profile master only, no real credential";
fn profile_root()->PathBuf{let mut b=[0u8;8];getrandom::fill(&mut b).unwrap();let r=std::env::temp_dir().join(format!("dot-cs-managed-profile-{}-{:x}",std::process::id(),u64::from_le_bytes(b)));fs::create_dir(&r).unwrap();for w in ["workspace-a","workspace-b","workspace-c","workspace-d"]{fs::create_dir(r.join(w)).unwrap();}r}
fn bytes(label:&str,n:usize)->Vec<u8>{format!("synthetic managed profile file {label}\r\n").as_bytes().iter().cycle().copied().take(n).collect()}
fn child_env(c:&mut Command,secret:Option<&str>){c.env_clear();for key in ["SystemRoot","WINDIR","TEMP","TMP","PATH","USERPROFILE","LOCALAPPDATA","COMSPEC"]{if let Some(v)=std::env::var_os(key){c.env(key,v);}}if let Some(s)=secret{c.env(MASTER_ENV,s);}c.stdout(Stdio::piped()).stderr(Stdio::piped());}
#[test]fn profile_session_worker(){
 let Some(p)=std::env::var_os("CS_OWN_PROFILE_ROOT")else{return};let r=PathBuf::from(p).canonicalize().unwrap();assert_eq!(r.parent(),Some(std::env::temp_dir().canonicalize().unwrap().as_path()));assert!(r.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("dot-cs-managed-profile-")));
 let c=r.join("state-c");let session=ManagedSession::open(&c).unwrap();assert!(std::env::var_os(MASTER_ENV).is_none());let first=session.execute(Action::List).unwrap();let second=session.execute(Action::List).unwrap();assert_eq!(first,second);
 let config=c.join("profile.json");let before=fs::read(&config).unwrap();let mut changed:serde_json::Value=serde_json::from_slice(&before).unwrap();changed["workspace_id"]=serde_json::Value::String("synthetic changed workspace identity".into());fs::write(&config,serde_json::to_vec(&changed).unwrap()).unwrap();assert!(session.execute(Action::List).is_err());fs::write(&config,before).unwrap();println!("PROFILE_RESULT={}",first);
}
fn spawn(r:&Path,mode:&str,extra:&str,secret:Option<&str>)->std::process::Child{
 if mode=="session"{let mut c=Command::new(std::env::current_exe().unwrap());child_env(&mut c,secret);c.args(["--exact","profile_session_worker","--nocapture"]).env("CS_OWN_PROFILE_ROOT",r);return c.spawn().unwrap()}
 let a=r.join("state-a");let b=r.join("state-b");let c=r.join("state-c");let state=match mode{"init-no-key"=>r.join("state-d"),"attach-b"|"get-b"|"race-b"|"recover"=>b,"attach-c"|"get-c"|"history"|"list-c"=>c,_=>a};
 let mut cli=Command::new(env!("CARGO_BIN_EXE_cloudsync"));child_env(&mut cli,secret);cli.arg("managed-local").arg("--state").arg(&state);
 match mode{
 "init"|"init-no-key"=>{let suffix=if mode=="init"{"a"}else{"d"};cli.arg("init").arg("--workspace").arg(r.join(format!("workspace-{suffix}"))).arg("--repository").arg(r.join(if mode=="init"{"repository"}else{"repository-d"})).args(["--compression","zstd","--content-crypt"]);},
 "attach-b"|"attach-c"=>{cli.arg("attach").arg("--workspace").arg(r.join(if mode=="attach-b"{"workspace-b"}else{"workspace-c"})).arg("--repository").arg(r.join("repository"));},
 "put-first"=>{cli.args(["put","--path","course/file.txt","--expected","1"]);},
 "get-b"=>{cli.args(["get","--path","course/file.txt"]);},
 "race-a"|"race-b"=>{cli.args(["put","--path","course/file.txt","--expected","2"]);},
 "list-a"|"list-c"=>{cli.arg("list");},
 "recover"=>{cli.args(["proposal","--id",extra,"--output","recovered/loser.txt"]);},
 "rename"=>{cli.args(["rename","--from","course","--to","renamed","--expected","3"]);},
 "get-c"=>{cli.args(["get","--path","renamed/file.txt"]);},
 "mkdir"=>{cli.args(["make-directory","--path","empty","--expected","4"]);},
 "delete"=>{cli.args(["delete","--path","renamed","--expected","5"]);},
 "history"=>{cli.args(["history","--generation","2","--id",extra,"--output","history/first.txt"]);},
 "outside"=>{cli.args(["put","--path","../outside","--expected","1"]);},
 _=>panic!("unknown synthetic action")
 };
 cli.spawn().unwrap()
}
fn result(c:std::process::Child)->std::result::Result<serde_json::Value,String>{let o=c.wait_with_output().unwrap();let out=String::from_utf8_lossy(&o.stdout);let err=String::from_utf8_lossy(&o.stderr);assert!(!out.contains(MASTER)&&!err.contains(MASTER),"secret appeared in process output");if !o.status.success(){return Err(err.into_owned())}for line in out.lines(){if let Some(v)=line.strip_prefix("PROFILE_RESULT="){return Ok(serde_json::from_str(v).unwrap())}}Ok(serde_json::from_str(out.trim()).unwrap_or_else(|_|panic!("invalid managed CLI result: {out}")))}
#[test]fn profile_real_multi_process_lifecycle(){
 let r=profile_root();assert!(result(spawn(&r,"init-no-key","",None)).is_err());assert!(!r.join("state-d").exists()&&!r.join("repository-d").exists());
 let init=result(spawn(&r,"init","",Some(MASTER))).unwrap();assert_eq!(init["generation"],1);assert_eq!(init["mode"],"managed_local_v1");
 let profile=fs::read(r.join("state-a/profile.json")).unwrap();let public=fs::read(r.join("repository/managed-profile-public.json")).unwrap();assert!(!profile.windows(MASTER.len()).any(|w|w==MASTER.as_bytes()));assert!(!public.windows(MASTER.len()).any(|w|w==MASTER.as_bytes()));
 
 assert!(result(spawn(&r,"attach-b","",Some("different synthetic master"))).is_err());assert!(!r.join("state-b").exists());
 let first=bytes("first",2*1024*1024+19);let a=r.join("workspace-a/course/file.txt");fs::create_dir(a.parent().unwrap()).unwrap();fs::write(&a,&first).unwrap();
 let put=result(spawn(&r,"put-first","",Some(MASTER))).unwrap();assert_eq!(put["generation"],2);let id=put["id"].as_str().unwrap().to_owned();
 let attach=result(spawn(&r,"attach-b","",Some(MASTER))).unwrap();assert_eq!(attach["generation"],2);assert_eq!(attach["repository_id"],init["repository_id"]);
 result(spawn(&r,"get-b","",Some(MASTER))).unwrap();let b=r.join("workspace-b/course/file.txt");assert_eq!(fs::read(&b).unwrap(),first);
 let ba=bytes("a edited",1024*1024+31);let bb=bytes("b edited",1024*1024+37);fs::write(&a,&ba).unwrap();fs::write(&b,&bb).unwrap();
 let ca=spawn(&r,"race-a","",Some(MASTER));let cb=spawn(&r,"race-b","",Some(MASTER));let ra=result(ca).unwrap();let rb=result(cb).unwrap();
 let(winner,loser,receipt)=if ra["status"]=="committed"{assert_eq!(rb["status"],"conflict_retained");(&ba,&bb,rb["proposal"].as_str().unwrap())}else{assert_eq!(rb["status"],"committed");assert_eq!(ra["status"],"conflict_retained");(&bb,&ba,ra["proposal"].as_str().unwrap())};
 let list=result(spawn(&r,"list-a","",Some(MASTER))).unwrap();assert_eq!(list["profile"]["generation"],3);assert_eq!(list["files"][0]["id"],id);
 let unsynced=b"local unsynced conflict should remain";fs::write(&b,unsynced).unwrap();assert!(result(spawn(&r,"get-b","",Some(MASTER))).is_err());assert_eq!(fs::read(&b).unwrap(),unsynced);
 let recovered=result(spawn(&r,"recover",receipt,Some(MASTER))).unwrap();assert_eq!(recovered["status"],"proposal_materialized");assert_eq!(fs::read(r.join("workspace-b/recovered/loser.txt")).unwrap(),*loser);
 let rename=result(spawn(&r,"rename","",Some(MASTER))).unwrap();assert_eq!(rename["generation"],4);assert!(a.exists()&&b.exists());
 result(spawn(&r,"attach-c","",Some(MASTER))).unwrap();result(spawn(&r,"get-c","",Some(MASTER))).unwrap();assert_eq!(fs::read(r.join("workspace-c/renamed/file.txt")).unwrap(),*winner);
 let mkdir=result(spawn(&r,"mkdir","",Some(MASTER))).unwrap();assert_eq!(mkdir["generation"],5);let delete=result(spawn(&r,"delete","",Some(MASTER))).unwrap();assert_eq!(delete["generation"],6);
 result(spawn(&r,"history",&id,Some(MASTER))).unwrap();assert_eq!(fs::read(r.join("workspace-c/history/first.txt")).unwrap(),first);
 let list=result(spawn(&r,"list-c","",Some(MASTER))).unwrap();assert_eq!(list["files"].as_array().unwrap().len(),0);assert_eq!(list["directories"][0]["path"],"empty");
 assert_eq!(result(spawn(&r,"session","",Some(MASTER))).unwrap(),list);assert!(result(spawn(&r,"outside","",Some(MASTER))).is_err());assert_eq!(fs::read(&b).unwrap(),unsynced);assert!(result(spawn(&r,"list-a","",Some("wrong synthetic master"))).is_err());
 println!("MANAGED_PROFILE_REAL root={}",r.display());
}
