//! Independent hosted OpenSSH minimal one-way fixture only.
//! Derived from reviewed c91fb7e owned Job/identity/bounded capture; no old matrix,
//! restart, junction, host rotation, provider replacement or real NAS.
//! No invocation without exact approved hosted qualification and pinned Release pair.
#![cfg(windows)]
use anyhow::{ensure, Context, Result};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn hosted_openssh_only()->bool{
    std::env::var("CLOUDSYNC_W29_HOSTED_OPENSSH_ONLY").as_deref()==Ok("1")
}
fn cloudsync_exe()->PathBuf{
    assert!(hosted_openssh_only());
    let p=PathBuf::from(std::env::var_os("CLOUDSYNC_W29_HOSTED_CLI").expect("qualified shipping CLI required"));
    assert!(p.is_absolute()&&p.is_file());
    p
}
fn find_openssh_binaries() -> Result<(PathBuf, PathBuf, PathBuf)> {
    let sshd = PathBuf::from(r"C:\Windows\System32\OpenSSH\sshd.exe");
    let sftp_server = PathBuf::from(r"C:\Windows\System32\OpenSSH\sftp-server.exe");
    let ssh_keygen = PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe");
    ensure!(sshd.is_file(), "OpenSSH sshd.exe not found at {}", sshd.display());
    ensure!(
        sftp_server.is_file(),
        "OpenSSH sftp-server.exe not found at {}",
        sftp_server.display()
    );
    ensure!(
        ssh_keygen.is_file(),
        "OpenSSH ssh-keygen.exe not found at {}",
        ssh_keygen.display()
    );
    Ok((sshd, sftp_server, ssh_keygen))
}

fn free_loopback_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn generate_rsa_keypair(keygen: &Path, path: &Path) -> Result<()> {
    ensure!(!path.try_exists()?, "fresh private key path required");
    let pub_path = PathBuf::from(format!("{}.pub", path.display()));
    ensure!(!pub_path.try_exists()?, "fresh private public key path required");
    let out = Command::new(keygen)
        .args(["-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", ""])
        .arg("-f")
        .arg(path)
        .output()
        .context("invoke ssh-keygen")?;
    ensure!(
        out.status.success(),
        "ssh-keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn write_known_hosts(host_pub_path: &Path, port: u16, dest: &Path) -> Result<()> {
    let raw = fs::read_to_string(host_pub_path)?;
    let parts: Vec<&str> = raw.split_whitespace().collect();
    ensure!(parts.len() >= 2, "malformed public key file");
    fs::write(
        dest,
        format!("[127.0.0.1]:{port} {} {}\n", parts[0], parts[1]),
    )?;
    Ok(())
}

// before its first thread runs; no PID enumeration or existing job attachment.
mod fixture_sshd_job {
    use super::*;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::io::Read;
    use windows_sys::Win32::Foundation::{HANDLE, FILETIME, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::*;
    use std::ffi::c_void;

    #[repr(C)]
    struct Accounting {
        total_user: i64, total_kernel: i64, period_user: i64, period_kernel: i64,
        page_faults: u32, total_processes: u32, active_processes: u32, terminated_processes: u32,
    }
    // Matches SDK JOBOBJECT_EXTENDED_LIMIT_INFORMATION for native x64/ARM64.
    #[repr(C)]
    struct BasicLimits {
        process_time:i64, job_time:i64, flags:u32, min_ws:usize, max_ws:usize,
        active_limit:u32, affinity:usize, priority:u32, scheduling:u32,
    }
    #[repr(C)]
    struct ExtendedLimits {
        basic:BasicLimits, io:IO_COUNTERS, process_memory:usize, job_memory:usize,
        peak_process:usize, peak_job:usize,
    }
    #[link(name="kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> HANDLE;
        fn IsProcessInJob(process: HANDLE, job: HANDLE, result: *mut i32) -> i32;
        fn QueryInformationJobObject(job: HANDLE, class: i32, output: *mut c_void, size: u32, returned: *mut u32) -> i32;
        fn TerminateJobObject(job: HANDLE, exit: u32) -> i32;
        fn SetInformationJobObject(job:HANDLE,class:i32,input:*const c_void,size:u32)->i32;
    }
    #[link(name="iphlpapi")]
    extern "system" {fn GetExtendedTcpTable(table:*mut c_void,size:*mut u32,order:i32,family:u32,class:i32,reserved:u32)->u32;}
    // Read only the nominated IPv4 port's listener identity from the OS table;
    // no foreign process handle is opened or manipulated. A conflicting or
    // ambiguous listener aborts rather than being used as readiness evidence.
    fn listeners(port:u16)->Result<Vec<(u32,u32)>> {
        let mut n=0u32;let rc=unsafe{GetExtendedTcpTable(std::ptr::null_mut(),&mut n,0,2,3,0)};
        ensure!(rc==122&&n>=4&&n<=4*1024*1024,"IPv4 listener table size unavailable");
        let mut table=vec![0u32;(n as usize).div_ceil(4)];
        let rc=unsafe{GetExtendedTcpTable(table.as_mut_ptr().cast(),&mut n,0,2,3,0)};
        ensure!(rc==0&&n>=4&&n as usize<=table.len()*4,"IPv4 listener table unavailable");
        let count=table[0] as usize;ensure!(count<=(n as usize-4)/24,"IPv4 listener table shape invalid");
        Ok(table[1..1+count*6].chunks_exact(6).filter(|row|u16::from_be(row[2] as u16)==port).map(|row|(row[1],row[5])).collect())
    }
    pub(super) fn absent_listener(port:u16)->Result<bool>{Ok(listeners(port)?.is_empty())}
    struct Attributes { ptr: LPPROC_THREAD_ATTRIBUTE_LIST, _storage: Vec<usize> }
    impl Drop for Attributes { fn drop(&mut self) { unsafe { DeleteProcThreadAttributeList(self.ptr); } } }
    impl Attributes {
        fn new(job: &HANDLE) -> Result<Self> {
            let mut bytes=0;
            unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut bytes); }
            ensure!(bytes>0 && bytes<=65536, "Job attribute size unavailable");
            let mut storage=vec![0usize; bytes.div_ceil(std::mem::size_of::<usize>())];
            let ptr=storage.as_mut_ptr().cast();
            ensure!(unsafe { InitializeProcThreadAttributeList(ptr, 1, 0, &mut bytes) }!=0, "Job attribute init: {}",std::io::Error::last_os_error());
            let result=Self{ptr,_storage:storage};
            ensure!(unsafe { UpdateProcThreadAttribute(ptr, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST as usize, (job as *const HANDLE).cast(), std::mem::size_of::<HANDLE>(), std::ptr::null_mut(),std::ptr::null()) }!=0, "Job-at-creation unavailable: {}",std::io::Error::last_os_error());
            Ok(result)
        }
    }
    fn configure_new_job(job:HANDLE)->Result<()> {
        // The only Job handle is newly created unnamed and non-inheritable.
        // No global/ambient Job settings change; fail before process creation
        // if this private fallback cannot be positively established.
        let mut limits:ExtendedLimits=unsafe{std::mem::zeroed()};limits.basic.flags=0x2000;
        let n=std::mem::size_of::<ExtendedLimits>() as u32;
        ensure!(unsafe{SetInformationJobObject(job,9,(&limits as *const ExtendedLimits).cast(),n)}!=0,"owned Job kill-on-close unavailable: {}",std::io::Error::last_os_error());
        let mut readback:ExtendedLimits=unsafe{std::mem::zeroed()};let mut returned=0;
        ensure!(unsafe{QueryInformationJobObject(job,9,(&mut readback as *mut ExtendedLimits).cast(),n,&mut returned)}!=0&&returned==n&&readback.basic.flags==0x2000,"owned Job exact kill-on-close readback unavailable");
        Ok(())
    }
    fn raw(h:&OwnedHandle)->HANDLE { h.as_raw_handle() as HANDLE }
    fn wide(path:&Path)->Result<Vec<u16>> {
        let p=path.as_os_str().encode_wide().collect::<Vec<_>>();
        ensure!(!p.is_empty()&&!p.contains(&0)&&!p.contains(&(b'"' as u16)),"unsupported fixture path");
        Ok(p)
    }
    fn birth(h:HANDLE)->Result<u64>{
        let (mut c,mut e,mut k,mut u):(FILETIME,FILETIME,FILETIME,FILETIME)=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetProcessTimes(h,&mut c,&mut e,&mut k,&mut u)}!=0,"owned process birth unavailable");
        Ok(((c.dwHighDateTime as u64)<<32)|c.dwLowDateTime as u64)
    }
    fn image_matches(h:HANDLE,expected:&Path)->Result<bool>{
        let mut b=vec![0u16;32768]; let mut n=b.len() as u32;
        ensure!(unsafe{QueryFullProcessImageNameW(h,0,b.as_mut_ptr(),&mut n)}!=0&&n>0&&n<(b.len() as u32),"owned process image unavailable");
        let actual=PathBuf::from(std::ffi::OsString::from_wide(&b[..n as usize]));
        Ok(fs::canonicalize(actual)?==fs::canonicalize(expected)?)
    }
    // Read identity only from the freshly returned Child's already-owned handle.
    pub(super) fn minimal_cli_identity(child:&Child,expected:&Path)->Result<u64>{
        let h=child.as_raw_handle() as HANDLE;
        let created=birth(h)?;
        ensure!(created!=0&&image_matches(h,expected)?,"owned minimal CLI identity unavailable");
        Ok(created)
    }
    pub(super) struct OwnedSshd {
        job:OwnedHandle, process:OwnedHandle, pid:u32, birth:u64, expected:PathBuf, log:PathBuf, stopped:bool, stop_attempted:bool,
    }
    impl OwnedSshd {
        pub(super) fn start(exe:&Path,cfg:&Path,port:u16)->Result<Self>{
            let j=unsafe{CreateJobObjectW(std::ptr::null(),std::ptr::null())};
            ensure!(!j.is_null(),"new fixture Job unavailable: {}",std::io::Error::last_os_error());
            let job=unsafe{OwnedHandle::from_raw_handle(j as _)};
            configure_new_job(j)?;
            let attributes=Attributes::new(&j)?;
            let (log_file,log)=tempfile::Builder::new().prefix("sshd-owned-").suffix(".log").tempfile_in(cfg.parent().context("fixture config parent")?)?.keep()?;
            drop(log_file);
            let mut app=wide(exe)?;app.push(0);
            let mut cmd=Vec::<u16>::new();
            let append_path=|cmd:&mut Vec<u16>,p:&Path|->Result<()> {cmd.push(b'"' as u16);cmd.extend(wide(p)?);cmd.push(b'"' as u16);Ok(())};
            append_path(&mut cmd,exe)?;cmd.extend(" -D -E ".encode_utf16());
            append_path(&mut cmd,&log)?;cmd.extend(" -f ".encode_utf16());append_path(&mut cmd,cfg)?;
            cmd.push(0);
            let mut si:STARTUPINFOEXW=unsafe{std::mem::zeroed()};si.StartupInfo.cb=std::mem::size_of::<STARTUPINFOEXW>() as u32;si.lpAttributeList=attributes.ptr;
            let mut pi:PROCESS_INFORMATION=unsafe{std::mem::zeroed()};
            let created=unsafe{CreateProcessW(app.as_ptr(),cmd.as_mut_ptr(),std::ptr::null(),std::ptr::null(),0,EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED|CREATE_NO_WINDOW,std::ptr::null(),std::ptr::null(),&si.StartupInfo,&mut pi)};
            ensure!(created!=0,"owned sshd Job launch unavailable: {}",std::io::Error::last_os_error());
            let process=unsafe{OwnedHandle::from_raw_handle(pi.hProcess as _)};let thread=unsafe{OwnedHandle::from_raw_handle(pi.hThread as _)};
            let mut member=0;
            if unsafe{IsProcessInJob(raw(&process),j,&mut member)}==0||member==0 {
                // This exact newly created suspended process has not executed.
                unsafe{TerminateProcess(raw(&process),1);WaitForSingleObject(raw(&process),5000);}
                anyhow::bail!("created fixture process membership unproved, no resume");
            }
            let mut owned=Self{job,process,pid:pi.dwProcessId,birth:0,expected:exe.to_owned(),log,stopped:false,stop_attempted:false};
            owned.birth=birth(raw(&owned.process))?;
            ensure!(image_matches(raw(&owned.process),exe)?&&owned.active()?==1,"owned sshd initial physical image/Job mismatch");
            ensure!(unsafe{ResumeThread(raw(&thread))}==1,"owned sshd first thread resume unavailable");
            println!("FIXTURE_SSHD_JOB_START pid={} birth={} active=1",owned.pid,owned.birth);
            let deadline=Instant::now()+Duration::from_secs(10);
            while Instant::now()<deadline {
                ensure!(unsafe{WaitForSingleObject(raw(&owned.process),0)}==WAIT_TIMEOUT,"owned sshd early terminal: {}",owned.log_tail());
                let listeners=listeners(port)?;
                ensure!(listeners.is_empty()||listeners==[(u32::from_ne_bytes([127,0,0,1]),owned.pid)],"foreign or ambiguous loopback listener; no request");
                if !listeners.is_empty()&&std::net::TcpStream::connect_timeout(&format!("127.0.0.1:{port}").parse().unwrap(),Duration::from_millis(200)).is_ok(){return Ok(owned)}
                std::thread::sleep(Duration::from_millis(80));
            }
            anyhow::bail!("owned sshd listen deadline: {}",owned.log_tail())
        }
        fn log_tail(&self)->String {
            let mut bytes=Vec::new();
            if let Ok(f)=fs::File::open(&self.log){let _=f.take(8192).read_to_end(&mut bytes);}
            format!("private sshd diagnostic retained bytes={}",bytes.len())
        }
        fn active(&self)->Result<u32>{
            let mut a:Accounting=unsafe{std::mem::zeroed()};let mut n=0;
            ensure!(unsafe{QueryInformationJobObject(raw(&self.job),1,(&mut a as *mut Accounting).cast(),std::mem::size_of::<Accounting>() as u32,&mut n)}!=0&&n as usize==std::mem::size_of::<Accounting>(),"owned Job accounting unavailable");
            Ok(a.active_processes)
        }
        pub(super) fn stop(&mut self)->Result<()> {
            if self.stopped{return Ok(())}
            ensure!(!self.stop_attempted,"prior owned Job terminal unknown; no stop replay");self.stop_attempted=true;
            let mut member=0;
            ensure!(unsafe{IsProcessInJob(raw(&self.process),raw(&self.job),&mut member)}!=0&&member!=0,"owned sshd Job membership changed");
            if self.birth!=0 {ensure!(birth(raw(&self.process))?==self.birth,"owned sshd birth changed");}
            if unsafe{WaitForSingleObject(raw(&self.process),0)}==WAIT_TIMEOUT {ensure!(image_matches(raw(&self.process),&self.expected)?,"owned sshd image changed");}
            let active=self.active()?;
            if active>0 {
                // Explicit test-only transport loss, confined to this new Job.
                ensure!(unsafe{TerminateJobObject(raw(&self.job),1)}!=0,"owned Job transport-loss injection failed");
            }
            let deadline=Instant::now()+Duration::from_secs(10);
            loop {
                if self.active()?==0 && unsafe{WaitForSingleObject(raw(&self.process),0)}==WAIT_OBJECT_0 {break}
                ensure!(Instant::now()<deadline,"old owned SSH Job still active; no restart: {}",self.log_tail());
                std::thread::sleep(Duration::from_millis(80));
            }
            self.stopped=true;
            println!("FIXTURE_SSHD_JOB_TERMINAL pid={} birth={} before_active={} after_active=0",self.pid,self.birth,active);
            Ok(())
        }
    }
    impl Drop for OwnedSshd {fn drop(&mut self){if let Err(e)=self.stop(){eprintln!("Owned SSH fixture Job terminal HOLD: {e:#}");}}}
}
struct OpenSshServerGuard {
    child: Option<fixture_sshd_job::OwnedSshd>,
    port: u16,
    user_key: PathBuf,
    known_hosts: PathBuf,
    storage_dir: PathBuf,
    current_user: String,
}

impl OpenSshServerGuard {
    fn start(work: &Path) -> Result<Self> {
        let (sshd_exe, sftp_server, keygen) = find_openssh_binaries()?;
        fs::create_dir_all(work)?;
        let storage_dir = work.join("openssh_storage");
        fs::create_dir_all(&storage_dir)?;
        let host_key = work.join("ssh_host_rsa");
        let user_key = work.join("ssh_user_rsa");
        let auth_keys = work.join("authorized_keys");
        let known_hosts = work.join("known_hosts");
        let sshd_cfg = work.join("sshd_config");
        let pid_file = work.join("sshd.pid");

        generate_rsa_keypair(&keygen, &host_key)?;
        generate_rsa_keypair(&keygen, &user_key)?;
        fs::copy(format!("{}.pub", user_key.display()), &auth_keys)?;

        let port = free_loopback_port()?;
        write_known_hosts(
            &PathBuf::from(format!("{}.pub", host_key.display())),
            port,
            &known_hosts,
        )?;

        let current_user = std::env::var("USERNAME").context("USERNAME env missing")?;
        ensure!(hosted_openssh_only(),"hosted fixture only");
        let hosted_scope = {
            ensure!(current_user.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'), "unexpected disposable runner username");
            format!("AllowUsers {}\nDisableForwarding yes\nPermitTTY no\n", current_user.to_ascii_lowercase())
        };
        let cfg = format!(
            "Port {port}\n\
             ListenAddress 127.0.0.1\n\
             HostKey \"{}\"\n\
             PidFile \"{}\"\n\
             AuthorizedKeysFile \"{}\"\n\
             StrictModes {}\n\
             PubkeyAuthentication yes\n\
             PasswordAuthentication no\n\
             KbdInteractiveAuthentication no\n\
             Subsystem sftp {}\n{hosted_scope}",
            host_key.to_string_lossy().replace('\\', "/"),
            pid_file.to_string_lossy().replace('\\', "/"),
            auth_keys.to_string_lossy().replace('\\', "/"),
            "yes",
            sftp_server.to_string_lossy().replace('\\', "/"),
        );
        fs::write(&sshd_cfg, cfg)?;

        let child = fixture_sshd_job::OwnedSshd::start(&sshd_exe, &sshd_cfg, port)?;
        Ok(Self {
            child: Some(child),
            port,
            user_key,
            known_hosts,
            storage_dir,
            current_user,
        })
    }

    fn sftp_drive_root(&self, sub: &str) -> String {
        let base = format!("/{}", self.storage_dir.to_string_lossy().replace('\\', "/"));
        if sub.is_empty() {
            base
        } else {
            format!("{}/{}", base.trim_end_matches('/'), sub.trim_matches('/'))
        }
    }

    fn stop_daemon(&mut self) -> Result<()> {
        if let Some(c) = self.child.as_mut() { c.stop()?; }
        self.child.take();
        let addr=format!("127.0.0.1:{}",self.port).parse().unwrap();
        ensure!(fixture_sshd_job::absent_listener(self.port)?&&std::net::TcpStream::connect_timeout(&addr,Duration::from_millis(200)).is_err(),"old owned SSH listener not absent; no restart");
        Ok(())
    }

}
impl Drop for OpenSshServerGuard {
    fn drop(&mut self) {
        if let Err(e)=self.stop_daemon(){eprintln!("OpenSSH fixture shutdown HOLD: {e:#}");}
    }
}

struct CliCreds {
    envs: Vec<(String, String)>,
}

struct CmdRunOutput {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_minimal_openssh_cli(label:&str,args:&[&str],creds:&CliCreds,root:&Path)->Result<CmdRunOutput>{
    use std::io::Read;
    const CAP:usize=2*1024*1024;
    fn drain<R:Read+Send+'static>(mut stream:R,path:PathBuf)->std::thread::JoinHandle<Result<(usize,Vec<u8>)>>{
        std::thread::spawn(move||{
            let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&path).ok();
            let mut failed=file.is_none();
            let mut prefix=Vec::new();
            let mut total=0usize;
            let mut buf=[0u8;64*1024];
            loop{
                let n=stream.read(&mut buf)?;
                if n==0{break;}
                total=total.checked_add(n).context("fixture output size overflow")?;
                let keep=n.min(CAP-prefix.len());
                if keep>0 {
                    prefix.extend_from_slice(&buf[..keep]);
                    if let Some(f)=file.as_mut(){
                        if f.write_all(&buf[..keep]).is_err(){failed=true;file=None;}
                    }
                }
            }
            if let Some(f)=file.as_mut(){f.sync_all()?;}
            ensure!(!failed,"fixture capture write failed");
            Ok((total,prefix))
        })
    }
    ensure!(matches!(label,"storage"|"direct"),"unknown fixture phase");
    ensure!(fs2::available_space(root)? >= 1024*1024*1024+32*1024*1024,
        "fixture disk reserve unavailable");
    let exe=cloudsync_exe();
    let mut cmd=Command::new(&exe);
    cmd.args(args).env("CLOUDSYNC_USN_ACCESS","off").env("TEMP",root).env("TMP",root)
        .current_dir(root).stdout(Stdio::piped()).stderr(Stdio::piped());
    for (k,_) in std::env::vars_os(){
        let name=k.to_string_lossy().to_ascii_uppercase();
        if ["CLOUDSYNC_","CS_","WPS_","NWAFU_","RESTIC_","AWS_"].iter().any(|p|name.starts_with(*p))
           || matches!(name.as_str(),"HTTP_PROXY"|"HTTPS_PROXY"|"ALL_PROXY"){
            cmd.env_remove(&k);
        }
    }
    cmd.env("CLOUDSYNC_USN_ACCESS","off");
    // The private ordinary CLI must not read the disposable account's existing
    // CloudSync workspace registry. Preserve actual sshd test-host identity.
    for (name,leaf) in [("LOCALAPPDATA","localappdata"),("APPDATA","appdata"),("HOME","profile"),("USERPROFILE","profile")] {
        let p=root.join(leaf);
        ensure!(fs::symlink_metadata(&p)?.is_dir()&&fs::canonicalize(&p)?.starts_with(fs::canonicalize(root)?),"private product profile path unavailable");
        cmd.env(name,p);
    }
    let profile=root.join("profile");
    let profile_text=profile.to_str().context("private profile path")?;
    let (drive,rest)=profile_text.split_at(2);
    ensure!(drive.ends_with(':')&&rest.starts_with(char::from(92u8)),"private Windows profile path unavailable");
    cmd.env("HOMEDRIVE",drive).env("HOMEPATH",rest);
    for(k,v)in &creds.envs{cmd.env(k,v);}
    // Prove writable exact new receipt files before spawning. The emergency
    // handle remains ours until terminal or HOLD, independent of later pathname opens.
    let mut start_file=fs::OpenOptions::new().write(true).create_new(true).open(root.join(format!("{label}.start.json")))?;
    let mut lifecycle=fs::OpenOptions::new().write(true).create_new(true).open(root.join(format!("{label}.lifecycle.json")))?;
    start_file.sync_all()?;lifecycle.sync_all()?;
    let mut child=cmd.spawn().context("owned fixture CLI spawn failed")?;
    let pid=child.id();
    let mut observed_birth=None;
    let mut observed_exit=None;
    let result=(|| -> Result<CmdRunOutput> {
    observed_birth=Some(fixture_sshd_job::minimal_cli_identity(&child,&exe)?);
    start_file.write_all(&serde_json::to_vec(&json!({"pid":pid,"phase":label,"birth":observed_birth,"image_verified":true}))?)?;
    start_file.sync_all()?;
    println!("OPENSSH_MINIMAL_CLI_START phase={label} pid={pid} birth={}",observed_birth.unwrap_or(0));
    let stdout=drain(child.stdout.take().context("owned stdout pipe unavailable")?,root.join(format!("{label}.stdout.prefix")));
    let stderr=drain(child.stderr.take().context("owned stderr pipe unavailable")?,root.join(format!("{label}.stderr.prefix")));
    let deadline=Instant::now()+Duration::from_secs(90);
    let status=loop{
        if let Some(status)=child.try_wait()?{break status;}
        if Instant::now()>=deadline{
            fs::write(root.join(format!("{label}.hold.json")),serde_json::to_vec(&json!({
                "pid":pid,"phase":label,"natural_exit":null,"timeout":true
            }))?)?;
            anyhow::bail!("owned fixture CLI natural terminal not observed; no retry");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    observed_exit=status.code();
    let deadline=Instant::now()+Duration::from_secs(10);
    while !stdout.is_finished()||!stderr.is_finished(){
        if Instant::now()>=deadline{
            fs::write(root.join(format!("{label}.hold.json")),serde_json::to_vec(&json!({
                "pid":pid,"phase":label,"natural_exit":status.code(),"drain_timeout":true
            }))?)?;
            anyhow::bail!("owned fixture CLI terminal but log drain incomplete");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let a=stdout.join().map_err(|_|anyhow::anyhow!("owned stdout drain panicked"))?;
    let b=stderr.join().map_err(|_|anyhow::anyhow!("owned stderr drain panicked"))?;
    let (a,b)=match(a,b){
        (Ok(a),Ok(b))=>(a,b),
        _=>{
            fs::write(root.join(format!("{label}.hold.json")),serde_json::to_vec(&json!({
                "pid":pid,"phase":label,"natural_exit":status.code(),"drain_error":true
            }))?)?;
            anyhow::bail!("owned fixture CLI capture failed");
        }
    };
    let complete=a.0<=CAP&&b.0<=CAP&&a.0==a.1.len()&&b.0==b.1.len();
    fs::write(root.join(format!("{label}.terminal.json")),serde_json::to_vec(&json!({
        "pid":pid,"phase":label,"birth":observed_birth,"natural_exit":status.code(),"capture_complete":complete,
        "stdout_total":a.0,"stdout_prefix":a.1.len(),"stdout_blake3":blake3::hash(&a.1).to_hex().to_string(),
        "stderr_total":b.0,"stderr_prefix":b.1.len(),"stderr_blake3":blake3::hash(&b.1).to_hex().to_string()
    }))?)?;
    ensure!(complete,"owned fixture CLI output overflow; HOLD");
    Ok(CmdRunOutput{code:status.code().unwrap_or(-1),stdout:String::from_utf8_lossy(&a.1).into_owned(),
        stderr:String::from_utf8_lossy(&b.1).into_owned()})
    })();
    // All post-spawn errors converge here with the Child handle still owned.
    // If identity was not proven we do not name another image or perform any
    // further process operation. No kill or retry; report terminal unknown.
    let receipt=json!({"pid":pid,"phase":label,"birth":observed_birth,
        "natural_exit":observed_exit,"complete":result.is_ok()}).to_string();
    let durable=lifecycle.write_all(receipt.as_bytes()).and_then(|_|lifecycle.sync_all()).is_ok();
    if result.is_err()||!durable{
        eprintln!("OPENSSH_MINIMAL_CLI_HOLD phase={label} pid={pid} birth={} natural_exit={:?} durable={durable}",
                  observed_birth.unwrap_or(0),observed_exit);
    }
    ensure!(durable,"owned fixture CLI lifecycle receipt unavailable");
    result
}

/// Distinct first-stage smoke after the historical broad native RED. It does
/// not qualify mapped paths, replacement history, rename, junctions, restart,
/// or IPv6. Only a separately qualified disposable real OpenSSH host may run.
#[test]
#[ignore = "requires separately approved disposable hosted Windows OpenSSH"]
fn w29_sftp_openssh_minimal_oneway_new_file_and_observed_features() -> Result<()> {
    ensure!(hosted_openssh_only()
        && std::env::var("RUNNER_ENVIRONMENT").as_deref()==Ok("github-hosted")
        && std::env::var("CLOUDSYNC_W29_MINIMAL_SMOKE_GO").as_deref()==Ok("OWNED_OPENSSH_MINIMAL_ONCE"),
        "hosted minimal OpenSSH scope not released");
    // The companion must first qualify the exact normal built CLI, Microsoft
    // signatures/native tools, disposable admin/fixture ACL, and own output
    // budget; never run on the developer host or reuse an old key tree.
    let hosted_private=PathBuf::from(std::env::var_os("CLOUDSYNC_W29_MINIMAL_PRIVATE_ROOT").context("private hosted root unavailable")?);
    let temp=std::env::temp_dir();
    ensure!(hosted_private.is_absolute()&&fs::canonicalize(&hosted_private)?==fs::canonicalize(&temp)?&&hosted_private.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("w29-openssh-minimal-private-")),"private hosted root mismatch");
    let root=tempfile::Builder::new().prefix("w29-openssh-minimal-oneway-").tempdir_in(&hosted_private)?.keep();
    let mut srv=OpenSshServerGuard::start(&root)?;
    let result=(|| -> Result<()> {
        let remote=srv.storage_dir.join("minimal");
        let local=root.join("local");
        let state=root.join("state");
        let scratch=root.join("scratch");
        for p in [&remote,&local,&state,&scratch] {fs::create_dir(p)?;}
        for leaf in ["localappdata","appdata","profile"]{fs::create_dir(scratch.join(leaf))?;}
        let cfg=root.join("storage-minimal.json");
        fs::write(&cfg,serde_json::to_vec_pretty(&json!({
            "backend":"sftp",
            "options":{
                "endpoint":format!("sftp://127.0.0.1:{}",srv.port),
                "root":srv.sftp_drive_root("minimal"),
                "known_hosts":srv.known_hosts
            },
            "credentials":{"user":"CS_W29_OSSH_USER","private_key":"CS_W29_OSSH_KEY"}
        }))?)?;
        let creds=CliCreds{envs:vec![
            ("CS_W29_OSSH_USER".into(),srv.current_user.clone()),
            ("CS_W29_OSSH_KEY".into(),srv.user_key.to_string_lossy().into_owned()),
        ]};
        // Ordinary storage test isolates real authentication/list/write/readback
        // from native Direct publication and its extension-dependent phases.
        let storage=run_minimal_openssh_cli("storage",&["storage-test","--storage",cfg.to_str().context("fixture cfg")?,"--write"],&creds,&scratch)?;
        ensure!(storage.code==0,"ordinary OpenSSH storage test RED");
        ensure!(fs::read_dir(&remote)?.next().is_none(),"ordinary storage test retained unexpected fixture entries");
        println!("OPENSSH_MINIMAL_STORAGE_ROUNDTRIP_PASS");
        let bytes:Vec<u8>=(0..4097).map(|i|((i*17+11)%251) as u8).collect();
        fs::write(local.join("sample.bin"),&bytes)?;
        let sentinel=srv.storage_dir.join("neighbor.bin");
        fs::write(&sentinel,b"owned neighbor")?;
        let direct=run_minimal_openssh_cli("direct",&["direct","--root",local.to_str().context("fixture local")?,
            "--state",state.to_str().context("fixture state")?,"--storage",cfg.to_str().context("fixture cfg")?,
            "--initialize","--once"],&creds,&scratch)?;
        // Record observed booleans without assuming the server supports them.
        // Detection alone never qualifies offload or actual native publication.
        let line=direct.stdout.lines().rev().find_map(|s|s.trim().strip_prefix("SYNC SFTP CAPABILITIES"))
            .context("OpenSSH capability observation missing")?;
        let caps:Value=serde_json::from_str(line.trim()).map_err(|_|anyhow::anyhow!("OpenSSH capability observation malformed"))?;
        let native=caps["native_session"].as_bool().context("native_session")?;
        let copy=caps["copy_data"].as_bool().context("copy_data")?;
        let flush=caps["fsync"].as_bool().context("fsync")?;
        let statvfs=caps["statvfs"].as_bool().context("statvfs")?;
        let rename=caps["posix_rename"].as_bool().context("posix_rename")?;
        let capacity=match (caps["capacity_bytes"].as_u64(),caps["available_bytes"].as_u64()) {
            (None,None)=>false,
            (Some(total),Some(available)) if native&&statvfs&&total>0&&available<=total=>true,
            _=>anyhow::bail!("inconsistent OpenSSH capacity observation")
        };
        ensure!(native||!copy&&!flush&&!statvfs&&!rename,"inconsistent OpenSSH capabilities");
        println!("OPENSSH_MINIMAL_FEATURES {}",json!({"native_session":native,"copy_data":copy,
            "fsync":flush,"statvfs":statvfs,"posix_rename":rename,"capacity_observed":capacity,
            "extension_execution_qualified":false}));
        ensure!(direct.code==0,"OpenSSH new-file Direct one-way RED");
        let dest=remote.join("files/sample.bin");
        ensure!(fs::read(&dest)?==bytes&&fs::read(local.join("sample.bin"))?==bytes,
            "OpenSSH sample physical byte readback differs");
        ensure!(fs::read(&sentinel)?==b"owned neighbor","OpenSSH neighbor changed");
        // Inspect only a private copied index after the exact CLI terminal;
        // SQLite read-only open against a live original WAL could create SHM.
        let diagnostic=root.join("index-diagnostic");
        fs::create_dir(&diagnostic)?;
        for leaf in ["direct.db","direct.db-wal"] {
            let source=state.join(leaf);
            if source.try_exists()? {
                ensure!(fs::symlink_metadata(&source)?.is_file(),"unexpected fixture index shape");
                fs::copy(&source,diagnostic.join(leaf))?;
            }
        }
        let db=Connection::open_with_flags(diagnostic.join("direct.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let count:i64=db.query_row("SELECT COUNT(*) FROM direct_files WHERE path='sample.bin'",[],|r|r.get(0))?;
        let pending:i64=db.query_row("SELECT COUNT(*) FROM client_pending WHERE path='sample.bin'",[],|r|r.get(0))?;
        ensure!(count==1&&pending==0,"OpenSSH sample baseline/pending differs");
        println!("OPENSSH_MINIMAL_ONEWAY_PASS bytes=4097");
        Ok(())
    })();
    // Existing fixture-owned Job cleanup may intentionally stop its own
    // listener; that is not a natural sshd exit or production service action.
    let stopped=srv.stop_daemon();
    result?;
    stopped?;
    println!("OPENSSH_MINIMAL_OWNED_JOB_ABSENT");
    Ok(())
}
