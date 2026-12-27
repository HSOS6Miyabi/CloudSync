//! Independent narrowly owned standard OpenSSH fixtures: mapping, new duplicate copy, same-host reconnect, rotated binding rejection.
//! Derived from actual accepted d85ab17 owned Job/identity/bounded capture; no old matrix/junction/NAS.
//! No invocation without exact approved hosted qualification and pinned Release pair.
#![cfg(windows)]
use anyhow::{ensure, Context, Result};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::fs;
use std::fs::File;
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

fn run_owned_phase<F:FnMut()->Result<()>>(label:&str,args:&[&str],creds:&CliCreds,root:&Path,wait_seconds:u64,stop_on_driver_error:Option<&Path>,mut drive:F)->Result<CmdRunOutput>{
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
    ensure!(matches!(label,"mapped-init"|"copy-init"|"copy-new"|"reconnect-init"|"reconnect-live"),"unknown fixture phase");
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
    let (profile_drive,rest)=profile_text.split_at(2);
    ensure!(profile_drive.ends_with(':')&&rest.starts_with(char::from(92u8)),"private Windows profile path unavailable");
    cmd.env("HOMEDRIVE",profile_drive).env("HOMEPATH",rest);
    for(k,v)in &creds.envs{cmd.env(k,v);}
    // Prove writable exact new receipt files before spawning. The emergency
    // handle remains ours until terminal or HOLD, independent of later pathname opens.
    let mut start_file=fs::OpenOptions::new().write(true).create_new(true).open(root.join(format!("{label}.start.json")))?;
    let mut lifecycle=fs::OpenOptions::new().write(true).create_new(true).open(root.join(format!("{label}.lifecycle.json")))?;
    start_file.sync_all()?;lifecycle.sync_all()?;
    let mut child=cmd.spawn().context("owned fixture CLI spawn failed")?;
    let pid=child.id();
    println!("OPENSSH_NEXT_CLI_SPAWNED phase={label}");
    let mut observed_birth=None;
    let mut observed_exit=None;
    let result=(|| -> Result<CmdRunOutput> {
    observed_birth=Some(fixture_sshd_job::minimal_cli_identity(&child,&exe)?);
    start_file.write_all(&serde_json::to_vec(&json!({"pid":pid,"phase":label,"birth":observed_birth,"image_verified":true}))?)?;
    start_file.sync_all()?;
    println!("OPENSSH_MINIMAL_CLI_START phase={label} pid={pid} birth={}",observed_birth.unwrap_or(0));
    let stdout=drain(child.stdout.take().context("owned stdout pipe unavailable")?,root.join(format!("{label}.stdout.prefix")));
    let stderr=drain(child.stderr.take().context("owned stderr pipe unavailable")?,root.join(format!("{label}.stderr.prefix")));
    let deadline=Instant::now()+Duration::from_secs(wait_seconds);
    let mut driver_error=None;
    let status=loop{
        if let Some(status)=child.try_wait()?{break status;}
        if driver_error.is_none(){if let Err(e)=drive(){driver_error=Some(e);if let Some(p)=stop_on_driver_error{request_stop(p)?;}}}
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
        "driver_failed":driver_error.is_some(),"stdout_total":a.0,"stdout_prefix":a.1.len(),"stdout_blake3":blake3::hash(&a.1).to_hex().to_string(),
        "stderr_total":b.0,"stderr_prefix":b.1.len(),"stderr_blake3":blake3::hash(&b.1).to_hex().to_string()
    }))?)?;
    ensure!(complete,"owned fixture CLI output overflow; HOLD");
    if let Some(error)=driver_error{return Err(error.context("owned fixture driver HOLD after natural terminal"));}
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
    if durable&&observed_birth.is_some()&&observed_exit.is_some(){println!("OPENSSH_NEXT_CLI_TERMINAL phase={label}");}
    ensure!(durable,"owned fixture CLI lifecycle receipt unavailable");
    result
}

/// Distinct first-stage smoke after the historical broad native RED. It does
/// not qualify mapped paths, replacement history, rename, junctions, restart,
/// or IPv6. Only a separately qualified disposable real OpenSSH host may run.


fn request_stop(path:&Path)->Result<()>{
    // Exact own state only: create one cooperative marker. Never terminate the CLI.
    if path.try_exists()?{ensure!(fs::symlink_metadata(path)?.is_file(),"own stop marker shape");return Ok(())}
    let mut f=fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(b"stop")?;f.sync_all()?;Ok(())
}
fn next_owned_root(scope:&str)->Result<PathBuf>{
    ensure!(hosted_openssh_only()&&std::env::var("RUNNER_ENVIRONMENT").as_deref()==Ok("github-hosted")
        &&std::env::var("CLOUDSYNC_W29_NEXT_GO").as_deref()==Ok(scope),"distinct owned hosted scope not released");
    let root=PathBuf::from(std::env::var_os("CLOUDSYNC_W29_NEXT_PRIVATE_ROOT").context("private hosted root required")?);
    ensure!(root.is_absolute()&&fs::canonicalize(&root)?==fs::canonicalize(std::env::temp_dir())?&&
        root.file_name().and_then(|p|p.to_str()).is_some_and(|p|p.starts_with("w29-openssh-next-private-")),"private hosted root mismatch");
    Ok(tempfile::Builder::new().prefix("w29-next-").tempdir_in(root)?.keep())
}
struct Case{
    root:PathBuf, srv:OpenSshServerGuard, local:PathBuf,state:PathBuf,scratch:PathBuf,remote:PathBuf,cfg:PathBuf,creds:CliCreds,
    visible:String,mapped:String,selected:String,neighbor:PathBuf
}
fn drive_norm(s:&str)->Result<String>{
    ensure!(s.starts_with('/')&&s.as_bytes().get(1).is_some_and(u8::is_ascii_alphabetic)&&s.as_bytes().get(2)==Some(&b':'),"invalid actual mapped drive");
    Ok(format!("/{}{}",s.as_bytes()[1].to_ascii_uppercase() as char,&s[2..]))
}
impl Case{
    fn start(scope:&str,mapping:bool)->Result<Self>{
        let root=next_owned_root(scope)?;
        let srv=OpenSshServerGuard::start(&root)?;
        let remote=srv.storage_dir.join(if mapping{"share/project"}else{"reconn"});
        fs::create_dir_all(&remote)?;
        let neighbor=srv.storage_dir.join("neighbor.bin");fs::write(&neighbor,b"owned sibling sentinel")?;
        let local=root.join("local");let state=root.join("state");let scratch=root.join("scratch");
        for p in [&local,&state,&scratch]{fs::create_dir(p)?}
        for leaf in ["localappdata","appdata","profile"]{fs::create_dir(scratch.join(leaf))?}
        let mapped=srv.sftp_drive_root(if mapping{"share/project"}else{"reconn"});
        let visible=srv.sftp_drive_root(if mapping{"share"}else{"reconn"});
        let selected=if mapping{format!("/{}{}",mapped.as_bytes()[1].to_ascii_lowercase() as char,&mapped[2..])}else{mapped.clone()};
        let mut options=json!({"endpoint":format!("sftp://127.0.0.1:{}",srv.port),"root":selected,"known_hosts":srv.known_hosts});
        if mapping{options["sftp_mapping_root"]=json!(visible);options["ssh_mapping_root"]=json!(visible);}
        let cfg=root.join("storage.json");fs::write(&cfg,serde_json::to_vec_pretty(&json!({"backend":"sftp","options":options,
            "credentials":{"user":"CS_W29_OSSH_USER","private_key":"CS_W29_OSSH_KEY"}}))?)?;
        let creds=CliCreds{envs:vec![("CS_W29_OSSH_USER".into(),srv.current_user.clone()),("CS_W29_OSSH_KEY".into(),srv.user_key.to_string_lossy().into_owned())]};
        Ok(Self{root,srv,local,state,scratch,remote,cfg,creds,visible,mapped,selected,neighbor})
    }
    fn base_args(&self)->Result<Vec<&str>>{Ok(vec!["direct","--root",self.local.to_str().context("local path")?,"--state",self.state.to_str().context("state path")?,"--storage",self.cfg.to_str().context("cfg path")?])}
    fn once(&self,label:&str,bidir:bool,init:bool)->Result<CmdRunOutput>{
        let mut args=self.base_args()?;args.push("--once");if init{args.push("--initialize");}if bidir{args.push("--sync-bidirectional");}
        run_owned_phase(label,&args,&self.creds,&self.scratch,90,None,||Ok(()))
    }
    fn check_neighbor(&self)->Result<()>{ensure!(fs::read(&self.neighbor)?==b"owned sibling sentinel","outside selected owned sibling changed");Ok(())}
}
fn one_json(raw:&str,prefix:&str)->Result<Value>{
    let r:Vec<_>=raw.lines().filter_map(|line|line.trim().strip_prefix(prefix)).collect();
    ensure!(r.len()==1,"unique actual fixed observation missing");
    serde_json::from_str(r[0].trim()).map_err(|_|anyhow::anyhow!("malformed actual fixed observation"))
}
fn verify_mapping(raw:&str,c:&Case)->Result<Value>{
    let caps=one_json(raw,"SYNC SFTP CAPABILITIES")?;
    ensure!(caps["native_session"]==true,"actual native mapped scope not qualified");
    let map=&caps["mapping"];
    for (key,expected) in [("sftp_root",&c.selected),("sftp_mapping_root",&c.visible),("ssh_mapping_root",&c.visible),("ssh_mapped_root",&c.mapped),("canonical_root",&c.mapped)]{
        let actual=map[key].as_str().context("mapped root observation missing")?;
        ensure!(drive_norm(actual)?==drive_norm(expected)?,"actual mapping root differs");
    }
    let total=caps["capacity_bytes"].as_u64();let avail=caps["available_bytes"].as_u64();
    if let (Some(t),Some(a))=(total,avail){ensure!(caps["statvfs"]==true&&t>0&&a<=t,"actual capacity inconsistent");}
    else{ensure!(total.is_none()&&avail.is_none(),"actual partial capacity");}
    Ok(caps)
}
#[test]
#[ignore="separate actual hosted mapped ordinary one-way initial publication"]
fn w29_sftp_openssh_mapped_initial_only()->Result<()>{
    let mut c=Case::start("MAPPED_INITIAL_ONLY",true)?;
    let bytes:Vec<u8>=(0..8193).map(|i|((i*13+7)%251)as u8).collect();fs::write(c.local.join("mapped.bin"),&bytes)?;
    let result=(||->Result<()>{
        let init=c.once("mapped-init",false,true)?;
        ensure!(init.code==0,"mapped initial publication HOLD");
        verify_mapping(&init.stdout,&c)?;println!("OPENSSH_NEXT_MAPPING_QUALIFIED");
        ensure!(fs::read(c.remote.join("files/mapped.bin"))?==bytes&&fs::read(c.local.join("mapped.bin"))?==bytes,"mapped actual file bytes differ");
        c.check_neighbor()?;
        println!("OPENSSH_NEXT_MAPPED_INITIAL_PASS bytes=8193");Ok(())
    })();let stop=c.srv.stop_daemon();if stop.is_ok(){println!("OPENSSH_NEXT_OWNED_JOB_ABSENT");}result?;stop?;Ok(())
}
#[test]
#[ignore="separate actual mapped SFTP verified server copy using new duplicate content, no delete flags"]
fn w29_sftp_openssh_server_copy_new_duplicate_only()->Result<()>{
    let mut c=Case::start("SERVER_COPY_NEW_DUPLICATE_ONLY",true)?;
    let bytes:Vec<u8>=(0..131089).map(|i|((i*17+i/251)%251)as u8).collect();
    fs::write(c.local.join("donor.bin"),&bytes)?;
    let result=(||->Result<()>{
        let init=c.once("copy-init",true,true)?;
        ensure!(init.code==0,"copy fixture mapped prerequisite HOLD");let caps=verify_mapping(&init.stdout,&c)?;ensure!(caps["copy_data"]==true,"copy-data capability not qualified");println!("OPENSSH_NEXT_COPY_PREREQUISITE");
        ensure!(fs::read(c.remote.join("files/donor.bin"))?==bytes,"donor initial mismatch");
        // New same-content file; donor original retained on both sides.
        // Product bidirectional remote_by_digest can select an exact existing donor.
        fs::write(c.local.join("recipient.bin"),&bytes)?;
        let out=c.once("copy-new",true,false)?;
        ensure!(out.code==0,"verified server copy HOLD");let caps=verify_mapping(&out.stdout,&c)?;ensure!(caps["copy_data"]==true,"copy capability changed");
        let summary=one_json(&out.stdout,"SYNC SUMMARY")?;
        ensure!(summary["sftp_server_copies"].as_u64()==Some(1)&&summary["conflicts"].as_u64()==Some(0),"actual server copy not qualified");
        for leaf in ["donor.bin","recipient.bin"]{ensure!(fs::read(c.remote.join("files").join(leaf))?==bytes&&fs::read(c.local.join(leaf))?==bytes,"server copy readback mismatch");}
        c.check_neighbor()?;
        println!("OPENSSH_NEXT_VERIFIED_SERVER_COPY_PASS bytes=131089 copies=1 client_full_digest=true");Ok(())
    })();let stop=c.srv.stop_daemon();if stop.is_ok(){println!("OPENSSH_NEXT_OWNED_JOB_ABSENT");}result?;stop?;Ok(())
}


fn prefix_seen(path:&Path)->Result<String>{
    if !path.try_exists()?{return Ok(String::new())}
    let m=fs::symlink_metadata(path)?;
    ensure!(m.is_file()&&m.len()<=2*1024*1024,"own live fixture capture bound/shape");
    let mut f=File::open(path)?;
    let mut bytes=Vec::new();
    use std::io::Read;
    (&mut f).take(2*1024*1024+1).read_to_end(&mut bytes)?;
    ensure!(bytes.len()<=2*1024*1024,"own live capture grew beyond bound");
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
fn restart_same_host(c:&mut Case, initial_config:&[u8],initial_host:&[u8],initial_known:&[u8])->Result<()>{
    ensure!(c.srv.child.is_none()&&fixture_sshd_job::absent_listener(c.srv.port)?,"retired owned Job/listener required");
    let cfg=c.root.join("sshd_config");let host=c.root.join("ssh_host_rsa");
    ensure!(fs::read(&cfg)?==initial_config&&fs::read(&host)?==initial_host&&fs::read(&c.srv.known_hosts)?==initial_known,"same-host material changed");
    let(exe,_,_)=find_openssh_binaries()?;
    c.srv.child=Some(fixture_sshd_job::OwnedSshd::start(&exe,&cfg,c.srv.port)?);
    Ok(())
}
fn restart_rotated_fixture(c:&mut Case,initial_config:&[u8],initial_host:&[u8],initial_known:&[u8])->Result<()>{
    ensure!(c.srv.child.is_none()&&fixture_sshd_job::absent_listener(c.srv.port)?,"retired owned Job/listener required");
    let old_cfg=c.root.join("sshd_config");let old_host=c.root.join("ssh_host_rsa");
    ensure!(fs::read(&old_cfg)?==initial_config&&fs::read(&old_host)?==initial_host&&fs::read(&c.srv.known_hosts)?==initial_known,"original fixture binding changed");
    let(exe,_,keygen)=find_openssh_binaries()?;
    let fresh_host=c.root.join("ssh_host_rotated");
    ensure!(!fresh_host.try_exists()?&&!PathBuf::from(format!("{}.pub",fresh_host.display())).try_exists()?,"rotated fixture key already occupied");
    generate_rsa_keypair(&keygen,&fresh_host)?;
    ensure!(fs::read(&fresh_host)?!=initial_host,"rotated fixture key not distinct");
    let fresh_cfg=c.root.join("sshd_rotated_config");
    let old_directive=format!("HostKey \"{}\"",old_host.to_string_lossy().replace('\\',"/"));
    let new_directive=format!("HostKey \"{}\"",fresh_host.to_string_lossy().replace('\\',"/"));
    let original=std::str::from_utf8(initial_config)?;
    ensure!(original.matches(&old_directive).count()==1,"exact old fixture key directive not unique");
    let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&fresh_cfg)?;
    f.write_all(original.replace(&old_directive,&new_directive).as_bytes())?;f.sync_all()?;drop(f);
    // Add only the new public host key for this exact private literal endpoint.
    // The established product session must still reject its changed binding.
    let extra=c.root.join("known_hosts_rotated_only");
    ensure!(!extra.try_exists()?,"own rotated known-hosts proof exists");
    write_known_hosts(&PathBuf::from(format!("{}.pub",fresh_host.display())),c.srv.port,&extra)?;
    let bytes=fs::read(&extra)?;
    ensure!(!bytes.is_empty()&&!initial_known.windows(bytes.len()).any(|x|x==bytes),"new fixture public key not distinct");
    let mut f=fs::OpenOptions::new().append(true).open(&c.srv.known_hosts)?;
    f.write_all(&bytes)?;f.sync_all()?;drop(f);
    let mut expected=initial_known.to_vec();expected.extend_from_slice(&bytes);
    ensure!(fs::read(&c.srv.known_hosts)?==expected&&fs::read(&old_cfg)?==initial_config,"exact private host-key addition changed original");
    c.srv.child=Some(fixture_sshd_job::OwnedSshd::start(&exe,&fresh_cfg,c.srv.port)?);
    Ok(())
}
fn reconnect_fixture(rotated:bool)->Result<()>{
    let mut c=Case::start(if rotated{"ROTATED_BINDING_ONLY"}else{"SAME_HOST_RECONNECT_ONLY"},false)?;
    let original=b"owned initial reconnect sentinel";
    fs::write(c.local.join("before.bin"),original)?;
    let initial_config=fs::read(c.root.join("sshd_config"))?;
    let initial_host=fs::read(c.root.join("ssh_host_rsa"))?;
    let initial_known=fs::read(&c.srv.known_hosts)?;
    let result=(||->Result<()>{
        let init=c.once("reconnect-init",false,true)?;
        ensure!(init.code==0&&fs::read(c.remote.join("files/before.bin"))?==original,"reconnect prerequisite HOLD");
        let local=c.local.clone();let state=c.state.clone();let cfg=c.cfg.clone();let scratch=c.scratch.clone();
        let creds=CliCreds{envs:c.creds.envs.clone()};
        let args=["direct","--root",local.to_str().context("local")?,"--state",state.to_str().context("state")?,"--storage",cfg.to_str().context("cfg")?,"--interval","1"];
        let marker=state.join("stop.request");ensure!(!marker.try_exists()?,"prior cooperative marker exists");
        let after_name=if rotated{"blocked.bin"}else{"after.bin"};
        let pending=if rotated{b"owned blocked by rotated identity".as_slice()}else{b"owned data after same host reconnect".as_slice()};
        let mut phase=0u8;let mut phase_start=Instant::now();
        let child=run_owned_phase("reconnect-live",&args,&creds,&scratch,160,Some(&marker),||{
            let output=prefix_seen(&scratch.join("reconnect-live.stdout.prefix"))?;
            let error=prefix_seen(&scratch.join("reconnect-live.stderr.prefix"))?;
            ensure!(phase_start.elapsed()<Duration::from_secs(40)||phase==3,"distinct reconnect phase deadline");
            match phase{
                0 if output.lines().any(|line|line.trim()=="SYNC OK")=>{
                    c.srv.stop_daemon()?; // exact own Job accounting0 plus actual listener absence
                    fs::write(local.join(after_name),pending)?;
                    ensure!(!c.remote.join("files").join(after_name).try_exists()?,"new file unexpectedly reached stopped listener");
                    println!("OPENSSH_NEXT_PRIOR_JOB_RETIRED");phase=1;phase_start=Instant::now();
                }
                1 if error.contains("SFTP transport disconnected before lock parent mutation")=>{
                    println!("OPENSSH_NEXT_TYPED_TRANSPORT_LOSS");if rotated{restart_rotated_fixture(&mut c,&initial_config,&initial_host,&initial_known)?;}
                    else{restart_same_host(&mut c,&initial_config,&initial_host,&initial_known)?;}
                    println!("OPENSSH_NEXT_RESTARTED_OWNED_JOB");phase=2;phase_start=Instant::now();
                }
                2 if rotated&&error.contains("SFTP_HOST_IDENTITY_REJECTED")=>{
                    ensure!(!c.remote.join("files").join(after_name).try_exists()?,"rotated host unexpectedly received owned file");
                    request_stop(&marker)?;phase=3;
                }
                2 if !rotated&&output.lines().filter(|line|line.trim()=="SYNC OK").count()>=2&&c.remote.join("files").join(after_name).try_exists()?=>{
                    ensure!(fs::read(c.remote.join("files").join(after_name))?==pending,"same host remote bytes differ");
                    request_stop(&marker)?;phase=3;
                }
                _=>{}
            }
            Ok(())
        })?;
        ensure!(phase==3&&child.code==0&&!marker.try_exists()?,"owned daemon cooperative natural terminal not qualified");
        ensure!(fs::read(c.remote.join("files/before.bin"))?==original&&fs::read(local.join(after_name))?==pending,"reconnect originals changed");
        c.check_neighbor()?;
        if rotated{
            ensure!(child.stderr.contains("SFTP_HOST_IDENTITY_REJECTED")&&!c.remote.join("files").join(after_name).try_exists()?,"rotated binding rejection unproved");
            println!("OPENSSH_NEXT_ROTATED_BINDING_HOLD_PASS");
        }else{
            ensure!(fs::read(c.remote.join("files").join(after_name))?==pending,"same host verified file missing");
            println!("OPENSSH_NEXT_SAME_HOST_RECONNECT_PASS");
        }
        Ok(())
    })();let stop=c.srv.stop_daemon();if stop.is_ok(){println!("OPENSSH_NEXT_OWNED_JOB_ABSENT");}result?;stop?;Ok(())
}
#[test]
#[ignore="separate actual standard same-host reconnect after exact owned Job and typed transport loss"]
fn w29_sftp_openssh_same_host_reconnect_only()->Result<()>{reconnect_fixture(false)}
#[test]
#[ignore="separate actual standard rotated host rejection after exact owned Job and typed transport loss"]
fn w29_sftp_openssh_rotated_binding_rejection_only()->Result<()>{reconnect_fixture(true)}
