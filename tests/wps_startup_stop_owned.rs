#![cfg(windows)]
// A private, pre-signalled desktop event inherited by the exact normal CLI.
// No live provider, profile, configuration, workspace creation or force kill.
// The missing configuration ensures even an incompatible binary cannot log in.
use anyhow::{ensure,Result};
use std::{fs,path::Path,os::windows::ffi::OsStrExt};
use windows_sys::Win32::{Foundation::{CloseHandle,DuplicateHandle,HANDLE,WAIT_OBJECT_0},
    System::Threading::{CreateEventW,SetEvent,GetCurrentProcess,GetExitCodeProcess,WaitForSingleObject,CreateProcessW,
        InitializeProcThreadAttributeList,UpdateProcThreadAttribute,DeleteProcThreadAttributeList,STARTUPINFOEXW,PROCESS_INFORMATION,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,CREATE_NO_WINDOW,CREATE_UNICODE_ENVIRONMENT,EXTENDED_STARTUPINFO_PRESENT,INFINITE}};
struct Owned(HANDLE);
impl Drop for Owned{fn drop(&mut self){if !self.0.is_null(){unsafe{CloseHandle(self.0);}}}}
fn wide(s:&std::ffi::OsStr)->Vec<u16>{s.encode_wide().chain(std::iter::once(0)).collect()}
fn quote(p:&Path)->String{format!("\"{}\"",p.display())}

#[test]
fn owned_missing_index_desktop_first_launch_stop_is_natural_and_nonmutating()->Result<()>{
    let mut tmp=tempfile::TempDir::new()?;
    tmp.disable_cleanup(true);
    let root=tmp.path().join("not-created");
    let state=root.join(".cloudsync-work").join("index");
    let config=tmp.path().join("absent-config.json");
    let home=tmp.path().join("home");fs::create_dir(&home)?;
    let exe=Path::new(env!("CARGO_BIN_EXE_cloudsync"));
    let event=Owned(unsafe{CreateEventW(std::ptr::null(),1,0,std::ptr::null())});
    ensure!(!event.0.is_null(),"owned event unavailable");
    let mut child_event:HANDLE=std::ptr::null_mut();
    ensure!(unsafe{DuplicateHandle(GetCurrentProcess(),event.0,GetCurrentProcess(),&mut child_event,0x00100000,1,0)}!=0,
        "owned event duplicate unavailable");
    let inherited=Owned(child_event);
    let command=format!("{} wps --root {} --state {} --storage {} --desktop-profile dot-owned-first-launch-stop --desktop-startup-stop-handle {}",
        quote(exe),quote(&root),quote(&state),quote(&config),child_event as usize);
    let mut command=wide(std::ffi::OsStr::new(&command));
    let mut environment=Vec::<u16>::new();
    let system=std::env::var("SystemRoot")?;
    for entry in [format!("SystemRoot={system}"),format!("LOCALAPPDATA={}",home.display()),format!("USERPROFILE={}",home.display()),
        format!("APPDATA={}",home.display()),format!("TEMP={}",home.display()),format!("TMP={}",home.display())]{
        environment.extend(wide(std::ffi::OsStr::new(&entry)));
    }
    environment.push(0);
    let mut sx:STARTUPINFOEXW=unsafe{std::mem::zeroed()};
    sx.StartupInfo.cb=std::mem::size_of::<STARTUPINFOEXW>() as u32;
    let mut bytes=0usize;
    unsafe{InitializeProcThreadAttributeList(std::ptr::null_mut(),1,0,&mut bytes);}
    ensure!(bytes>0,"owned process attribute size unavailable");
    let mut aligned=vec![0usize;bytes.div_ceil(std::mem::size_of::<usize>())];
    sx.lpAttributeList=aligned.as_mut_ptr().cast();
    ensure!(unsafe{InitializeProcThreadAttributeList(sx.lpAttributeList,1,0,&mut bytes)}!=0,"owned attribute init");
    struct Attr(windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST);
    impl Drop for Attr{fn drop(&mut self){unsafe{DeleteProcThreadAttributeList(self.0);}}}
    let _attr=Attr(sx.lpAttributeList);
    let handles=[child_event];
    ensure!(unsafe{UpdateProcThreadAttribute(sx.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
        handles.as_ptr().cast_mut().cast(),std::mem::size_of_val(&handles),std::ptr::null_mut(),std::ptr::null_mut())}!=0,
        "owned process allowlist unavailable");
    let mut pi:PROCESS_INFORMATION=unsafe{std::mem::zeroed()};
    let exe_w=wide(exe.as_os_str());let cwd=wide(tmp.path().as_os_str());
    ensure!(unsafe{SetEvent(event.0)}!=0,"owned pre-start signal failed");
    ensure!(unsafe{CreateProcessW(exe_w.as_ptr(),command.as_mut_ptr(),std::ptr::null(),std::ptr::null(),1,
        CREATE_NO_WINDOW|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,
        environment.as_ptr().cast(),cwd.as_ptr(),&sx.StartupInfo,&mut pi)}!=0,"owned CLI launch unavailable");
    let process=Owned(pi.hProcess);let thread=Owned(pi.hThread);
    drop(inherited);
    ensure!(unsafe{WaitForSingleObject(process.0,INFINITE)}==WAIT_OBJECT_0,"owned CLI natural wait failed");
    let mut code=1;
    ensure!(unsafe{GetExitCodeProcess(process.0,&mut code)}!=0&&code==0,"owned startup stop not natural0");
    assert!(!root.exists()&&!state.exists()&&!config.exists());
    assert!(fs::read_dir(&home)?.next().is_none());
    drop(thread);drop(process);drop(event);
    tmp.disable_cleanup(false);Ok(())
}