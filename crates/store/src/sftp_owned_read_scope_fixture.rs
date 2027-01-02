//! Test-only body for a later independently qualified standard OpenSSH
//! loopback fixture. No server launch, connection setup, external target or
//! production callback. The hosted owner supplies its exact authenticated
//! NativeSftp session and proven physical fixture root. No arbitrary command.
use super::*;
use std::{cell::{Cell, RefCell}, fs, rc::Rc};
const FILE:&str="read-scope-owned.bin";
const NEIGHBOR:&str="neighbor-owned.bin";
const PRIOR:&[u8]=b"owned-standard-sftp-read-scope-original";
const NEIGHBOR_BYTES:&[u8]=b"owned-standard-sftp-neighbor";
thread_local!{
    static HOOK:RefCell<Option<Box<dyn FnOnce(&str)->Result<()>>>>=RefCell::new(None);
}
pub(super) fn before_named_scope(path:&str)->Result<()>{
    let hook=HOOK.with(|h|h.borrow_mut().take());
    if let Some(hook)=hook{hook(path)?;}
    Ok(())
}
struct Reset;
impl Drop for Reset{fn drop(&mut self){HOOK.with(|h|{h.borrow_mut().take();});}}
#[derive(Debug,PartialEq,Eq)]
enum StandardReadScopeResult{RefusedExtentDrift,FixtureDriftUnavailable}
/// The driver must already prove: exact literal loopback OpenSSH server and
/// owned process; synthetic host key and credentials; native session uses
/// the given visible root; independent physical pairing of that root to the
/// unique private local fixture directory. This helper cannot connect/start
/// a server and is intentionally not yet attached to a test selector.
/// It only changes one owned sentinel by a single appended byte; no deletion,
/// rename, replacement, remote command, or test of another object's path.
#[allow(dead_code)]
fn run_qualified_standard_read_scope_negative(
    native:&NativeSftp, physical:&Path, visible_root:&str, fixture_nonce:&str
)->Result<StandardReadScopeResult>{
    ensure!(std::env::var("CLOUDSYNC_OWNED_SFTP_READ_SCOPE_GO").as_deref()==Ok("OWNED_STANDARD_SFTP_READ_SCOPE_NEGATIVE"),"separate owned fixture GO required");
    ensure!(fixture_nonce.len()==32&&fixture_nonce.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()),"fixture nonce differs");
    let temp=std::env::temp_dir().canonicalize()?;
    let expected_root=temp.join(format!("cs-owned-sftp-read-scope-{fixture_nonce}")).join("server-root");
    ensure!(physical==expected_root&&physical.canonicalize()?==physical,"exact owned physical scope differs");
    let _root=cloudsync_formats::large_file_chunk_local::RootLease::open(physical)?;
    ensure!(native.root==root_path(visible_root)?,"qualified visible root differs");
    let mut names=fs::read_dir(physical)?.map(|e|Ok(e?.file_name())).collect::<Result<Vec<_>>>()?;
    names.sort();
    let mut expected_names=vec![std::ffi::OsString::from(FILE),std::ffi::OsString::from(NEIGHBOR)];expected_names.sort();
    ensure!(names==expected_names,"owned fixture census differs");
    let local=physical.join(FILE);let neighbor=physical.join(NEIGHBOR);
    let local_meta=cloudsync_base::managed_local_security::ordinary(&local,false)?;
    let neighbor_meta=cloudsync_base::managed_local_security::ordinary(&neighbor,false)?;
    ensure!(local_meta.len()==PRIOR.len() as u64&&neighbor_meta.len()==NEIGHBOR_BYTES.len() as u64,"owned fixture extent differs");
    ensure!(fs::read(&local)?==PRIOR&&fs::read(&neighbor)?==NEIGHBOR_BYTES,"owned fixture content differs");
    let identity=cloudsync_base::managed_local_security::identity(&local,false)?;
    let neighbor_id=cloudsync_base::managed_local_security::identity(&neighbor,false)?;
    let exact=Exact{size:PRIOR.len() as u64,blake3:blake3::hash(PRIOR).to_hex().to_string()};
    // Positive initial read binds this synthetic exact body before the
    // separate negative case. One natural local action, only after the
    // verified standard SFTP body/EOF and before current named recheck.
    ensure!(wait(&native.rt,native.matches_path(FILE,&exact))?,"initial owned standard read unqualified");
    let visited=Rc::new(Cell::new(false));let changed=Rc::new(Cell::new(false));
    let v=visited.clone();let c=changed.clone();let source=local.clone();let old_id=identity.clone();
    HOOK.with(|h|->Result<()>{
        ensure!(h.borrow().is_none(),"prior fixture hook remains");
        *h.borrow_mut()=Some(Box::new(move|path|{
            ensure!(path==FILE&&!v.replace(true),"wrong or repeated owned fixture hook");
            ensure!(cloudsync_base::managed_local_security::identity(&source,false)?==old_id&&fs::read(&source)?==PRIOR,"owned fixture source changed before injection");
            let mut f=match fs::OpenOptions::new().append(true).open(&source){
                Ok(file)=>file,Err(e) if e.kind()==std::io::ErrorKind::PermissionDenied||e.raw_os_error()==Some(32)=>return Ok(()),Err(e)=>return Err(e.into())
            };
            ensure!(cloudsync_base::model::ordinary_handle_identity(&f,false)?==old_id,"held owned fixture source changed");
            f.write_all(b"!")?;f.sync_all()?;drop(f);
            let mut want=PRIOR.to_vec();want.push(b'!');
            ensure!(cloudsync_base::managed_local_security::identity(&source,false)?==old_id&&fs::read(&source)?==want,"owned fixture append was not exact");
            c.set(true);Ok(())
        }));Ok(())
    })?;
    let _reset=Reset;
    // Drive directly on the owner test thread so the test-only hook cannot
    // leak into or depend on a different runtime worker's thread-local state.
    ensure!(tokio::runtime::Handle::try_current().is_err(),"fixture requires synchronous owner thread");
    let result=native.rt.block_on(native.matches_path(FILE,&exact));
    ensure!(visited.get(),"owned standard body/EOF did not reach named observation");
    ensure!(cloudsync_base::managed_local_security::identity(&neighbor,false)?==neighbor_id&&fs::read(&neighbor)?==NEIGHBOR_BYTES,"owned neighbor changed");
    ensure!(cloudsync_base::managed_local_security::identity(&local,false)?==identity,"owned file identity changed");
    _root.verify()?;
    if !changed.get(){
        ensure!(fs::read(&local)?==PRIOR,"unqualified drift changed bytes");
        return Ok(StandardReadScopeResult::FixtureDriftUnavailable)
    }
    let mut want=PRIOR.to_vec();want.push(b'!');
    ensure!(fs::read(&local)?==want,"owned source retained extent differs");
    ensure!(matches!(result,Ok(false)),"named extent drift not explicitly refused");
    Ok(StandardReadScopeResult::RefusedExtentDrift)
}