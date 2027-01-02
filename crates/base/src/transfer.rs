use anyhow::{ensure,Result};
use std::sync::{Mutex,atomic::{AtomicUsize,AtomicBool,Ordering}};
#[doc(hidden)] pub mod explorer;
#[doc(hidden)] pub mod dispatch;
mod file_progress;
#[doc(hidden)] pub use file_progress::FileProgress;
mod file_window;
mod exact_body;
#[doc(hidden)] pub use exact_body::{exact_body_chunks,ExactBodyMessages};
mod raw_headers;
#[doc(hidden)] pub use raw_headers::{raw_content_range_matches,raw_identity_encoding,single_header_text};
mod ranges;
mod received;
#[doc(hidden)] pub use received::{bounded_chunk,native_http_read,native_terminal_response,range_part};
#[doc(hidden)] pub use ranges::{ordered_async_ranges,try_http_ranges};
#[cfg(windows)]
#[doc(hidden)] pub use ranges::ordered_parts;
mod limits;
#[doc(hidden)] pub mod backoff;

fn effective_files(requested: usize) -> usize {
    configured_limits().map_or(requested, |v| requested.min(v.files))
}

#[doc(hidden)] pub use limits::configured_limits;
pub use limits::{configure,limits,threads_for,Capabilities,Limits,Method};
pub use file_window::{check_file_parallelism, DEFAULT_FILE_PARALLELISM, MAX_FILE_PARALLELISM};
#[doc(hidden)] pub use file_window::{FileBatches,FileWindow};

pub const DEFAULT_PARALLELISM:usize=8;
pub const MAX_PARALLELISM:usize=32;

// Qualify a complete upload plan before starting workers or progress. The
// native server returns increasing indices; that common path allocates nothing.
// Other valid orders remain accepted, but a duplicate cannot send a chunk twice.
#[doc(hidden)] pub fn validate_missing_plan(count:usize,missing:&[usize])->Result<()>{
    ensure!(missing.len()<=count&&missing.iter().all(|&i|i<count),"invalid missing chunk plan");
    if missing.windows(2).all(|p|p[0]<p[1]){return Ok(())}
    let mut seen=std::collections::HashSet::new();
    seen.try_reserve(missing.len())?;
    ensure!(missing.iter().all(|&i|seen.insert(i)),"duplicate missing chunk index");
    Ok(())
}

// Use bounded cooperative tasks and stop scheduling when one operation fails
// or cooperative interruption is requested. All in-flight tasks finish and
// join before the caller can publish or abort the reconstructed file.
pub fn parallel(count:usize,workers:usize,job:impl Fn(usize)->Result<()>+Sync)->Result<()>{
    let _=parallel_until(count,workers,||false,job)?;
    Ok(())
}

pub fn parallel_until(count:usize,workers:usize,stop:impl Fn()->bool+Sync,job:impl Fn(usize)->Result<()>+Sync)->Result<bool>{
    ensure!((1..=MAX_PARALLELISM).contains(&workers),"invalid transfer parallelism");
    if count==0{return Ok(true);}
    if workers==1||count==1{
        for i in 0..count{
            if stop(){return Ok(false);}
            job(i)?;
        }
        return Ok(true);
    }
    let next=AtomicUsize::new(0);let failed=AtomicBool::new(false);let interrupted=AtomicBool::new(false);let error=Mutex::new(None);
    cloudsync_transfer_io::batch((0..workers.min(count)).collect(), |_| {
        while !failed.load(Ordering::Acquire)&&!interrupted.load(Ordering::Acquire){
            if stop(){interrupted.store(true,Ordering::Release);break;}
            let i=next.fetch_add(1,Ordering::Relaxed);if i>=count{break;}
            if stop(){interrupted.store(true,Ordering::Release);break;}
            if let Err(e)=job(i){
                failed.store(true,Ordering::Release);
                let mut slot=error.lock().unwrap();if slot.is_none(){*slot=Some(e);}break;
            }
        }
    });
    match error.into_inner().unwrap(){
        Some(e)=>{backoff::observe(&e,backoff::Axis::Parts);Err(e)}
        None=>Ok(!interrupted.load(Ordering::Acquire))
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn native_missing_plan_is_qualified_before_any_parallel_job(){
        for (count,missing) in [(0,&[][..]),(3,&[][..]),(3,&[0,1,2][..]),(3,&[2,0,1][..]),(4,&[1,3][..])]{
            let sent=std::sync::atomic::AtomicUsize::new(0);
            validate_missing_plan(count,missing).unwrap();
            parallel(missing.len(),2,|_|{sent.fetch_add(1,Ordering::Relaxed);Ok(())}).unwrap();
            assert_eq!(sent.load(Ordering::Relaxed),missing.len());
        }
        for (count,missing) in [(0,&[0][..]),(3,&[2,0,2][..]),(3,&[0,0][..]),(2,&[0,1,0][..]),(3,&[0,3][..]),(3,&[1,usize::MAX][..])]{
            let sent=std::sync::atomic::AtomicUsize::new(0);
            let result=validate_missing_plan(count,missing).and_then(|_|parallel(missing.len(),2,|_|{sent.fetch_add(1,Ordering::Relaxed);Ok(())}));
            assert!(result.is_err());assert_eq!(sent.load(Ordering::Relaxed),0);
        }
    }
    #[test]
    fn concurrency_is_bounded_and_jobs_are_unique(){
        let active=AtomicUsize::new(0);let peak=AtomicUsize::new(0);
        let counts:Vec<_>=(0..64).map(|_|AtomicUsize::new(0)).collect();
        parallel(counts.len(),4,|i|{
            counts[i].fetch_add(1,Ordering::Relaxed);
            let n=active.fetch_add(1,Ordering::AcqRel)+1;peak.fetch_max(n,Ordering::AcqRel);
            cloudsync_transfer_io::sleep(std::time::Duration::from_millis(2));active.fetch_sub(1,Ordering::AcqRel);Ok(())
        }).unwrap();
        assert!(peak.load(Ordering::Relaxed)>1&&peak.load(Ordering::Relaxed)<=4);
        assert!(counts.iter().all(|x|x.load(Ordering::Relaxed)==1));
        assert!(parallel(16,2,|i|{ensure!(i!=0,"test failure");Ok(())}).is_err());
    }
    #[test]
    fn cooperative_stop_joins_in_flight_workers_without_scheduling_remaining(){
        let stop=AtomicBool::new(false);
        let ran=AtomicUsize::new(0);
        let finished=parallel_until(64,4,||stop.load(Ordering::Acquire),|_|{
            let count=ran.fetch_add(1,Ordering::AcqRel)+1;
            if count>=4{stop.store(true,Ordering::Release);}
            cloudsync_transfer_io::sleep(std::time::Duration::from_millis(2));
            Ok(())
        }).unwrap();
        assert!(!finished);
        let total_ran=ran.load(Ordering::Acquire);
        assert!(total_ran>=4&&total_ran<64,"expected bounded early stop, ran {total_ran}");
    }
}
