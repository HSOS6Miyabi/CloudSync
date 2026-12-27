use anyhow::{ensure,Result};
use std::sync::{Mutex,atomic::{AtomicUsize,AtomicBool,Ordering}};
pub const DEFAULT_PARALLELISM:usize=8;
pub const MAX_PARALLELISM:usize=32;

// Use a fixed number of workers and stop scheduling when one operation fails
// or cooperative interruption is requested. All in-flight workers finish and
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
    std::thread::scope(|s|{
        for _ in 0..workers.min(count){
            let next=&next;let failed=&failed;let interrupted=&interrupted;let error=&error;let stop=&stop;let job=&job;
            s.spawn(move||{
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
        }
    });
    match error.into_inner().unwrap(){Some(e)=>Err(e),None=>Ok(!interrupted.load(Ordering::Acquire))}
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn concurrency_is_bounded_and_jobs_are_unique(){
        let active=AtomicUsize::new(0);let peak=AtomicUsize::new(0);
        let counts:Vec<_>=(0..64).map(|_|AtomicUsize::new(0)).collect();
        parallel(counts.len(),4,|i|{
            counts[i].fetch_add(1,Ordering::Relaxed);
            let n=active.fetch_add(1,Ordering::AcqRel)+1;peak.fetch_max(n,Ordering::AcqRel);
            std::thread::sleep(std::time::Duration::from_millis(2));active.fetch_sub(1,Ordering::AcqRel);Ok(())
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
            std::thread::sleep(std::time::Duration::from_millis(2));
            Ok(())
        }).unwrap();
        assert!(!finished);
        let total_ran=ran.load(Ordering::Acquire);
        assert!(total_ran>=4&&total_ran<64,"expected bounded early stop, ran {total_ran}");
    }
}
