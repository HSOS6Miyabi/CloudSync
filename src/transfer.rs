use anyhow::{ensure,Result};
use std::sync::{Mutex,atomic::{AtomicUsize,AtomicBool,Ordering}};
pub const DEFAULT_PARALLELISM:usize=8;
pub const MAX_PARALLELISM:usize=32;

// Use a fixed number of workers and stop scheduling when one operation fails.
// All workers finish before the caller can publish the reconstructed file.
pub fn parallel(count:usize,workers:usize,job:impl Fn(usize)->Result<()>+Sync)->Result<()>{
    ensure!((1..=MAX_PARALLELISM).contains(&workers),"invalid transfer parallelism");
    if count==0{return Ok(());}
    if workers==1||count==1{for i in 0..count{job(i)?;}return Ok(());}
    let next=AtomicUsize::new(0);let failed=AtomicBool::new(false);let error=Mutex::new(None);
    std::thread::scope(|s|{
        for _ in 0..workers.min(count){
            let next=&next;let failed=&failed;let error=&error;let job=&job;
            s.spawn(move||{
                while !failed.load(Ordering::Acquire){
                    let i=next.fetch_add(1,Ordering::Relaxed);if i>=count{break;}
                    if let Err(e)=job(i){
                        failed.store(true,Ordering::Release);
                        let mut slot=error.lock().unwrap();if slot.is_none(){*slot=Some(e);}break;
                    }
                }
            });
        }
    });
    match error.into_inner().unwrap(){Some(e)=>Err(e),None=>Ok(())}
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
}
