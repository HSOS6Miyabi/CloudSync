//! Exact locally observed WPS baseline mapping used across one media fetch.
//! This is not a vendor-side version lease or a shared preview grant.
#[derive(Debug,Clone,PartialEq,Eq)]
pub(crate) struct WpsMapping {
    pub(crate) group_id:i64,
    pub(crate) file_id:i64,
    pub(crate) fver:i64,
    pub(crate) remote_size:u64,
    pub(crate) remote_mtime:i64,
    pub(crate) fsha:String,
    pub(crate) baseline_hash:String,
    pub(crate) baseline_size:u64,
    pub(crate) baseline_file_key:String,
    pub(crate) baseline_mtime:u64,
}

pub(super) fn same_file_key(expected:&str,observed:&str)->bool {
    !expected.is_empty()&&expected==observed
}

fn sha1_shape(value:&str)->bool{
    value.len()==40&&value.bytes().all(|b|b.is_ascii_hexdigit())
}
fn observable_revision(mapping:&WpsMapping)->bool{
    mapping.group_id>0&&mapping.file_id>0&&mapping.fver>0&&mapping.remote_mtime>0&&mapping.remote_size>0&&sha1_shape(&mapping.fsha)
}
fn remote_revision_matches(mapping:&WpsMapping,observed:&wps365_sdk::WpsFile)->bool{
    observable_revision(mapping)&&observed.id==mapping.file_id&&observed.groupid==mapping.group_id&&
    observed.ftype=="file"&&!observed.deleted&&observed.fver==mapping.fver&&observed.mtime==mapping.remote_mtime&&
    u64::try_from(observed.fsize).ok()==Some(mapping.remote_size)&&
    sha1_shape(&observed.fsha)&&observed.fsha.eq_ignore_ascii_case(&mapping.fsha)
}
/// Vendor thumbnail URLs are file-ID keyed, not proven version-bound. Never
/// accept a known different/deleted remote revision before or after one fetch.
/// This is a sampled metadata fence, not proof of the vendor's image cache or
/// an atomic remote version lease.
pub(super) fn observed_vendor_thumbnail<T>(
    mapping:&WpsMapping,mut observe:impl FnMut()->anyhow::Result<wps365_sdk::WpsFile>,
    fetch:impl FnOnce()->anyhow::Result<T>,
)->anyhow::Result<Option<T>> {
    if !observable_revision(mapping)||!remote_revision_matches(mapping,&observe()?){return Ok(None)}
    let image=fetch()?;
    if !remote_revision_matches(mapping,&observe()?){return Ok(None)}
    Ok(Some(image))
}

use std::sync::{Arc,atomic::{AtomicBool,Ordering}};
use tokio::sync::{Semaphore,OwnedSemaphorePermit};
/// Keep the same small concurrency ceiling as the ordinary local preview
/// worker budget; this is an admission bound, not a measured throughput optimum.
pub(super) const VENDOR_THUMBNAIL_WORKERS:usize=2;
/// The native thumbnail caller has a 4s receive timeout. Stop awaiting the
/// vendor branch before that boundary; the prior local fallback remains available.
pub(super) const VENDOR_THUMBNAIL_RESPONSE_BUDGET:std::time::Duration=std::time::Duration::from_secs(3);
pub(super) struct VendorWait{cancelled:Arc<AtomicBool>}
impl Drop for VendorWait{
    fn drop(&mut self){self.cancelled.store(true,Ordering::Release);}
}
pub(super) struct VendorJob{
    _permit:OwnedSemaphorePermit,cancelled:Arc<AtomicBool>,
}
impl VendorJob{
    // Admission of one step, immediately before starting it. A step admitted
    // just before cancellation may still complete; no later step is admitted.
    pub(super) fn admit(&self)->anyhow::Result<()>{
        anyhow::ensure!(!self.cancelled.load(Ordering::Acquire),"vendor thumbnail request cancelled");Ok(())
    }
}
pub(super) fn try_vendor_job(pool:&Arc<Semaphore>)->Option<(VendorWait,VendorJob)>{
    let permit=pool.clone().try_acquire_owned().ok()?;
    let cancelled=Arc::new(AtomicBool::new(false));
    Some((VendorWait{cancelled:cancelled.clone()},VendorJob{_permit:permit,cancelled}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn mapping()->WpsMapping{
        WpsMapping{group_id:7,file_id:8,fver:2,remote_size:200,remote_mtime:123,
            fsha:"synthetic-sha".into(),baseline_hash:"hash".into(),
            baseline_size:123,baseline_file_key:"file-a".into(),baseline_mtime:1}
    }
    #[test]
    fn same_id_replaced_baseline_is_not_the_same_fetch_mapping(){
        let before=mapping();
        for mode in 0..10{
            let mut changed=before.clone();
            match mode{
                0=>changed.group_id+=1,1=>changed.file_id+=1,2=>changed.fver+=1,
                3=>changed.remote_size+=1,4=>changed.fsha.push('x'),5=>changed.baseline_hash.push('x'),
                6=>changed.baseline_size+=1,7=>changed.baseline_file_key.push('x'),
                8=>changed.baseline_mtime+=1,_=>changed.remote_mtime+=1,
            }
            assert_ne!(before,changed,"changed mapping field {mode}");
        }
        assert_eq!(before,mapping());
    }
    #[test]
    fn unknown_or_replaced_local_physical_identity_is_not_current(){
        assert!(same_file_key("fixture-a","fixture-a"));
        assert!(!same_file_key("fixture-a","fixture-b"));
        assert!(!same_file_key("",""));
        assert!(!same_file_key("fixture-a",""));
    }
    #[test]
    fn vendor_thumbnail_remote_revision_fence_refuses_old_or_deleted_generation()->anyhow::Result<()>{
        use std::cell::RefCell;
        let mut expected=mapping();expected.fsha="a".repeat(40);
        let current=wps365_sdk::WpsFile{id:expected.file_id,groupid:expected.group_id,
            fver:expected.fver,fsize:expected.remote_size as i64,mtime:expected.remote_mtime,fsha:expected.fsha.clone(),
            ftype:"file".into(),..Default::default()};
        let run=|first:wps365_sdk::WpsFile,last:wps365_sdk::WpsFile,m:&WpsMapping|{
            let order=RefCell::new(Vec::new());let mut census=vec![first,last].into_iter();
            let result=observed_vendor_thumbnail(m,||{order.borrow_mut().push("metadata");Ok(census.next().unwrap())},
                ||{order.borrow_mut().push("thumbnail");Ok(123)})?;
            Ok::<_,anyhow::Error>((result,order.into_inner()))
        };
        assert_eq!(run(current.clone(),current.clone(),&expected)?,
            (Some(123),vec!["metadata","thumbnail","metadata"]));
        for mode in 0..9{
            let mut changed=current.clone();
            match mode{0=>changed.id+=1,1=>changed.groupid+=1,2=>changed.fver+=1,
                3=>changed.fsize+=1,4=>changed.fsha="b".repeat(40),5=>changed.deleted=true,
                6=>changed.ftype="delfile".into(),7=>changed.mtime+=1,_=>changed.mtime=0}
            assert_eq!(run(changed.clone(),current.clone(),&expected)?,
                (None,vec!["metadata"]));
            assert_eq!(run(current.clone(),changed,&expected)?,
                (None,vec!["metadata","thumbnail","metadata"]));
        }
        let mut unqualified=expected.clone();unqualified.fver=0;
        assert_eq!(run(current.clone(),current.clone(),&unqualified)?,(None,vec![]));
        let mut missing_time=expected.clone();missing_time.remote_mtime=0;
        assert_eq!(run(current.clone(),current.clone(),&missing_time)?,(None,vec![]));
        let mut calls=0;
        let outcome=observed_vendor_thumbnail(&expected,||{calls+=1;anyhow::bail!("metadata unavailable")},
            ||->anyhow::Result<i32>{panic!("unqualified fetch")});
        assert!(outcome.is_err()&&calls==1);
        let calls=RefCell::new(Vec::new());
        let outcome=observed_vendor_thumbnail(&expected,||{calls.borrow_mut().push("metadata");Ok(current.clone())},
            ||->anyhow::Result<i32>{calls.borrow_mut().push("thumbnail");anyhow::bail!("thumbnail unavailable")});
        assert!(outcome.is_err());assert_eq!(calls.into_inner(),vec!["metadata","thumbnail"]);
        let calls=RefCell::new(Vec::new());let mut observations=0;
        let outcome=observed_vendor_thumbnail(&expected,||{
            calls.borrow_mut().push("metadata");observations+=1;
            if observations==2{anyhow::bail!("post-fetch metadata unavailable")}
            Ok(current.clone())
        },||{calls.borrow_mut().push("thumbnail");Ok(123)});
        assert!(outcome.is_err());
        assert_eq!(calls.into_inner(),vec!["metadata","thumbnail","metadata"]);
        Ok(())
    }
    #[tokio::test]
    async fn vendor_thumbnail_budget_cancellation_retains_permit_and_denies_next_step()->anyhow::Result<()>{
        use anyhow::Context;
        let pool=Arc::new(Semaphore::new(VENDOR_THUMBNAIL_WORKERS));
        let (wait,job)=try_vendor_job(&pool).context("first admission")?;
        let (_wait2,job2)=try_vendor_job(&pool).context("second admission")?;
        assert!(try_vendor_job(&pool).is_none());
        let (started_tx,started)=tokio::sync::oneshot::channel();
        let (release_tx,release)=std::sync::mpsc::channel();
        let worker=tokio::task::spawn_blocking(move||->anyhow::Result<()>{
            job.admit()?;started_tx.send(()).map_err(|_|anyhow::anyhow!("test receiver gone"))?;
            release.recv_timeout(std::time::Duration::from_secs(5))?;
            assert!(job.admit().is_err(),"cancelled request admitted a later step");
            Ok(())
        });
        tokio::time::timeout(std::time::Duration::from_secs(5),started).await??;
        drop(wait); // same Drop path for HTTP cancellation and response timeout
        assert!(try_vendor_job(&pool).is_none(),"running cancelled worker released its permit");
        release_tx.send(())?;
        tokio::time::timeout(std::time::Duration::from_secs(5),worker).await???;
        let (_wait3,job3)=try_vendor_job(&pool).context("natural completion did not release permit")?;
        job3.admit()?;assert!(try_vendor_job(&pool).is_none());
        drop(job2);drop(job3);
        assert_eq!(pool.available_permits(),VENDOR_THUMBNAIL_WORKERS);
        Ok(())
    }
}
