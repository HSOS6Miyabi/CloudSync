//! One-way observed current-authority fence for a single existing read lease.
//! It grants nothing and cannot infer a remote revocation not yet observed.
use std::sync::{Arc,atomic::{AtomicBool,Ordering}};

#[derive(Clone,Default)]
#[doc(hidden)] pub struct ObservedPreviewAuthority(Arc<AtomicBool>);

impl ObservedPreviewAuthority {
    /// A missing, changed or unobservable authority permanently retires this
    /// lease. Clones (including in-flight request gates) share the same fence.
    /// Only a newly admitted lease may create a new fence.
    #[doc(hidden)] pub fn check(&self, observe: impl FnOnce()->bool)->bool {
        self.check_result(||if observe(){Ok(())}else{Err(())},||()).is_ok()
    }

    /// Preserve the original error of the first failed observation; observed
    /// retirement is then permanent without another provider/filesystem probe.
    pub(crate) fn check_result<E>(&self, observe: impl FnOnce()->Result<(),E>,
                                  retired: impl FnOnce()->E)->Result<(),E> {
        if self.0.load(Ordering::SeqCst) { return Err(retired()); }
        if let Err(error)=observe() {
            self.0.store(true,Ordering::SeqCst);
            return Err(error);
        }
        // Do not admit a success if another observation retired this lease
        // while the current provider observation was in progress.
        if self.0.load(Ordering::SeqCst) { Err(retired()) } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    #[test]
    fn current_observations_preserve_lease() {
        let fence=ObservedPreviewAuthority::default();
        assert!(fence.check(||true));
        assert!(fence.check(||true));
    }
    #[test]
    fn restoring_old_observed_authority_does_not_resurrect() {
        let fence=ObservedPreviewAuthority::default();
        assert!(fence.check(||true));
        assert!(!fence.check(||false));
        assert!(!fence.check(||panic!("retired fence must not re-observe")));
        assert!(ObservedPreviewAuthority::default().check(||true));
    }
    #[test]
    fn preserve_first_failure_but_no_reprobe_after_retirement() {
        let fence=ObservedPreviewAuthority::default();
        assert_eq!(fence.check_result(||Err("owner revoked"),||"retired"),Err("owner revoked"));
        assert_eq!(fence.check_result(||panic!("retired lease reprobed"),||"retired"),Err("retired"));
        assert_eq!(ObservedPreviewAuthority::default().check_result(||Ok(()),||"retired"),Ok(()));
    }
    #[test]
    fn asynchronous_request_gates_share_retirement() {
        let fence=ObservedPreviewAuthority::default();
        let gate=fence.clone();
        assert!(!gate.check(||false));
        assert!(!fence.check(||true));
    }
    #[test]
    fn observed_revocation_during_concurrent_success_denies_success() {
        let fence=ObservedPreviewAuthority::default();
        let gate=fence.clone();
        let (entered_tx,entered_rx)=mpsc::channel();
        let (release_tx,release_rx)=mpsc::channel();
        let task=std::thread::spawn(move||gate.check(||{
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            true
        }));
        entered_rx.recv().unwrap();
        assert!(!fence.check(||false));
        release_tx.send(()).unwrap();
        assert!(!task.join().unwrap());
    }
}
