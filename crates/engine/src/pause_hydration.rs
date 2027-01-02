//! Ordinary pause hydration preference, fixed for this connection.
//! No permission grants, no callback filesystem access, and no resume wait.
use anyhow::Result;
use std::path::Path;

#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,clap::ValueEnum)]
pub enum Policy { #[default] Allow, Reject }
impl Policy {
    pub fn reject(self,paused:bool)->bool { self==Self::Reject&&paused }
    fn as_str(self)->&'static str { match self { Self::Allow=>"allow",Self::Reject=>"reject" } }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Observation { pub paused:bool,pub reject_new_fetch:bool }
pub struct Controller { policy:Policy,last:Option<Observation> }
impl Controller {
    pub fn new(policy:Policy)->Self { Self{policy,last:None} }
    pub fn initial(policy:Policy,state:&Path)->Result<bool> { if policy==Policy::Allow{return Ok(false)} Ok(policy.reject(pause_active(&state.join("pause.request"))?)) }
    pub fn refresh(&mut self,state:&Path,provider_active:bool,set_reject:impl FnOnce(bool)->Result<()>)->Result<Observation> {
        let paused=match pause_active(&state.join("pause.request")) {
            Ok(active)=>active,
            Err(error)=>{if provider_active {set_reject(true)?;}return Err(error);}
        };
        let observation=Observation{paused,reject_new_fetch:self.policy.reject(paused)};
        if provider_active {
            // Install the current gate *before* emitting either policy or pause ACK.
            set_reject(observation.reject_new_fetch)?;
            if self.last!=Some(observation) {
                println!("SYNC HYDRATION POLICY {}",serde_json::json!({"policy":self.policy.as_str(),"paused":paused,"reject_new_fetch":observation.reject_new_fetch}));
            }
            self.last=Some(observation);
        } else { self.last=None; }
        Ok(observation)
    }
}
pub fn announce(observation:Observation,previous:&mut bool) {
    if observation.paused!=*previous { cloudsync_base::sync_protocol::emit_sync_paused(observation.paused); *previous=observation.paused; }
}

#[doc(hidden)] pub fn unix_seconds()->u64{std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()}
#[doc(hidden)] pub fn pause_value_active_at(value:&str,now:u64)->bool{
    // Empty or invalid contents are a pause request, making a concurrent write safe.
    let until=value.trim().parse::<u64>().unwrap_or(0);
    until==0||until>now
}
pub fn pause_active(path:&Path)->Result<bool>{
    let value=match std::fs::read_to_string(path){Ok(v)=>v,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(false),Err(e)=>return Err(e.into())};
    // Observing expiration is read-only. Unlinking by name could erase a new
    // pause request written after this read. Explicit Resume owns removal.
    Ok(pause_value_active_at(&value,unix_seconds()))
}

#[cfg(test)]
mod owned_controller_regression {
    use super::*;
    use std::{cell::RefCell,fs};

    #[test]
    fn pause_hydration_reopen_marker_and_independent_callback_gate() -> Result<()> {
        let owned=tempfile::tempdir()?;
        let marker=owned.path().join("pause.request");
        let sibling=owned.path().join("ordinary.bin");
        fs::write(&sibling,b"ordinary fixture bytes")?;
        fs::write(&marker,b"0\n")?;
        let calls=RefCell::new(Vec::new());
        let mut allow=Controller::new(Policy::Allow);
        assert!(!Controller::initial(Policy::Allow,owned.path())?);
        let a=allow.refresh(owned.path(),true,|reject|{calls.borrow_mut().push(reject);Ok(())})?;
        assert_eq!(a,Observation{paused:true,reject_new_fetch:false});
        // Same pause marker, independent fixed policy; this is a recreated
        // connection controller, not a claim about OS process exit.
        drop(allow);
        assert!(Controller::initial(Policy::Reject,owned.path())?);
        let mut reject=Controller::new(Policy::Reject);
        let b=reject.refresh(owned.path(),true,|v|{calls.borrow_mut().push(v);Ok(())})?;
        assert_eq!(b,Observation{paused:true,reject_new_fetch:true});
        assert_eq!(*calls.borrow(),vec![false,true]);
        assert_eq!(fs::read(&marker)?,b"0\n");
        drop(reject);
        let mut reopened=Controller::new(Policy::Reject);
        assert!(Controller::initial(Policy::Reject,owned.path())?);
        assert!(reopened.refresh(owned.path(),false,|_|panic!("inactive provider setter"))?.paused);
        // Expired observation preserves marker, does not delete a later pause.
        fs::write(&marker,b"1\n")?;
        let x=reopened.refresh(owned.path(),true,|v|{calls.borrow_mut().push(v);Ok(())})?;
        assert_eq!(x,Observation{paused:false,reject_new_fetch:false});
        assert_eq!(fs::read(&marker)?,b"1\n");
        fs::write(&marker,b"0\n")?;
        assert!(Controller::initial(Policy::Reject,owned.path())?);
        assert!(reopened.refresh(owned.path(),true,|v|{calls.borrow_mut().push(v);Ok(())})?.reject_new_fetch);
        fs::remove_file(&marker)?; // Only this fixture's explicit Resume.
        assert_eq!(reopened.refresh(owned.path(),true,|v|{calls.borrow_mut().push(v);Ok(())})?,
            Observation{paused:false,reject_new_fetch:false});
        assert_eq!(*calls.borrow(),vec![false,true,false,true,false]);
        assert_eq!(fs::read(&sibling)?,b"ordinary fixture bytes");
        Ok(())
    }

    #[test]
    fn pause_hydration_read_or_setter_failure_never_returns_ack_observation() -> Result<()> {
        let owned=tempfile::tempdir()?;
        let marker=owned.path().join("pause.request");
        fs::write(&marker,[0xff,0x00])?;
        for policy in [Policy::Allow,Policy::Reject] {
            let calls=RefCell::new(Vec::new());
            let mut c=Controller::new(policy);
            assert!(c.refresh(owned.path(),true,|v|{calls.borrow_mut().push(v);Ok(())}).is_err());
            assert_eq!(*calls.borrow(),vec![true]); // gate closed before read error returns
            assert!(c.last.is_none()); // no successful observation published
            assert_eq!(fs::read(&marker)?,[0xff,0x00]);
            assert!(c.refresh(owned.path(),false,|_|panic!("inactive provider setter")).is_err());
        }
        assert!(Controller::initial(Policy::Reject,owned.path()).is_err());
        // Allow startup intentionally ignores the pause marker for admission;
        // next watch refresh still rejects on unreadable state, as above.
        assert!(!Controller::initial(Policy::Allow,owned.path())?);
        fs::write(&marker,b"0\n")?;
        let mut c=Controller::new(Policy::Reject);
        assert!(c.refresh(owned.path(),true,|v|{assert!(v);anyhow::bail!("synthetic setter failure")}).is_err());
        assert!(c.last.is_none());
        assert_eq!(c.refresh(owned.path(),true,|v|{assert!(v);Ok(())})?,
            Observation{paused:true,reject_new_fetch:true});
        assert_eq!(c.last,Some(Observation{paused:true,reject_new_fetch:true}));
        assert_eq!(fs::read(&marker)?,b"0\n");
        Ok(())
    }
}