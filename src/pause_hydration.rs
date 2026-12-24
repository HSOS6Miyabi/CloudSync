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
    pub fn initial(policy:Policy,state:&Path)->Result<bool> { if policy==Policy::Allow{return Ok(false)} Ok(policy.reject(crate::client::pause_active(&state.join("pause.request"))?)) }
    pub fn refresh(&mut self,state:&Path,provider_active:bool,set_reject:impl FnOnce(bool)->Result<()>)->Result<Observation> {
        let paused=match crate::client::pause_active(&state.join("pause.request")) {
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
    if observation.paused!=*previous { println!("{}",if observation.paused{"SYNC PAUSED"}else{"SYNC RESUMED"}); *previous=observation.paused; }
}
