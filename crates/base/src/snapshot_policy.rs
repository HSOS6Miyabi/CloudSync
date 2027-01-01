//! Bound snapshot creation independently of filesystem event frequency.
//! A pending change remains pending until its commit succeeds.
use anyhow::{ensure,Result};
use std::time::{Duration,Instant};

#[derive(Clone,Copy,Debug)]
pub struct Policy{
    pub quiet:Duration,
    pub max_delay:Duration,
    pub min_interval:Duration,
}
impl Default for Policy{
    fn default()->Self{Self{quiet:Duration::from_secs(30),max_delay:Duration::from_secs(120),min_interval:Duration::from_secs(30)}}
}
impl Policy{
    pub fn validate(&self)->Result<()>{
        ensure!(!self.min_interval.is_zero()&&self.quiet<=self.max_delay&&self.min_interval<=self.max_delay,
            "invalid snapshot intervals");
        Ok(())
    }
}
pub struct Pending{
    policy:Policy,
    first:Option<Instant>,
    latest:Option<Instant>,
    attempt:Option<Instant>,
}
impl Pending{
    pub fn new(policy:Policy)->Result<Self>{
        policy.validate()?;
        Ok(Self{policy,first:None,latest:None,attempt:None})
    }
    pub fn changed(&mut self,now:Instant){
        self.first.get_or_insert(now);self.latest=Some(now);
    }
    pub fn due(&self,now:Instant)->bool{
        let (Some(first),Some(latest))=(self.first,self.latest)else{return false};
        if self.attempt.is_some_and(|t|now.saturating_duration_since(t)<self.policy.min_interval){return false;}
        now.saturating_duration_since(latest)>=self.policy.quiet||
            now.saturating_duration_since(first)>=self.policy.max_delay
    }
    pub fn attempted(&mut self,now:Instant){self.attempt=Some(now);}
    pub fn completed(&mut self){self.first=None;self.latest=None;}
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn idle_and_burst_changes(){
        let t=Instant::now();let at=|s|t+Duration::from_secs(s);
        let mut g=Pending::new(Policy::default()).unwrap();
        assert!(!g.due(at(600)));
        g.changed(at(0));g.changed(at(10));g.changed(at(20));
        assert!(!g.due(at(49)));assert!(g.due(at(50)));
        g.attempted(at(50));g.completed();
        assert!(!g.due(at(300)));
        g.changed(at(51));assert!(!g.due(at(79)));assert!(g.due(at(81)));
    }
    #[test]
    fn continuous_changes_have_a_deadline_and_failures_are_retried(){
        let t=Instant::now();let at=|s|t+Duration::from_secs(s);
        let mut g=Pending::new(Policy::default()).unwrap();
        for sec in (0..120).step_by(5){g.changed(at(sec));assert!(!g.due(at(sec)));}
        g.changed(at(120));assert!(g.due(at(120)));
        g.attempted(at(120));assert!(!g.due(at(149)));assert!(g.due(at(150)));
        g.attempted(at(150));g.completed();assert!(!g.due(at(600)));
    }
}
