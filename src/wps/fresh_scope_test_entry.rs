//! Current real-provider admission remains unavailable. This explicit test
//! seam can only construct an owned retained-loopback fixture client.
#[derive(Debug,PartialEq,Eq)]
pub enum FreshScopeCapability{UnsupportedRealProvider}
pub fn current_real_provider_capability()->FreshScopeCapability{FreshScopeCapability::UnsupportedRealProvider}
#[cfg(feature="owned-wps-loopback-fixture")]
#[doc(hidden)]
pub struct OwnedFreshScopeTestEntry{
    client:super::WpsClient,group:i64,parent:i64,name:String,binding:String,attempted:bool,
}
#[cfg(feature="owned-wps-loopback-fixture")]
impl OwnedFreshScopeTestEntry{
    pub fn from_owned_listener(listener:&std::net::TcpListener,group:i64,parent:i64,binding:String)->anyhow::Result<Self>{
        anyhow::ensure!(group>0&&parent>0&&binding.len()==64&&binding.bytes().all(|x|x.is_ascii_hexdigit()),"WPS fixture scope unavailable");
        let mut nonce=[0u8;16];getrandom::fill(&mut nonce).map_err(|_|anyhow::anyhow!("WPS fixture random name unavailable"))?;
        let name=format!("CloudSync-Test-{}",nonce.iter().map(|b|format!("{b:02x}")).collect::<String>());
        let client=super::WpsClient::from_owned_loopback_fixture(listener)?;
        Ok(Self{client,group,parent,name,binding,attempted:false})
    }
    pub fn name(&self)->&str{&self.name}
    pub fn binding(&self)->&str{&self.binding}
    pub fn parent_metadata(&self)->anyhow::Result<serde_json::Value>{self.client.owned_fresh_scope_metadata_raw(self.parent)}
    pub fn parent_listing(&self)->anyhow::Result<serde_json::Value>{self.client.owned_fresh_scope_listing_raw(self.group,self.parent)}
    pub fn exact_metadata(&self,id:i64)->anyhow::Result<serde_json::Value>{self.client.owned_fresh_scope_metadata_raw(id)}
    pub fn exact_children(&self,id:i64)->anyhow::Result<serde_json::Value>{self.client.owned_fresh_scope_listing_raw(self.group,id)}
    // The synthetic durable disposition owner calls after exact durable arm;
    // this object's one-attempt fence is not restart authority by itself.
    pub fn submit_once_after_durable_arm(&mut self)->anyhow::Result<serde_json::Value>{
        anyhow::ensure!(!self.attempted,"WPS fixture scope already attempted");
        self.attempted=true;
        self.client.owned_fresh_scope_create_raw_once(self.group,self.parent,&self.name)
    }
}
