//! Immutable processor family, independent of the underlying transport.
//! No serde default: a missing family is unknown authority, not CloudSync.
//! A fresh setup must explicitly choose CloudSync (the UI default) or Restic.
use serde::{Deserialize,Serialize};
#[derive(Clone,Copy,Debug,PartialEq,Eq,Hash,Serialize,Deserialize,clap::ValueEnum)]
pub enum ProcessorFamily{
    #[serde(rename="cloudsync")]
    #[value(name="cloudsync")]
    CloudSync,
    #[serde(rename="restic")]
    #[value(name="restic")]
    Restic,
}
impl ProcessorFamily{
    /// UI/setup default for an explicit new operation only; never deserialize or infer.
    pub const fn fresh_default()->Self{Self::CloudSync}
    pub const fn as_str(self)->&'static str{
        match self{Self::CloudSync=>"cloudsync",Self::Restic=>"restic"}
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn exact_family_wire_and_no_aliases(){
        assert_eq!(ProcessorFamily::fresh_default(),ProcessorFamily::CloudSync);
        for (value,family) in [("cloudsync",ProcessorFamily::CloudSync),("restic",ProcessorFamily::Restic)]{
            assert_eq!(serde_json::from_value::<ProcessorFamily>(serde_json::json!(value)).unwrap(),family);
            assert_eq!(serde_json::to_value(family).unwrap(),serde_json::json!(value));
            assert_eq!(family.as_str(),value);
        }
        for value in [serde_json::json!("CloudSync"),serde_json::json!(""),serde_json::json!("restic-sync"),serde_json::Value::Null]{
            assert!(serde_json::from_value::<ProcessorFamily>(value).is_err());
        }
    }
}
