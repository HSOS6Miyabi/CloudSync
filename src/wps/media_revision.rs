//! Exact locally observed WPS baseline mapping used across one media fetch.
//! This is not a vendor-side version lease or a shared preview grant.
#[derive(Debug,Clone,PartialEq,Eq)]
pub(crate) struct WpsMapping {
    pub(crate) group_id:i64,
    pub(crate) file_id:i64,
    pub(crate) fver:i64,
    pub(crate) remote_size:u64,
    pub(crate) fsha:String,
    pub(crate) baseline_hash:String,
    pub(crate) baseline_size:u64,
    pub(crate) baseline_file_key:String,
    pub(crate) baseline_mtime:u64,
}

pub(super) fn same_file_key(expected:&str,observed:&str)->bool {
    !expected.is_empty()&&expected==observed
}

#[cfg(test)]
mod tests {
    use super::*;
    fn mapping()->WpsMapping{
        WpsMapping{group_id:7,file_id:8,fver:2,remote_size:200,
            fsha:"synthetic-sha".into(),baseline_hash:"hash".into(),
            baseline_size:123,baseline_file_key:"file-a".into(),baseline_mtime:1}
    }
    #[test]
    fn same_id_replaced_baseline_is_not_the_same_fetch_mapping(){
        let before=mapping();
        for mode in 0..9{
            let mut changed=before.clone();
            match mode{
                0=>changed.group_id+=1,1=>changed.file_id+=1,2=>changed.fver+=1,
                3=>changed.remote_size+=1,4=>changed.fsha.push('x'),5=>changed.baseline_hash.push('x'),
                6=>changed.baseline_size+=1,7=>changed.baseline_file_key.push('x'),
                _=>changed.baseline_mtime+=1,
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
}
