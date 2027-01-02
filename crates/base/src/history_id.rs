//! Names of a prepared rollback copy and of the independent history copy.
pub const NATIVE_CLIENT_REPLACEMENT_STAGE_PREFIX:&str="native-client-replace-v1-";
pub fn valid_id(id:&str)->bool{id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
pub fn valid_op_id(id:&str)->bool{id.len()==64&&id.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
pub fn backup_id(name:&str)->Option<&str>{name.strip_prefix("retired-").filter(|s|valid_id(s))}
pub fn independent_history_id(backup:&str)->Option<String>{
    let id=backup_id(backup)?;
    let hashed=blake3::hash(format!("cloudsync-independent-history-v1:{id}").as_bytes()).to_hex();
    Some(hashed.as_str()[..32].to_string())
}
pub fn native_client_replacement_stage(op:&str)->Option<String>{
    valid_op_id(op).then(||format!("{NATIVE_CLIENT_REPLACEMENT_STAGE_PREFIX}{op}"))
}
pub fn native_client_replacement_op(stage:&str)->Option<&str>{
    stage.strip_prefix(NATIVE_CLIENT_REPLACEMENT_STAGE_PREFIX).filter(|s|valid_op_id(s))
}
pub fn no_history_backup_name(id:&str)->Option<String>{
    valid_id(id).then(||format!("no-history-{id}"))
}
pub fn no_history_backup_id(name:&str)->Option<&str>{
    name.strip_prefix("no-history-").filter(|s|valid_id(s))
}
/// Resolve the single-inode archive leaf identifier and whether the retired
/// old version must be retained in history (`true`) or disposed only after
/// durable commit + projection (`false`).
pub fn single_inode_history_id(backup:&str)->Option<(String,bool)>{
    if let Some(id)=independent_history_id(backup){
        return Some((id,true));
    }
    no_history_backup_id(backup).map(|id|(id.to_owned(),false))
}
