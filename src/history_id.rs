//! Names of a prepared rollback copy and of the independent history copy.
pub(crate) fn valid_id(id:&str)->bool{id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
pub(crate) fn backup_id(name:&str)->Option<&str>{name.strip_prefix("retired-").filter(|s|valid_id(s))}
pub(crate) fn independent_history_id(backup:&str)->Option<String>{
    let id=backup_id(backup)?;
    let hashed=blake3::hash(format!("cloudsync-independent-history-v1:{id}").as_bytes()).to_hex();
    Some(hashed.as_str()[..32].to_string())
}
