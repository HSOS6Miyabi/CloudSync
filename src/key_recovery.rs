//! Private CSIP 9 action 3. No stored fingerprint, name or secret in replies.
use super::{field, text, PrivateBytes, MAX_SECRET};
use crate::{model, remote_store::Config};
use rusqlite::{Connection, OpenFlags};
use std::{collections::BTreeMap, fs::File, io::Read, os::windows::fs::OpenOptionsExt,
    path::{Component, Path, Prefix}};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE};
use zeroize::Zeroizing;

const PRIMARY: &str = "transform_crypt_password";
const SECONDARY: &str = "transform_crypt_password2";

pub(super) struct Binding {
    options: BTreeMap<String,String>,
    expected: String,
    tagged: bool,
}

fn local_path<'a>(input: &mut &'a [u8]) -> Option<&'a Path> {
    let data = field(input, 32768)?;
    if !text(data) { return None; }
    let path = Path::new(std::str::from_utf8(data).ok()?);
    let mut parts = path.components();
    let Component::Prefix(prefix) = parts.next()? else { return None };
    if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        || !matches!(parts.next(),Some(Component::RootDir))
        || !parts.all(|p| matches!(p,Component::Normal(_)) && !p.as_os_str().to_str().unwrap_or(":").contains(':'))
    { return None; }
    Some(path)
}

fn inspect_config(path: &Path) -> Option<(BTreeMap<String,String>,bool)> {
    crate::wps_index_path::verify_index_path(path,path).ok()?;
    let file = File::options().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path).ok()?;
    model::ordinary_handle_identity(&file,false).ok()?;
    let size = file.metadata().ok()?.len();
    if !(1..=1_048_576).contains(&size) { return None; }
    let mut bytes = Zeroizing::new(vec![0;size as usize]);
    cloudsync_transfer_io::file::Reader::new(&file,0).ok()?.read_exact(&mut bytes).ok()?;
    let config: Config = serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes)).ok()?;
    if config.backend != "wps" || [PRIMARY,SECONDARY].iter().any(|k| config.options.contains_key(*k))
        || ["track_original_recovery","restore_returned_original"].iter()
            .any(|k| config.options.get(*k).is_some_and(|v| v != "false"))
    { return None; }
    let tagged = config.credentials.contains_key(PRIMARY);
    for key in [PRIMARY,SECONDARY] {
        if let Some(name) = config.credentials.get(key) {
            let suffix = name.strip_prefix("CLOUDSYNC_UI_STORAGE_C5A1D0A1")?;
            if !tagged || suffix.len() != 24 || !suffix.bytes().all(|c| c.is_ascii_hexdigit())
                || config.credentials.iter().any(|(k,v)| k != key && v.eq_ignore_ascii_case(name))
            { return None; }
        }
    }
    let options = config.options.into_iter().filter(|(k,_)| k.starts_with("transform_")).collect();
    Some((options,tagged))
}

// The indexed visitor owns all filesystem and database access.
pub(super) fn inspect(payload: PrivateBytes) -> Option<(PrivateBytes,Binding)> {
    if payload.len() > 65536 || payload.first() != Some(&3) { return None; }
    let mut rest = &payload[1..];
    let root = local_path(&mut rest)?;
    let state = local_path(&mut rest)?;
    let storage = local_path(&mut rest)?;
    let ws = model::Workspace::open_shared(root,state).ok()?;
    let path = ws.state.join("wps-sync.db");
    crate::wps_index_path::verify_index_path(&path,&ws.state).ok()?;
    let _state = model::ordinary_directory_lease(&ws.state).ok()?;
    let held = File::options().read(true).share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path).ok()?;
    model::ordinary_handle_identity(&held,false).ok()?;
    let (options,tagged) = inspect_config(storage)?;
    let db = Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).ok()?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN").ok()?;
    let meta = |key: &str| -> Option<String> {
        db.query_row("SELECT value FROM main.wps_meta WHERE key=?1 AND length(value)<=131072",
            [key],|row|row.get(0)).ok()
    };
    let identity: serde_json::Value = serde_json::from_str(&meta("local_root_v1")?).ok()?;
    if identity["identity"].as_str() != Some(ws.root_identity()) || !model::valid_hash(&meta("binding")?) { return None; }
    let expected = meta("transform_fingerprint")?;
    if expected != "off" && !model::valid_hash(&expected) { return None; }
    ws.verify().ok()?;
    Some((payload,Binding{options,expected,tagged}))
}

impl Binding {
    pub(super) fn verify(self,payload:&[u8]) -> Option<PrivateBytes> {
        let mut rest = payload.get(1..)?;
        for _ in 0..3 { field(&mut rest,32768)?; }
        let first = field(&mut rest,MAX_SECRET)?;
        let second = field(&mut rest,MAX_SECRET)?;
        if !rest.is_empty() || !text(first) || !text(second) || (first.is_empty() && !second.is_empty()) { return None; }
        // Only this non-secret template enters cached encoders. The actual
        // candidate is borrowed directly from the wiped private request.
        let policy = wps365_sdk::TransformPolicyV2::from_sources(
            |key| if key == PRIMARY { Some("recovery-template".to_owned()) } else { self.options.get(key).cloned() },
            |_| None,
        ).ok()?;
        let neutral = !policy.base().encrypt && !policy.has_rules();
        if !neutral && (!self.tagged || first.is_empty() || !policy.any_active()) { return None; }
        if !policy.matches_recovery_key(std::str::from_utf8(first).ok()?,std::str::from_utf8(second).ok()?,&self.expected) {
            return None;
        }
        Some(Zeroizing::new(vec![if neutral { 2 } else { 1 }]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_wps_recovery_checks_real_index_and_exact_candidate() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("root");
        let state = temp.path().join("state");
        let storage = temp.path().join("config.json");
        std::fs::create_dir_all(root.join(model::WORK))?;
        std::fs::create_dir(&state)?;
        let ws = model::Workspace::open_shared(&root,&state)?;
        let db = Connection::open(state.join("wps-sync.db"))?;
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)")?;
        let put = |key: &str, value: &str| -> rusqlite::Result<usize> {
            db.execute("INSERT OR REPLACE INTO wps_meta VALUES(?1,?2)",[key,value])
        };
        let id = serde_json::json!({"identity":ws.root_identity(),"path":root}).to_string();
        put("local_root_v1",&id)?;
        put("binding",&model::digest(b"synthetic workspace"))?;
        let run = |password: &str,salt:&str| -> Option<u8> {
            let mut wire = Zeroizing::new(vec![3u8]);
            for value in [root.to_str()?,state.to_str()?,storage.to_str()?,password,salt] {
                wire.extend_from_slice(&(value.len() as u32).to_le_bytes());
                wire.extend_from_slice(value.as_bytes());
            }
            let (wire,binding)=inspect(wire)?;
            let response=binding.verify(&wire)?;
            assert_eq!(response.len(),1);
            Some(response[0])
        };
        let password="synthetic original key";
        let salt="synthetic original salt";
        let refs = serde_json::json!({
            "transform_crypt_password":format!("CLOUDSYNC_UI_STORAGE_C5A1D0A1{}","a".repeat(24)),
            "transform_crypt_password2":format!("CLOUDSYNC_UI_STORAGE_C5A1D0A1{}","b".repeat(24)),
        });
        for options in [
            serde_json::json!({"transform_encrypt":"true"}),
            serde_json::json!({"transform_rules":r#"[{"kind":"directory","path":"Team","patch":{"encrypt":true}}]"#}),
        ] {
            let mut actual:BTreeMap<String,String>=serde_json::from_value(options.clone())?;
            actual.insert(PRIMARY.into(),password.into());
            actual.insert(SECONDARY.into(),salt.into());
            let policy=wps365_sdk::TransformPolicyV2::from_options(&actual,&BTreeMap::new())?;
            put("transform_fingerprint",&policy.fingerprint().unwrap())?;
            std::fs::write(&storage,serde_json::to_vec(&serde_json::json!({"backend":"wps","processor_family":"cloudsync","options":options,"credentials":refs}))?)?;
            assert_eq!(run(password,salt),Some(1));
            assert_eq!(run("synthetic other key",salt),None);
            assert_eq!(run(password,""),None);
            assert_eq!(run("",""),None);
            put("local_root_v1",r#"{"identity":"unrelated"}"#)?;
            assert_eq!(run(password,salt),None);
            put("local_root_v1",&id)?;
        }
        std::fs::write(&storage,br#"{"backend":"wps","processor_family":"cloudsync","options":{"transform_compress":"zstd"}}"#)?;
        assert_eq!(run("",""),None);
        let compressed=wps365_sdk::TransformPolicyV2::from_options(
            &BTreeMap::from([("transform_compress".into(),"zstd".into())]),&BTreeMap::new())?;
        put("transform_fingerprint",&compressed.fingerprint().unwrap())?;
        assert_eq!(run("",""),Some(2));
        std::fs::write(&storage,br#"{"backend":"wps","processor_family":"cloudsync"}"#)?;
        put("transform_fingerprint","off")?;
        assert_eq!(run("",""),Some(2));
        db.execute("DELETE FROM wps_meta WHERE key='transform_fingerprint'",[])?;
        assert_eq!(run("",""),None);
        Ok(())
    }
}
