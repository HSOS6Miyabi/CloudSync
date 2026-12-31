//! Read Desktop profile configuration and DPAPI-protected managed secrets.
//! Supports all Desktop profiles with `StorageConfig` (Direct `1`, Restic `2`,
//! WPS `3`, Google Drive `5`, OneDrive `6`) and discovers associated state dir,
//! processor policy files, and optional DPAPI crypt credentials.
use super::*;
use crate::cloud::EXPLORER_PROCESSOR_POLICY_FILE;
use crate::direct_s3_processor_route::DIRECT_S3_ROUTE_CONFIG_FILE;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*, System::Registry::*};
use zeroize::Zeroizing;

pub(super) struct DesktopProfile {
    pub config: Config,
    pub state_dir: Option<PathBuf>,
    pub root_dir: Option<PathBuf>,
    pub mode: String,
    pub preprocess: super::preprocess::PreprocessOptions,
}

pub(super) fn load(id: &str) -> Result<Config> {
    load_profile(id).map(|p| p.config)
}

pub(super) fn load_profile(id: &str) -> Result<DesktopProfile> {
    ensure!(
        !id.is_empty()
            && id.len() <= 64
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "invalid profile ID"
    );
    let mut key = r"Software\CloudSync\Desktop".to_owned();
    if id != "default" {
        key.push_str(&format!(r"\Profiles\{id}"))
    }
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
    let key = wide(&key);
    let read_opt = |name: &str, kind: u32| -> Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; 131072];
        let mut n = buf.len() as u32;
        // SAFETY: both strings are terminated and n bounds the writable buffer in bytes.
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                wide(name).as_ptr(),
                kind,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut n,
            )
        };
        if rc == 2 || rc == 234 {
            // ERROR_FILE_NOT_FOUND (2): absent value. Fail on ERROR_MORE_DATA (234).
            if rc == 2 {
                return Ok(None);
            }
        }
        ensure!(rc == 0, "cannot read Desktop profile value");
        buf.truncate(n as usize);
        Ok(Some(buf))
    };
    let read = |name: &str, kind: u32| -> Result<Vec<u8>> {
        read_opt(name, kind)?.ok_or_else(|| anyhow::anyhow!("cannot read Desktop profile value"))
    };
    let decode_reg_sz = |bytes: Vec<u8>| -> Result<String> {
        ensure!(bytes.len() % 2 == 0, "cannot read Desktop profile value");
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Ok(String::from_utf16(&units)?
            .trim_end_matches('\0')
            .to_owned())
    };
    let setting = |name: &str| -> Result<String> { decode_reg_sz(read(name, RRF_RT_REG_SZ)?) };
    let setting_opt = |name: &str| -> Result<Option<String>> {
        match read_opt(name, RRF_RT_REG_SZ)? {
            Some(bytes) => {
                let s = decode_reg_sz(bytes)?;
                Ok((!s.trim().is_empty()).then_some(s))
            }
            None => Ok(None),
        }
    };
    let dpapi_decrypt_string = |mut buf: Vec<u8>| -> Result<Zeroizing<String>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(buf.len())?,
            pbData: buf.as_mut_ptr(),
        };
        let mut plain = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: null_mut(),
        };
        // SAFETY: on success DPAPI owns a cbData-byte allocation until LocalFree.
        let bytes = unsafe {
            ensure!(
                CryptUnprotectData(
                    &input,
                    null_mut(),
                    null(),
                    null(),
                    null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut plain
                ) != 0,
                "cannot decrypt Desktop credential"
            );
            ensure!(!plain.pbData.is_null(), "empty Desktop credential");
            let src = std::slice::from_raw_parts_mut(plain.pbData, plain.cbData as usize);
            let copy = Zeroizing::new(src.to_vec());
            zeroize::Zeroize::zeroize(src);
            LocalFree(plain.pbData.cast());
            copy
        };
        ensure!(bytes.len() % 2 == 0, "invalid Desktop credential");
        let units = Zeroizing::new(
            bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        );
        Ok(Zeroizing::new(String::from_utf16(&units)?))
    };

    let mode = setting("Mode")?;
    ensure!(
        matches!(mode.as_str(), "1" | "2" | "3" | "5" | "6"),
        "unsupported Desktop profile mode"
    );
    let storage_path = setting("StorageConfig")?;
    let root_dir = setting_opt("Root")?.map(PathBuf::from);
    let state_dir = setting_opt("State")?.map(PathBuf::from).or_else(|| {
        root_dir
            .as_ref()
            .map(|r| r.join(".cloudsync-work").join("index"))
    });
    let mut cfg = Config::read_or_recover(Path::new(&storage_path), state_dir.as_deref())?;
    let _ = crate::sync_autorepair::auto_repair_storage_config(
        Path::new(&storage_path),
        state_dir.as_deref(),
        &mut cfg,
    );

    let mut preprocess = super::preprocess::PreprocessOptions {
        state_dir: state_dir.clone(),
        ..Default::default()
    };

    if let Some(ref sd) = state_dir {
        let explorer_policy = sd.join(EXPLORER_PROCESSOR_POLICY_FILE);
        let route_policy = sd.join(DIRECT_S3_ROUTE_CONFIG_FILE);
        if explorer_policy.is_file() {
            preprocess.policy_path = Some(explorer_policy);
        } else if route_policy.is_file() {
            preprocess.policy_path = Some(route_policy);
        }
    }

    for (field, name) in cfg.credentials.clone() {
        let Some(suffix) = name.strip_prefix("CLOUDSYNC_UI_STORAGE_") else {
            continue;
        };
        ensure!(
            suffix.len() == 32 && suffix.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid Desktop credential reference"
        );
        let is_transform_key = matches!(
            field.as_str(),
            "transform_crypt_password" | "transform_crypt_salt" | "transform_crypt_password2"
        ) || name.starts_with("CLOUDSYNC_UI_STORAGE_C5A1D0A1");
        let plain = if is_transform_key {
            match crate::storage_transforms::resolve_storage_secret(
                Some(Path::new(&storage_path)),
                &cfg.backend,
                &cfg.credentials,
                &field,
                &name,
            )? {
                Some(v) => Zeroizing::new(v),
                None => dpapi_decrypt_string(read(&name, RRF_RT_REG_BINARY)?)?,
            }
        } else {
            dpapi_decrypt_string(read(&name, RRF_RT_REG_BINARY)?)?
        };
        match field.as_str() {
            "transform_crypt_password" => {
                preprocess.crypt_password = Some(plain);
            }
            "transform_crypt_salt" | "transform_crypt_password2" => {
                preprocess.crypt_salt = Some(plain);
            }
            _ => {
                cfg.options.insert(field.clone(), plain.to_string());
            }
        }
        cfg.credentials.remove(&field);
    }

    // Move any inline transform crypt secrets into Zeroizing PreprocessOptions memory.
    if preprocess.crypt_password.is_none() {
        if let Some(pw) = cfg.options.remove("transform_crypt_password") {
            if !pw.is_empty() {
                preprocess.crypt_password = Some(Zeroizing::new(pw));
            }
        }
    } else {
        cfg.options.remove("transform_crypt_password");
    }
    if preprocess.crypt_salt.is_none() {
        if let Some(salt) = cfg
            .options
            .remove("transform_crypt_salt")
            .or_else(|| cfg.options.remove("transform_crypt_password2"))
        {
            if !salt.is_empty() {
                preprocess.crypt_salt = Some(Zeroizing::new(salt));
            }
        }
    } else {
        cfg.options.remove("transform_crypt_salt");
        cfg.options.remove("transform_crypt_password2");
    }

    // Optional DPAPI-protected transform password/salt stored directly under the profile key.
    if preprocess.crypt_password.is_none() {
        if let Some(bin) = read_opt("TransformCryptPassword", RRF_RT_REG_BINARY)? {
            if let Ok(pw) = dpapi_decrypt_string(bin) {
                if !pw.is_empty() {
                    preprocess.crypt_password = Some(pw);
                }
            }
        }
    }
    if preprocess.crypt_salt.is_none() {
        if let Some(bin) = read_opt("TransformCryptSalt", RRF_RT_REG_BINARY)? {
            if let Ok(salt) = dpapi_decrypt_string(bin) {
                if !salt.is_empty() {
                    preprocess.crypt_salt = Some(salt);
                }
            }
        }
    }

    Ok(DesktopProfile {
        config: cfg,
        state_dir,
        root_dir,
        mode,
        preprocess,
    })
}
