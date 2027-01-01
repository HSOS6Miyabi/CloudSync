//! Windows protected desktop credential primitive. Shared purpose/tag
//! validation is supplied as a statically monomorphized closure. No raw
//! credentials or native secrets enter state.db/IPC/logs.
use anyhow::Result;

#[inline]
pub(super) fn read<F>(env_name:&str,validate_label:F)->Result<Option<String>>
where F:FnOnce(&str,Option<&str>)->bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN,
    };
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_BINARY};
    use zeroize::Zeroizing;

    fn wide_z(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }


    let profile = std::env::var("CLOUDSYNC_DESKTOP_PROFILE")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_owned());
    let reg_subkey = if profile == "default" {
        "Software\\CloudSync\\Desktop".to_owned()
    } else {
        format!("Software\\CloudSync\\Desktop\\Profiles\\{profile}")
    };
    let subkey_w = wide_z(&reg_subkey);
    let val_w = wide_z(env_name);

    let mut bytes_len: u32 = 0;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            val_w.as_ptr(),
            RRF_RT_REG_BINARY,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut bytes_len,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS || bytes_len == 0 || bytes_len > 131_072 {
        return Ok(None);
    }
    let mut encrypted = vec![0u8; bytes_len as usize];
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            val_w.as_ptr(),
            RRF_RT_REG_BINARY,
            ptr::null_mut(),
            encrypted.as_mut_ptr().cast(),
            &mut bytes_len,
        )
    };
    if rc != ERROR_SUCCESS {
        return Ok(None);
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes_len,
        pbData: encrypted.as_mut_ptr(),
    };
    let mut plain = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let mut desc_ptr: *mut u16 = ptr::null_mut();
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            &mut desc_ptr,
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut plain,
        )
    };
    if ok == 0 || plain.pbData.is_null() {
        return Ok(None);
    }
    let result = (|| -> Option<String> {
        let label = if !desc_ptr.is_null() {
            let mut len = 0usize;
            while len < 4096 && unsafe { *desc_ptr.add(len) } != 0 {
                len += 1;
            }
            let slice = unsafe { std::slice::from_raw_parts(desc_ptr, len) };
            Some(String::from_utf16_lossy(slice))
        } else {
            None
        };
        // The shared host policy validates the actual profile/purpose label
        // before returning any plaintext. No native backend or registry
        // property supplies its own credential authorization.
        if !validate_label(&profile,label.as_deref()) { return None; }
        if plain.cbData % 2 != 0 {
            return None;
        }
        let u16_len = (plain.cbData / 2) as usize;
        let raw_u16 = unsafe { std::slice::from_raw_parts(plain.pbData.cast::<u16>(), u16_len) };
        let value = Zeroizing::new(String::from_utf16(raw_u16).ok()?);
        if value.is_empty() {
            None
        } else {
            Some((*value).clone())
        }
    })();
    unsafe {
        if !plain.pbData.is_null() {
            std::ptr::write_bytes(plain.pbData, 0, plain.cbData as usize);
            LocalFree(plain.pbData.cast());
        }
        if !desc_ptr.is_null() {
            LocalFree(desc_ptr.cast());
        }
    }
    Ok(result)
}
