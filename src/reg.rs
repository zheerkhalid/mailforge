//! Small helpers for the per-user registry (`HKEY_CURRENT_USER`).
//!
//! Only string values are needed by MailForge (start with Windows, the
//! notification identity and the mail-app registration), so that is all this
//! module offers. Every function returns an error instead of panicking.

use crate::sys::wide;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, WIN32_ERROR};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegGetValueW, RegOpenKeyExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, KEY_WRITE, REG_OPTION_NON_VOLATILE,
    REG_SZ, RRF_RT_REG_SZ,
};

/// Turns a Win32 status into `Ok` or a message that names the key.
fn check(status: WIN32_ERROR, what: &str, subkey: &str) -> Result<(), String> {
    if status.is_ok() {
        Ok(())
    } else {
        Err(format!(
            "Could not {what} HKCU\\{subkey} (error {}).",
            status.0
        ))
    }
}

/// Writes a string value, creating the key if needed. An empty `name` sets
/// the key's default value.
pub fn set_string(subkey: &str, name: &str, data: &str) -> Result<(), String> {
    let (k, n, d) = (wide(subkey), wide(name), wide(data));
    let mut h = HKEY::default();
    // SAFETY: the strings are NUL-terminated and outlive the calls; the key
    // handle is closed before returning.
    unsafe {
        check(
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(k.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut h,
                None,
            ),
            "create",
            subkey,
        )?;
        // REG_SZ data is the UTF-16 text including its terminating NUL.
        let bytes = std::slice::from_raw_parts(d.as_ptr().cast::<u8>(), d.len() * 2);
        let name_ptr = if name.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(n.as_ptr())
        };
        let r = check(
            RegSetValueExW(h, name_ptr, 0, REG_SZ, Some(bytes)),
            "write to",
            subkey,
        );
        let _ = RegCloseKey(h);
        r
    }
}

/// Reads a string value; `None` if the key or value is missing or not text.
pub fn get_string(subkey: &str, name: &str) -> Option<String> {
    let (k, n) = (wide(subkey), wide(name));
    let name_ptr = if name.is_empty() {
        PCWSTR::null()
    } else {
        PCWSTR(n.as_ptr())
    };
    let mut size = 0u32;
    // SAFETY: first call asks for the size only; the second passes a buffer
    // of exactly that many bytes.
    unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            PCWSTR(k.as_ptr()),
            name_ptr,
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut size),
        )
        .ok()
        .ok()?;
        let mut buf = vec![0u16; (size as usize).div_ceil(2).max(1)];
        let mut size = (buf.len() * 2) as u32;
        RegGetValueW(
            HKEY_CURRENT_USER,
            PCWSTR(k.as_ptr()),
            name_ptr,
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
        .ok()
        .ok()?;
        Some(crate::sys::from_wide(&buf))
    }
}

/// Removes one value. A value or key that is already gone is not an error.
pub fn delete_value(subkey: &str, name: &str) -> Result<(), String> {
    let (k, n) = (wide(subkey), wide(name));
    let mut h = HKEY::default();
    // SAFETY: valid strings; the key handle is closed before returning.
    unsafe {
        let open = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(k.as_ptr()),
            0,
            KEY_SET_VALUE,
            &mut h,
        );
        if open == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        check(open, "open", subkey)?;
        let r = RegDeleteValueW(h, PCWSTR(n.as_ptr()));
        let _ = RegCloseKey(h);
        if r == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        check(r, "delete a value under", subkey)
    }
}

/// Removes a key with everything below it. A missing key is not an error.
pub fn delete_tree(subkey: &str) -> Result<(), String> {
    if subkey.trim_matches('\\').is_empty() {
        return Err("Refusing to delete the whole user registry.".into());
    }
    let k = wide(subkey);
    // SAFETY: a valid NUL-terminated string.
    let r = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(k.as_ptr())) };
    if r == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    check(r, "delete", subkey)
}
