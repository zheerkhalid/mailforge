//! Thin wrappers over the Win32 calls MailForge needs: paths, the shell,
//! DPAPI for secrets, the Mark of the Web, the console and the time zone.

use std::path::{Path, PathBuf};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HLOCAL, HWND, LocalFree};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// UTF-16, NUL-terminated.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// `%LOCALAPPDATA%\MailForge`: the database, the mail files and settings.
///
/// `MAILFORGE_DATA` overrides the location (tests, portable use).
pub fn app_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("MAILFORGE_DATA").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("MailForge")
}

/// Seconds to add to UTC to get local time, right now.
pub fn local_utc_offset() -> i64 {
    let mut tz = TIME_ZONE_INFORMATION::default();
    // SAFETY: plain out-parameter call.
    let id = unsafe { GetTimeZoneInformation(&mut tz) };
    let mut bias = tz.Bias;
    match id {
        1 => bias += tz.StandardBias,
        2 => bias += tz.DaylightBias,
        _ => {}
    }
    -(bias as i64) * 60
}

/// `ShellExecute` with a verb (`open`, `print`...).
pub fn shell_execute(verb: &str, file: &str, params: &str) -> Result<(), String> {
    let (v, f, p) = (wide(verb), wide(file), wide(params));
    // SAFETY: all strings are valid NUL-terminated UTF-16 that outlive the call.
    let r = unsafe {
        ShellExecuteW(
            HWND::default(),
            PCWSTR(v.as_ptr()),
            PCWSTR(f.as_ptr()),
            if params.is_empty() {
                PCWSTR::null()
            } else {
                PCWSTR(p.as_ptr())
            },
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if r.0 as usize > 32 {
        Ok(())
    } else {
        Err(format!(
            "Windows could not open \"{file}\" (code {}).",
            r.0 as usize
        ))
    }
}

/// Opens a web link in the default browser. Only http, https and mailto
/// links are passed on, never file or script links.
pub fn open_url(url: &str) -> Result<(), String> {
    let lower = url.trim().to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:"))
    {
        return Err("Only web and mailto links can be opened.".into());
    }
    shell_execute("open", url.trim(), "")
}

/// Opens a file with its default program.
pub fn open_file(path: &Path) -> Result<(), String> {
    shell_execute("open", &path.to_string_lossy(), "")
}

/// Shows a file selected in File Explorer.
pub fn reveal_in_explorer(path: &Path) -> Result<(), String> {
    shell_execute(
        "open",
        "explorer.exe",
        &format!("/select,\"{}\"", path.to_string_lossy()),
    )
}

/// Encrypts bytes for the current Windows user (DPAPI).
pub fn protect(data: &[u8]) -> Result<Vec<u8>, String> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: input points to `data`, which outlives the call; the output
    // buffer is allocated by Windows and freed with LocalFree.
    unsafe {
        CryptProtectData(
            &input,
            PCWSTR::null(),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| format!("Windows could not protect the data: {e}"))?;
        let out = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(output.pbData as *mut core::ffi::c_void));
        Ok(out)
    }
}

/// Decrypts bytes made by [`protect`] for the same Windows user.
pub fn unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: as in `protect`.
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| format!("Windows could not unlock the data: {e}"))?;
        let out = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(HLOCAL(output.pbData as *mut core::ffi::c_void));
        Ok(out)
    }
}

/// Marks a saved file as coming from the internet (the "Mark of the Web"),
/// so Windows SmartScreen and Office Protected View treat it with care.
pub fn mark_of_the_web(path: &Path) {
    let stream = format!("{}:Zone.Identifier", path.to_string_lossy());
    let _ = std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n");
}

/// Makes `println!` work when the windowed program is started from a console.
pub fn attach_console() {
    use windows::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    // SAFETY: attaching to the parent's console is harmless if there is none.
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

/// Writes `bytes` to `path` atomically: a temporary file next to it, then a rename.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_round_trip() {
        assert_eq!(from_wide(&wide("héllo")), "héllo");
    }

    #[test]
    fn dpapi_round_trip() {
        let secret = b"app-password-for-alice@example.test";
        let sealed = protect(secret).expect("protect");
        assert_ne!(&sealed[..], &secret[..]);
        assert_eq!(unprotect(&sealed).expect("unprotect"), secret);
        assert!(unprotect(b"not a dpapi blob").is_err());
    }

    #[test]
    fn only_safe_links_open() {
        assert!(open_url("file:///C:/Windows/system32/calc.exe").is_err());
        assert!(open_url("javascript:alert(1)").is_err());
    }

    #[test]
    fn offset_is_sane() {
        let o = local_utc_offset();
        assert!((-14 * 3600..=14 * 3600).contains(&o));
    }
}

/// A plain Windows message box (for errors before the window exists).
pub fn message_box(title: &str, text: &str) {
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let t = wide(title);
    let m = wide(text);
    // SAFETY: both strings are NUL-terminated UTF-16 buffers that outlive the call.
    unsafe {
        MessageBoxW(None, windows::core::PCWSTR(m.as_ptr()), windows::core::PCWSTR(t.as_ptr()), MB_OK | MB_ICONERROR);
    }
}

/// The text on the clipboard, if there is any.
pub fn clipboard_text() -> Option<String> {
    use windows::Win32::Foundation::{HANDLE, HGLOBAL};
    use windows::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
    use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    const CF_UNICODETEXT: u32 = 13;
    // SAFETY: the clipboard is opened and closed here; the global memory is
    // only read between GlobalLock and GlobalUnlock, within its reported size.
    unsafe {
        OpenClipboard(None).ok()?;
        let result = (|| {
            let h: HANDLE = GetClipboardData(CF_UNICODETEXT).ok()?;
            let g = HGLOBAL(h.0);
            let p = GlobalLock(g) as *const u16;
            if p.is_null() {
                return None;
            }
            let max = GlobalSize(g) / 2;
            let mut len = 0;
            while len < max && *p.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
            let _ = GlobalUnlock(g);
            Some(s)
        })();
        let _ = CloseClipboard();
        result
    }
}
