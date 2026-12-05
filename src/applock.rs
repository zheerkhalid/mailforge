//! Optional password lock for the app window.
//!
//! The password itself is never stored: only an Argon2id hash in the
//! standard "PHC" text form (`$argon2id$v=19$m=...`). After three wrong
//! tries the lock makes the user wait, starting at one second and doubling
//! up to a minute, so guessing is slow.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;

/// Wrong tries allowed before the first wait.
const FREE_TRIES: u32 = 3;
/// The longest wait between tries.
const MAX_WAIT_MS: u64 = 60_000;
/// Hashes asking for more memory than this (in KiB) are refused, so a
/// tampered settings file cannot make verification exhaust memory.
const MAX_MEMORY_KIB: u32 = 1024 * 1024;

/// Hashes a new password with Argon2id and a random salt.
pub fn hash_password(pw: &str) -> Result<String, String> {
    if pw.is_empty() {
        return Err("The password is empty.".into());
    }
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|e| format!("No random numbers available: {e}"))?;
    let salt = SaltString::encode_b64(&salt).map_err(|e| format!("Bad salt: {e}"))?;
    Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("Could not hash the password: {e}"))
}

/// Checks a password against a stored hash. A malformed hash never matches.
pub fn verify_password(pw: &str, phc: &str) -> bool {
    let Ok(hash) = PasswordHash::new(phc) else {
        return false;
    };
    if hash.algorithm.as_str() != "argon2id" {
        return false;
    }
    let memory = hash.params.get_decimal("m").unwrap_or(u32::MAX);
    if memory > MAX_MEMORY_KIB {
        return false;
    }
    Argon2::default()
        .verify_password(pw.as_bytes(), &hash)
        .is_ok()
}

/// How long to wait after `failures` wrong tries in a row.
fn wait_after(failures: u32) -> u64 {
    if failures < FREE_TRIES {
        return 0;
    }
    let doublings = (failures - FREE_TRIES).min(16);
    (1000u64 << doublings).min(MAX_WAIT_MS)
}

/// Counts wrong tries and enforces the wait between them.
#[derive(Clone, Debug, Default)]
pub struct Lock {
    failures: u32,
    /// No try is accepted before this time (milliseconds, caller's clock).
    blocked_until_ms: u64,
}

impl Lock {
    pub fn new() -> Lock {
        Lock::default()
    }

    /// Wrong tries since the last success.
    pub fn failures(&self) -> u32 {
        self.failures
    }

    /// Milliseconds left before the next try is accepted (0 = now).
    pub fn wait_ms(&self, now_ms: u64) -> u64 {
        self.blocked_until_ms.saturating_sub(now_ms)
    }

    /// Tries to unlock with `pw`. `now_ms` is any steadily increasing clock
    /// in milliseconds. On failure the message can be shown to the user.
    pub fn try_unlock(&mut self, pw: &str, phc: &str, now_ms: u64) -> Result<(), String> {
        let left = self.wait_ms(now_ms);
        if left > 0 {
            return Err(wait_message(left));
        }
        if verify_password(pw, phc) {
            *self = Lock::default();
            return Ok(());
        }
        self.failures = self.failures.saturating_add(1);
        let wait = wait_after(self.failures);
        self.blocked_until_ms = now_ms.saturating_add(wait);
        if wait > 0 {
            Err(format!("Wrong password. {}", wait_message(wait)))
        } else {
            Err("Wrong password.".into())
        }
    }
}

fn wait_message(ms: u64) -> String {
    let secs = ms.div_ceil(1000).max(1);
    if secs == 1 {
        "Please wait 1 second before trying again.".into()
    } else {
        format!("Please wait {secs} seconds before trying again.")
    }
}

/// Milliseconds since the user last used the keyboard or mouse (anywhere in
/// the session). Returns 0 if Windows cannot tell.
pub fn idle_ms() -> u64 {
    use windows::Win32::System::SystemInformation::GetTickCount;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: a correctly sized out-parameter; GetTickCount has no arguments.
    unsafe {
        if !GetLastInputInfo(&mut info).as_bool() {
            return 0;
        }
        // Both are 32-bit tick counts that wrap after ~49 days.
        u64::from(GetTickCount().wrapping_sub(info.dwTime))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let phc = hash_password("kew-sorrel 42 سڵاو").unwrap();
        assert!(phc.starts_with("$argon2id$v=19$"));
        assert!(verify_password("kew-sorrel 42 سڵاو", &phc));
        assert!(!verify_password("kew-sorrel 42", &phc));
        assert!(!verify_password("", &phc));
        // Two hashes of the same password differ (random salt).
        assert_ne!(phc, hash_password("kew-sorrel 42 سڵاو").unwrap());
        assert!(hash_password("").is_err());
    }

    #[test]
    fn bad_hashes_never_match() {
        for bad in [
            "",
            "plain",
            "$argon2id$",
            "$argon2i$v=19$m=16,t=2,p=1$c2FsdHNhbHQ$aGFzaA",
            "$argon2id$v=19$m=99999999,t=1,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA",
            "$pbkdf2$x$y",
        ] {
            assert!(!verify_password("x", bad), "{bad}");
        }
    }

    #[test]
    fn backoff_schedule() {
        assert_eq!(wait_after(0), 0);
        assert_eq!(wait_after(2), 0);
        assert_eq!(wait_after(3), 1000);
        assert_eq!(wait_after(4), 2000);
        assert_eq!(wait_after(8), 32_000);
        assert_eq!(wait_after(9), 60_000);
        assert_eq!(wait_after(u32::MAX), 60_000);
    }

    #[test]
    fn lock_waits_after_three_failures() {
        let phc = hash_password("right").unwrap();
        let mut lock = Lock::new();
        let mut now = 1_000_000;
        assert_eq!(
            lock.try_unlock("w1", &phc, now),
            Err("Wrong password.".into())
        );
        assert_eq!(
            lock.try_unlock("w2", &phc, now),
            Err("Wrong password.".into())
        );
        let e = lock.try_unlock("w3", &phc, now).unwrap_err();
        assert_eq!(
            e,
            "Wrong password. Please wait 1 second before trying again."
        );
        // During the wait even the right password is refused, unchecked.
        now += 500;
        let e = lock.try_unlock("right", &phc, now).unwrap_err();
        assert!(e.starts_with("Please wait 1 second"), "{e}");
        assert_eq!(lock.failures(), 3);
        now += 500;
        let e = lock.try_unlock("w4", &phc, now).unwrap_err();
        assert!(e.contains("wait 2 seconds"), "{e}");
        now += 300;
        assert!(lock
            .try_unlock("right", &phc, now)
            .unwrap_err()
            .contains("2 seconds"));
        assert_eq!(lock.wait_ms(now), 1700);
        now += 1700;
        assert_eq!(lock.try_unlock("right", &phc, now), Ok(()));
        assert_eq!(lock.failures(), 0);
        assert_eq!(lock.wait_ms(now), 0);
        // A clock that goes backwards does not panic.
        let _ = lock.try_unlock("w", &phc, 0);
        let _ = lock.wait_ms(0);
    }

    #[test]
    fn idle_time_is_reasonable() {
        // Just checks the call works; the value depends on the user.
        let _ = idle_ms();
    }
}
