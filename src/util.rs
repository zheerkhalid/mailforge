//! Small helpers shared by every part of the program: time, sizes, text.

use std::time::{SystemTime, UNIX_EPOCH};

/// Unix seconds, now.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Unix milliseconds, now.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// (year, month 1-12, day 1-31) for a day count since 1970-01-01.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Days since 1970-01-01 for a civil date.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Unix seconds for a UTC date and time.
pub fn timestamp(y: i64, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> i64 {
    days_from_civil(y, mo, d) * 86_400 + (h * 3600 + mi * 60 + s) as i64
}

pub const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
pub const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

/// Broken-down local time for `ts` with the given offset from UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Civil {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    /// 0 = Thursday (1970-01-01 was a Thursday); see [`WEEKDAYS`].
    pub weekday: usize,
}

pub fn civil(ts: i64, offset: i64) -> Civil {
    let t = ts + offset;
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    Civil {
        year,
        month,
        day,
        hour: secs / 3600,
        minute: secs / 60 % 60,
        second: secs % 60,
        weekday: days.rem_euclid(7) as usize,
    }
}

/// A short date for message lists: "14:05" today, "Mon 14:05" this week,
/// "3 Nov" this year, otherwise "3 Nov 2024".
pub fn short_date(ts: i64, now: i64, offset: i64) -> String {
    if ts <= 0 {
        return String::new();
    }
    let c = civil(ts, offset);
    let n = civil(now, offset);
    let day = (ts + offset).div_euclid(86_400);
    let today = (now + offset).div_euclid(86_400);
    if day == today {
        format!("{:02}:{:02}", c.hour, c.minute)
    } else if (0..6).contains(&(today - day)) {
        format!("{} {:02}:{:02}", WEEKDAYS[c.weekday], c.hour, c.minute)
    } else if c.year == n.year {
        format!("{} {}", c.day, MONTHS[(c.month - 1) as usize])
    } else {
        format!("{} {} {}", c.day, MONTHS[(c.month - 1) as usize], c.year)
    }
}

/// "Mon 3 Nov 2026, 14:05".
pub fn long_date(ts: i64, offset: i64) -> String {
    if ts <= 0 {
        return String::new();
    }
    let c = civil(ts, offset);
    format!(
        "{} {} {} {}, {:02}:{:02}",
        WEEKDAYS[c.weekday],
        c.day,
        MONTHS[(c.month - 1) as usize],
        c.year,
        c.hour,
        c.minute
    )
}

/// Days from a weekday (0 = Thursday, see [`WEEKDAYS`]) to the next `target`
/// day; a week from today when it is that day already.
pub fn days_until(weekday: usize, target: usize) -> i64 {
    match (target as i64 - weekday as i64).rem_euclid(7) {
        0 => 7,
        n => n,
    }
}

/// Reads a date and time the user typed: "2026-12-24 18:30", "24.12.2026
/// 18:30", "24/12/2026" (08:00 then) or just "18:30" (the next time the clock
/// shows it). Returns local wall-clock seconds; `now` is local as well.
pub fn parse_when(text: &str, now: i64) -> Option<i64> {
    let text: String = text.chars().map(|c| if c == 'T' { ' ' } else { c }).collect();
    let (mut date, mut time) = (None, None);
    for w in crate::search::normalize(&text).split([' ', ',']).filter(|w| !w.is_empty()) {
        if let Some((h, m)) = w.split_once(':') {
            let (h, m): (i64, i64) = (h.parse().ok()?, m.parse().ok()?);
            if time.is_some() || !(0..24).contains(&h) || !(0..60).contains(&m) {
                return None;
            }
            time = Some(h * 3600 + m * 60);
            continue;
        }
        let parts: Vec<u32> = w.split(['-', '.', '/']).map(|p| p.parse().ok()).collect::<Option<_>>()?;
        let &[a, b, c] = parts.as_slice() else { return None };
        let (y, mo, d) = if a > 31 { (a, b, c) } else { (c, b, a) };
        if date.is_some() || !(1970..=2200).contains(&y) || !(1..=12).contains(&mo) || d == 0 {
            return None;
        }
        let days = days_from_civil(y as i64, mo, d);
        // 31 February would silently become March.
        if civil_from_days(days) != (y as i64, mo, d) {
            return None;
        }
        date = Some(days * 86_400);
    }
    match (date, time) {
        (Some(d), t) => Some(d + t.unwrap_or(8 * 3600)),
        (None, Some(t)) => {
            let at = now - now.rem_euclid(86_400) + t;
            Some(if at > now { at } else { at + 86_400 })
        }
        (None, None) => None,
    }
}

/// RFC 5322 date: "Mon, 03 Nov 2026 14:05:00 +0100".
pub fn rfc2822(ts: i64, offset: i64) -> String {
    let c = civil(ts, offset);
    let sign = if offset < 0 { '-' } else { '+' };
    let off = offset.abs();
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} {}{:02}{:02}",
        WEEKDAYS[c.weekday],
        c.day,
        MONTHS[(c.month - 1) as usize],
        c.year,
        c.hour,
        c.minute,
        c.second,
        sign,
        off / 3600,
        off / 60 % 60
    )
}

/// "1.4 MB", "820 KB", "12 bytes".
pub fn human_size(bytes: u64) -> String {
    const K: f64 = 1024.0;
    let b = bytes as f64;
    if b < K {
        format!("{bytes} bytes")
    } else if b < K * K {
        format!("{:.0} KB", b / K)
    } else if b < K * K * K {
        format!("{:.1} MB", b / K / K)
    } else {
        format!("{:.2} GB", b / K / K / K)
    }
}

/// Escapes text for use inside HTML.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Random bytes from the operating system.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    if getrandom::getrandom(&mut v).is_err() {
        // Extremely unlikely; fall back to a time-seeded mix.
        let mut x = now_ms() as u64 ^ 0x9E37_79B9_7F4A_7C15;
        for b in v.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
    }
    v
}

/// A random lowercase hex string of `n` bytes.
pub fn random_hex(n: usize) -> String {
    random_bytes(n).iter().map(|b| format!("{b:02x}")).collect()
}

/// Lowercase hex of bytes.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Cuts `s` to at most `max` characters, adding "…" when cut.
pub fn ellipsize(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Collapses runs of whitespace into single spaces and trims.
pub fn squash_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for c in s.chars() {
        if c.is_whitespace() || c == '\u{200b}' || c == '\u{00ad}' || c == '\u{034f}' {
            space = true;
        } else {
            if space && !out.is_empty() {
                out.push(' ');
            }
            space = false;
            out.push(c);
        }
    }
    out
}

/// The domain part of an address, lowercased.
pub fn domain_of(addr: &str) -> String {
    addr.rsplit_once('@')
        .map(|(_, d)| d.trim().trim_end_matches('>').to_ascii_lowercase())
        .unwrap_or_default()
}

/// A rough check for "looks like an e-mail address".
pub fn looks_like_email(s: &str) -> bool {
    let s = s.trim();
    match s.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !s.contains(char::is_whitespace)
                && !domain.contains('@')
        }
        None => false,
    }
}

/// Unicode bidirectional formatting characters (LRE…RLO, LRI…PDI, LRM, RLM, ALM).
pub fn is_bidi_control(c: char) -> bool {
    matches!(c as u32, 0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C)
}

/// A file name that is safe on Windows.
pub fn safe_file_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        // Bidirectional controls make "photo<RLO>gpj.exe" look like "photoexe.jpg".
        .filter(|c| !is_bidi_control(*c))
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if (c as u32) < 32 || c as u32 == 0x7f => '_',
            c => c,
        })
        .collect();
    // Windows drops trailing dots and spaces: "run.exe. " is run.exe.
    out = out.trim().trim_end_matches(['.', ' ']).to_string();
    if out.is_empty() {
        out = "attachment".into();
    }
    // Device names are reserved with any extension, also with spaces before
    // the dot ("CON .txt") and with superscript digits (COM¹).
    let stem = out.split('.').next().unwrap_or("").trim_end().to_uppercase();
    const RESERVED: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    let numbered = |p: &str| {
        stem.strip_prefix(p).is_some_and(|d| {
            let mut ch = d.chars();
            matches!((ch.next(), ch.next()), (Some('0'..='9' | '¹' | '²' | '³'), None))
        })
    };
    if RESERVED.contains(&stem.as_str()) || numbered("COM") || numbered("LPT") {
        out.insert(0, '_');
    }
    let out = ellipsize_bytes(&out, 180);
    // Cutting can leave a trailing dot or space again.
    match out.trim_end_matches(['.', ' ']) {
        "" => "attachment".into(),
        t => t.to_string(),
    }
}

fn ellipsize_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    // Keep the extension.
    let (stem, ext) = match s.rfind('.') {
        Some(i) if s.len() - i <= 12 => (&s[..i], &s[i..]),
        _ => (s, ""),
    };
    let mut cut = max.saturating_sub(ext.len());
    while !stem.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{}", &stem[..cut], ext)
}

/// Whether text contains right-to-left letters (Arabic script, Hebrew…).
pub fn has_rtl(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c as u32, 0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF))
}

/// Whether the first strong letter of `s` is right-to-left.
pub fn starts_rtl(s: &str) -> bool {
    for c in s.chars() {
        let u = c as u32;
        if matches!(u, 0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF) {
            return true;
        }
        if c.is_alphabetic() {
            return false;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip() {
        for days in [-1000i64, 0, 1, 59, 365, 10_000, 20_000, 21_000] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(timestamp(2026, 12, 5, 0, 0, 0), 1_796_428_800);
        let c = civil(timestamp(2026, 12, 5, 13, 4, 5), 0);
        assert_eq!((c.year, c.month, c.day, c.hour, c.minute, c.second), (2026, 12, 5, 13, 4, 5));
        assert_eq!(WEEKDAYS[c.weekday], "Sat");
        assert_eq!(rfc2822(timestamp(2026, 12, 5, 13, 4, 5), 3600), "Sat, 05 Dec 2026 14:04:05 +0100");
    }

    #[test]
    fn short_dates() {
        let now = timestamp(2026, 12, 5, 15, 0, 0);
        assert_eq!(short_date(timestamp(2026, 12, 5, 9, 30, 0), now, 0), "09:30");
        assert_eq!(short_date(timestamp(2026, 12, 3, 9, 30, 0), now, 0), "Thu 09:30");
        assert_eq!(short_date(timestamp(2026, 2, 3, 9, 30, 0), now, 0), "3 Feb");
        assert_eq!(short_date(timestamp(2024, 2, 3, 9, 30, 0), now, 0), "3 Feb 2024");
    }

    #[test]
    fn text_helpers() {
        assert_eq!(human_size(512), "512 bytes");
        assert_eq!(human_size(2048), "2 KB");
        assert_eq!(human_size(1_572_864), "1.5 MB");
        assert_eq!(html_escape("<a href=\"x\">&</a>"), "&lt;a href=&quot;x&quot;&gt;&amp;&lt;/a&gt;");
        assert_eq!(squash_ws("  a \n\t b  "), "a b");
        assert_eq!(ellipsize("abcdef", 4), "abc…");
        assert_eq!(domain_of("Alice <alice@Example.TEST>"), "example.test");
        assert!(looks_like_email("alice@example.test"));
        assert!(!looks_like_email("alice@example"));
        assert!(!looks_like_email("al ice@example.test"));
        assert_eq!(safe_file_name("a/b:c?.pdf"), "a_b_c_.pdf");
        assert_eq!(safe_file_name("CON.txt"), "_CON.txt");
        assert_eq!(safe_file_name("con .txt"), "_con .txt");
        assert_eq!(safe_file_name("COM¹.log"), "_COM¹.log");
        assert_eq!(safe_file_name("LPT0"), "_LPT0");
        assert_eq!(safe_file_name("CONOUT$"), "_CONOUT$");
        assert_eq!(safe_file_name("COMMON.txt"), "COMMON.txt");
        assert_eq!(safe_file_name("COM10.txt"), "COM10.txt");
        assert_eq!(safe_file_name("run.exe. . "), "run.exe");
        assert_eq!(safe_file_name("photo\u{202E}gpj.exe"), "photogpj.exe");
        assert_eq!(safe_file_name("x.txt:Zone.Identifier:$DATA"), "x.txt_Zone.Identifier_$DATA");
        assert_eq!(safe_file_name("..\\..\\evil.dll"), ".._.._evil.dll");
        assert_eq!(safe_file_name("../../etc/passwd"), ".._.._etc_passwd");
        assert_eq!(safe_file_name("..."), "attachment");
        assert_eq!(safe_file_name(""), "attachment");
        assert!(has_rtl("سڵاو"));
        assert!(starts_rtl("  سڵاو hello"));
        assert!(!starts_rtl("hello سڵاو"));
        assert_eq!(random_hex(8).len(), 16);
    }

    #[test]
    fn next_weekday() {
        // Weekdays count from Thursday: Monday is 4, Saturday 2.
        assert_eq!(days_until(4, 4), 7, "on a Monday, next Monday is a week away");
        assert_eq!(days_until(3, 4), 1);
        assert_eq!(days_until(5, 4), 6);
        assert_eq!(days_until(0, 2), 2);
        assert_eq!(days_until(2, 2), 7);
    }

    #[test]
    fn typed_dates_and_times() {
        let now = timestamp(2026, 12, 23, 17, 0, 0);
        let at = |y, m, d, h, mi| Some(timestamp(y, m, d, h, mi, 0));
        assert_eq!(parse_when("2026-12-24 18:30", now), at(2026, 12, 24, 18, 30));
        assert_eq!(parse_when("2026-12-24T18:30", now), at(2026, 12, 24, 18, 30));
        assert_eq!(parse_when(" 24.12.2026  18:30 ", now), at(2026, 12, 24, 18, 30));
        assert_eq!(parse_when("24/12/2026", now), at(2026, 12, 24, 8, 0));
        assert_eq!(parse_when("18:30", now), at(2026, 12, 23, 18, 30));
        assert_eq!(parse_when("08:00", now), at(2026, 12, 24, 8, 0), "already past today");
        for bad in ["", "tomorrow", "2026-02-31 10:00", "2026-13-01", "25:00", "10:60", "2026-12-24 18:30 19:30", "1-2", "-1:30"] {
            assert_eq!(parse_when(bad, now), None, "{bad}");
        }
    }
}
