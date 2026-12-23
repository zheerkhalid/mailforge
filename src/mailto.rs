//! `mailto:` links: parsing them (RFC 6068) and, if the user opts in,
//! offering MailForge to Windows as an email app.
//!
//! Windows 10 and 11 do not let a program make itself the default; it can
//! only register as a candidate ("Registered Applications"), after which the
//! user picks MailForge in Settings > Apps > Default apps. Everything is
//! written under `HKEY_CURRENT_USER`, so no administrator rights are needed.

use crate::reg;
use std::path::Path;

const PROG_ID: &str = "MailForge.mailto";
const CLASSES_KEY: &str = "Software\\Classes\\MailForge.mailto";
const CLIENT_KEY: &str = "Software\\Clients\\Mail\\MailForge";
const CAPABILITIES_KEY: &str = "Software\\Clients\\Mail\\MailForge\\Capabilities";
const REGISTERED_APPS_KEY: &str = "Software\\RegisteredApplications";
const APP_NAME: &str = "MailForge";

/// The registry values that make MailForge selectable as the email app:
/// `(subkey under HKCU, value name ("" = default value), data)`.
pub fn registration_plan(exe: &Path) -> Vec<(String, String, String)> {
    let exe = exe.display().to_string();
    let icon = format!("\"{exe}\",0");
    let open = format!("\"{exe}\" \"%1\"");
    let v = |k: &str, n: &str, d: &str| (k.to_owned(), n.to_owned(), d.to_owned());
    vec![
        // The URL handler the capabilities point at.
        v(CLASSES_KEY, "", "URL:MailTo Protocol"),
        v(CLASSES_KEY, "URL Protocol", ""),
        v(CLASSES_KEY, "FriendlyTypeName", "MailForge mailto link"),
        v(&format!("{CLASSES_KEY}\\DefaultIcon"), "", &icon),
        v(&format!("{CLASSES_KEY}\\shell\\open\\command"), "", &open),
        // The mail client entry.
        v(CLIENT_KEY, "", APP_NAME),
        v(&format!("{CLIENT_KEY}\\DefaultIcon"), "", &icon),
        v(
            &format!("{CLIENT_KEY}\\shell\\open\\command"),
            "",
            &format!("\"{exe}\""),
        ),
        v(CAPABILITIES_KEY, "ApplicationName", APP_NAME),
        v(
            CAPABILITIES_KEY,
            "ApplicationDescription",
            "A private, local-first email client.",
        ),
        v(CAPABILITIES_KEY, "ApplicationIcon", &icon),
        v(
            &format!("{CAPABILITIES_KEY}\\URLAssociations"),
            "mailto",
            PROG_ID,
        ),
        // Makes the capabilities visible to Default apps.
        v(REGISTERED_APPS_KEY, APP_NAME, CAPABILITIES_KEY),
    ]
}

/// Tells Explorer that file and link associations changed.
fn notify_shell() {
    use windows::Win32::UI::Shell::{SHChangeNotify, SHCNE_ASSOCCHANGED, SHCNF_IDLIST};
    // SAFETY: the documented call with no item pointers.
    unsafe { SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, None, None) };
}

/// Registers MailForge as a candidate email app for the current user. Only
/// call this when the user asks for it.
pub fn register(exe: &Path) -> Result<(), String> {
    for (key, name, data) in registration_plan(exe) {
        reg::set_string(&key, &name, &data)?;
    }
    notify_shell();
    Ok(())
}

/// Removes everything [`register`] wrote.
pub fn unregister() -> Result<(), String> {
    reg::delete_value(REGISTERED_APPS_KEY, APP_NAME)?;
    reg::delete_tree(CLIENT_KEY)?;
    reg::delete_tree(CLASSES_KEY)?;
    notify_shell();
    Ok(())
}

/// Is MailForge registered as a candidate email app (by any copy)?
pub fn is_registered() -> bool {
    reg::get_string(REGISTERED_APPS_KEY, APP_NAME).as_deref() == Some(CAPABILITIES_KEY)
        && reg::get_string(&format!("{CLASSES_KEY}\\shell\\open\\command"), "").is_some()
}

/// Opens Settings > Default apps, on MailForge's own page where Windows
/// supports that (Windows 11), so the user can choose it for email.
pub fn open_default_apps_settings() -> Result<(), String> {
    // Not open_url: that only passes on web and mailto links.
    crate::sys::shell_execute("open", &format!("ms-settings:defaultapps?registeredAppUser={APP_NAME}"), "")
        .or_else(|_| crate::sys::shell_execute("open", "ms-settings:defaultapps", ""))
}

// --------------------------------------------------------------------------------------
// Parsing
// --------------------------------------------------------------------------------------

/// A parsed `mailto:` link.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mailto {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    /// Line breaks are `\n`.
    pub body: String,
    pub in_reply_to: String,
}

/// Longest link accepted; real ones are far shorter.
const MAX_URL: usize = 256 * 1024;

/// Decodes `%XX` escapes as UTF-8. Broken escapes are kept as written, and
/// invalid UTF-8 becomes U+FFFD. `+` stays a plus sign.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Splits an address list at commas that are not inside quotes or `<>`.
fn split_addresses(list: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut angle) = (false, false);
    let mut escaped = false;
    for ch in list.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if quoted => {
                escaped = true;
                cur.push(ch);
            }
            '"' => {
                quoted = !quoted;
                cur.push(ch);
            }
            '<' if !quoted => {
                angle = true;
                cur.push(ch);
            }
            '>' if !quoted => {
                angle = false;
                cur.push(ch);
            }
            ',' | ';' if !quoted && !angle => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter()
        .map(|a| a.trim().to_owned())
        // Must look like an address, and must not smuggle in header lines.
        .filter(|a| a.contains('@') && !a.chars().any(char::is_control) && a.len() <= 998)
        .collect()
}

/// One-line header text: line breaks and other control characters become
/// spaces.
fn single_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Parses a `mailto:` link (RFC 6068). Returns `None` if it is not one.
///
/// Only `to`, `cc`, `bcc`, `subject`, `body` and `in-reply-to` are used;
/// anything else (such as `attach` or `from`) is ignored so a link cannot
/// attach files or change the sender.
pub fn parse_mailto(url: &str) -> Option<Mailto> {
    let url = url.trim();
    if url.len() > MAX_URL {
        return None;
    }
    let scheme = url.get(..7)?;
    if !scheme.eq_ignore_ascii_case("mailto:") {
        return None;
    }
    let rest = &url[7..];
    // A fragment has no meaning in mailto; '#' in text must be %23.
    let rest = rest.split('#').next().unwrap_or("");
    let (path, query) = match rest.split_once('?') {
        Some((p, q)) => (p, q),
        None => (rest, ""),
    };
    let mut m = Mailto {
        to: split_addresses(&percent_decode(path)),
        ..Default::default()
    };
    let (mut have_subject, mut have_body, mut have_reply) = (false, false, false);
    for pair in query.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        let name = percent_decode(name).trim().to_ascii_lowercase();
        let value = percent_decode(value);
        match name.as_str() {
            "to" => m.to.extend(split_addresses(&value)),
            "cc" => m.cc.extend(split_addresses(&value)),
            "bcc" => m.bcc.extend(split_addresses(&value)),
            "subject" if !have_subject => {
                m.subject = single_line(&value);
                have_subject = true;
            }
            "body" if !have_body => {
                m.body = value.replace("\r\n", "\n").replace('\r', "\n");
                have_body = true;
            }
            "in-reply-to" if !have_reply => {
                m.in_reply_to = single_line(&value);
                have_reply = true;
            }
            _ => {}
        }
    }
    Some(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn plan_has_every_value() {
        let exe = PathBuf::from(r"C:\Program Files\MailForge\MailForge.exe");
        let plan = registration_plan(&exe);
        let get = |k: &str, n: &str| {
            plan.iter()
                .find(|(pk, pn, _)| pk == k && pn == n)
                .map(|(_, _, d)| d.as_str())
        };
        assert_eq!(get(CLASSES_KEY, ""), Some("URL:MailTo Protocol"));
        assert_eq!(get(CLASSES_KEY, "URL Protocol"), Some(""));
        assert_eq!(
            get(r"Software\Classes\MailForge.mailto\shell\open\command", ""),
            Some(r#""C:\Program Files\MailForge\MailForge.exe" "%1""#)
        );
        assert_eq!(
            get(r"Software\Classes\MailForge.mailto\DefaultIcon", ""),
            Some(r#""C:\Program Files\MailForge\MailForge.exe",0"#)
        );
        assert_eq!(
            get(r"Software\Clients\Mail\MailForge", ""),
            Some("MailForge")
        );
        assert_eq!(
            get(
                r"Software\Clients\Mail\MailForge\Capabilities",
                "ApplicationName"
            ),
            Some("MailForge")
        );
        assert!(get(
            r"Software\Clients\Mail\MailForge\Capabilities",
            "ApplicationDescription"
        )
        .is_some());
        assert_eq!(
            get(
                r"Software\Clients\Mail\MailForge\Capabilities\URLAssociations",
                "mailto"
            ),
            Some("MailForge.mailto")
        );
        assert_eq!(
            get(r"Software\RegisteredApplications", "MailForge"),
            Some(r"Software\Clients\Mail\MailForge\Capabilities")
        );
        // Everything stays in the user's own part of the registry.
        assert!(plan.iter().all(|(k, _, _)| k.starts_with("Software\\")));
        assert!(plan.iter().all(|(k, _, _)| !k.contains("HKEY")));
    }

    #[test]
    fn simple_links() {
        let m = parse_mailto("mailto:dara@example.test").unwrap();
        assert_eq!(m.to, vec!["dara@example.test"]);
        assert_eq!(m.subject, "");
        let m = parse_mailto("MAILTO:a@example.test,b@example.test?Subject=Hi&CC=c@example.test")
            .unwrap();
        assert_eq!(m.to, vec!["a@example.test", "b@example.test"]);
        assert_eq!(m.cc, vec!["c@example.test"]);
        assert_eq!(m.subject, "Hi");
        let m =
            parse_mailto("mailto:?to=a@example.test&to=b@example.test&bcc=c@example.test").unwrap();
        assert_eq!(m.to, vec!["a@example.test", "b@example.test"]);
        assert_eq!(m.bcc, vec!["c@example.test"]);
    }

    #[test]
    fn percent_encoding_and_plus() {
        let m = parse_mailto(
            "mailto:dara%40example.test?subject=1+1%3D2%20ok&body=line%201%0D%0Aline%202%0Aend",
        )
        .unwrap();
        assert_eq!(m.to, vec!["dara@example.test"]);
        assert_eq!(m.subject, "1+1=2 ok", "+ is not a space in mailto");
        assert_eq!(m.body, "line 1\nline 2\nend");
        // Address list with an encoded comma.
        let m = parse_mailto("mailto:a@example.test%2Cb@example.test").unwrap();
        assert_eq!(m.to, vec!["a@example.test", "b@example.test"]);
        // Quoted local part with a comma stays one address.
        let m = parse_mailto("mailto:%22x,y%22@example.test").unwrap();
        assert_eq!(m.to, vec!["\"x,y\"@example.test"]);
        let m = parse_mailto("mailto:?to=Dara%20%3Cdara@example.test%3E").unwrap();
        assert_eq!(m.to, vec!["Dara <dara@example.test>"]);
        let m = parse_mailto("mailto:a@example.test?in-reply-to=%3C123@example.test%3E").unwrap();
        assert_eq!(m.in_reply_to, "<123@example.test>");
    }

    #[test]
    fn kurdish_subject() {
        // "سڵاو هاوڕێ" (hello friend) in Sorani, percent-encoded UTF-8.
        let url = "mailto:hawre@example.test?subject=%D8%B3%DA%B5%D8%A7%D9%88%20%D9%87%D8%A7%D9%88%DA%95%DB%8E&body=%D8%A8%DB%95%D8%AE%DB%8E%D8%B1%D8%A8%DB%8E%DB%8C%D8%AA";
        let m = parse_mailto(url).unwrap();
        assert_eq!(m.subject, "سڵاو هاوڕێ");
        assert_eq!(m.body, "بەخێربێیت");
        // Already-decoded Unicode in the link also works.
        let m = parse_mailto("mailto:hawre@example.test?subject=سڵاو").unwrap();
        assert_eq!(m.subject, "سڵاو");
    }

    #[test]
    fn dangerous_and_unknown_headers_are_ignored() {
        let m = parse_mailto(
            "mailto:a@example.test?attach=C:%5CUsers%5Csecret.txt&attachment=x&from=boss@example.test&x-evil=1&subject=Hi%0D%0ABcc:%20spy@example.test",
        )
        .unwrap();
        assert_eq!(m.to, vec!["a@example.test"]);
        assert!(m.cc.is_empty() && m.bcc.is_empty());
        assert_eq!(
            m.subject, "Hi  Bcc: spy@example.test",
            "no header injection"
        );
        // Header line breaks inside an address drop that address.
        let m = parse_mailto("mailto:a@example.test%0D%0ABcc:spy@example.test").unwrap();
        assert!(m.to.is_empty());
        // First subject wins.
        let m = parse_mailto("mailto:?subject=one&subject=two").unwrap();
        assert_eq!(m.subject, "one");
    }

    #[test]
    fn garbage_does_not_panic() {
        assert_eq!(parse_mailto(""), None);
        assert_eq!(parse_mailto("http://example.test"), None);
        assert_eq!(parse_mailto("mail"), None);
        assert_eq!(parse_mailto("مەیڵ"), None);
        assert_eq!(parse_mailto("mailto:"), Some(Mailto::default()));
        let m = parse_mailto("mailto:%?%=%&=&&subject=%E2%82&body=%ZZ%4").unwrap();
        assert!(m.to.is_empty());
        assert_eq!(m.subject, "\u{FFFD}");
        assert_eq!(m.body, "%ZZ%4");
        let m = parse_mailto("mailto:not-an-address?subject=x#frag").unwrap();
        assert!(m.to.is_empty());
        assert_eq!(m.subject, "x");
        assert!(parse_mailto(&format!("mailto:{}", "a".repeat(MAX_URL))).is_none());
        for s in [
            "mailto:%",
            "mailto:%F",
            "mailto:%%%",
            "mailto:?=",
            "mailto:\u{0}",
        ] {
            let _ = parse_mailto(s);
        }
    }
}
