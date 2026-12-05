//! Leaving mailing lists: one-click (RFC 8058) or a message to the list's
//! unsubscribe address.

use std::time::Duration;

fn local(url: &str) -> bool {
    let rest = url.strip_prefix("http://").unwrap_or("");
    let host = rest.split(['/', ':']).next().unwrap_or("");
    host == "127.0.0.1" || host == "localhost"
}

/// Sends the one-click request. Only https (plain http only to this computer).
pub fn one_click(url: &str) -> Result<(), String> {
    if !url.starts_with("https://") && !local(url) {
        return Err("Only secure (https) unsubscribe links are used.".into());
    }
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(20)).redirects(0).user_agent(crate::oauth::APP_NAME).build();
    match agent.post(url).set("Content-Type", "application/x-www-form-urlencoded").send_string("List-Unsubscribe=One-Click") {
        Ok(r) if r.status() < 300 => Ok(()),
        Ok(r) => Err(format!("The list answered with {}.", r.status())),
        Err(ureq::Error::Status(code, _)) => Err(format!("The list answered with error {code}.")),
        Err(e) => Err(format!("Could not reach the list: {e}")),
    }
}

/// The message that asks a list to remove us.
pub fn request_message(account: &crate::account::Account, identity: usize, mailto: &str, now: i64) -> Result<crate::compose::Built, String> {
    let m = crate::mailto::parse_mailto(mailto).ok_or("The unsubscribe address is not valid.")?;
    if m.to.is_empty() {
        return Err("The unsubscribe address is empty.".into());
    }
    let mut d = crate::compose::new_draft(account, identity);
    d.to = m.to.join(", ");
    d.subject = if m.subject.is_empty() { "unsubscribe".into() } else { m.subject };
    d.text = if m.body.is_empty() { "unsubscribe".into() } else { m.body };
    d.html = None;
    crate::compose::build(&d, account, now, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn one_click_posts_the_form() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = vec![0u8; 4096];
            let mut got = Vec::new();
            while !String::from_utf8_lossy(&got).contains("One-Click") {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            String::from_utf8_lossy(&got).to_string()
        });
        one_click(&format!("http://127.0.0.1:{port}/u?id=7")).unwrap();
        let req = h.join().unwrap();
        assert!(req.starts_with("POST /u?id=7"));
        assert!(req.contains("List-Unsubscribe=One-Click"));
        assert!(one_click("http://lists.example.test/u").is_err());
    }

    #[test]
    fn request_message_goes_to_the_list() {
        let a = crate::account::Account { identities: vec![crate::account::Identity { name: "Me".into(), email: "me@example.test".into(), ..Default::default() }], ..Default::default() };
        let b = request_message(&a, 0, "mailto:leave@lists.example.test?subject=remove%20me", 1_700_000_000).unwrap();
        assert_eq!(b.recipients, vec!["leave@lists.example.test".to_string()]);
        assert!(String::from_utf8_lossy(&b.raw).contains("Subject: remove me"));
    }
}
