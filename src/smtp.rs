//! Sending mail over SMTP submission (STARTTLS on 587, implicit TLS on 465)
//! with lettre. The message bytes are built elsewhere and sent unchanged.

use crate::account::{Security, Server};
use lettre::address::Envelope;
use lettre::transport::smtp::authentication::{Credentials as LCred, Mechanism};
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{Address, SmtpTransport, Transport};
use std::time::Duration;

/// How to sign in to a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credentials {
    Password { user: String, password: String },
    OAuth { user: String, token: String },
    /// No sign-in (local relays).
    None,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendErrorKind {
    /// The user name, password or token was refused.
    Auth,
    /// The server refused the message or a recipient: retrying will not help.
    Rejected,
    /// Network or temporary server trouble: retry later.
    Temporary,
    /// The whole message had been handed over when the connection broke,
    /// before the server said whether it took it: it may have been sent.
    /// Sending it again automatically could deliver it twice.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendError {
    pub kind: SendErrorKind,
    pub message: String,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

fn transport(server: &Server, creds: &Credentials) -> Result<SmtpTransport, SendError> {
    if server.security == Security::Plain && !server.plain_allowed() {
        return Err(SendError { kind: SendErrorKind::Rejected, message: "Unencrypted connections are only allowed to this computer.".into() });
    }
    let tls_params = || {
        TlsParameters::builder(server.host.clone())
            .dangerous_accept_invalid_certs(server.accept_invalid_certs)
            .dangerous_accept_invalid_hostnames(server.accept_invalid_certs)
            .build_native()
            .map_err(|e| SendError { kind: SendErrorKind::Temporary, message: format!("Could not set up TLS: {e}") })
    };
    let tls = match server.security {
        Security::Tls => Tls::Wrapper(tls_params()?),
        Security::StartTls => Tls::Required(tls_params()?),
        Security::Plain => Tls::None,
    };
    let mut b = SmtpTransport::builder_dangerous(server.host.clone())
        .port(server.port)
        .tls(tls)
        .timeout(Some(Duration::from_secs(60)))
        .hello_name(ClientId::Domain("localhost".into()));
    match creds {
        Credentials::Password { user, password } => {
            b = b.credentials(LCred::new(user.clone(), password.clone())).authentication(vec![Mechanism::Plain, Mechanism::Login]);
        }
        Credentials::OAuth { user, token } => {
            b = b.credentials(LCred::new(user.clone(), token.clone())).authentication(vec![Mechanism::Xoauth2]);
        }
        Credentials::None => {}
    }
    Ok(b.build())
}

fn classify(e: lettre::transport::smtp::Error) -> SendError {
    let text = e.to_string();
    let lower = text.to_lowercase();
    let auth = match e.status().map(u16::from) {
        // The answer's text may say anything ("message 535 refused"): only
        // the code counts. 454 is a temporary failure to check a password.
        Some(code) => matches!(code, 530 | 534 | 535 | 538),
        // A refused XOAUTH2 token comes back as a 334 error challenge, which
        // lettre reports as an unexpected challenge.
        None => lower.contains("authentication") || lower.contains("credentials") || lower.contains("does not expect a challenge"),
    };
    if auth {
        return SendError { kind: SendErrorKind::Auth, message: format!("The outgoing server refused the sign-in: {text}") };
    }
    if e.is_permanent() {
        return SendError { kind: SendErrorKind::Rejected, message: format!("The server refused the message: {text}") };
    }
    SendError { kind: SendErrorKind::Temporary, message: format!("Could not send right now: {text}") }
}

/// Sends `raw` from `from` to every address in `recipients`.
pub fn send(server: &Server, creds: &Credentials, from: &str, recipients: &[String], raw: &[u8]) -> Result<(), SendError> {
    let rejected = |m: String| SendError { kind: SendErrorKind::Rejected, message: m };
    let from_addr: Address = from.trim().parse().map_err(|_| rejected(format!("\"{from}\" is not a valid sender address.")))?;
    let mut to = Vec::new();
    for r in recipients {
        let a: Address = r.trim().parse().map_err(|_| rejected(format!("\"{r}\" is not a valid email address.")))?;
        if !to.contains(&a) {
            to.push(a);
        }
    }
    if to.is_empty() {
        return Err(rejected("Add at least one recipient.".into()));
    }
    let envelope = Envelope::new(Some(from_addr), to).map_err(|e| rejected(e.to_string()))?;
    let t = transport(server, creds)?;
    t.send_raw(&envelope, raw).map(|_| ()).map_err(classify)
}

/// Sends like [`send`], but calls `before_commit` once everything except
/// the end of the message has been accepted: from that moment on the server
/// may deliver the message even if the connection then breaks. If
/// `before_commit` returns false (the state could not be recorded), nothing
/// is sent. A broken connection after that point is reported as
/// [`SendErrorKind::Unknown`].
pub fn send_tracked(server: &Server, creds: &Credentials, from: &str, recipients: &[String], raw: &[u8], before_commit: &mut dyn FnMut() -> bool) -> Result<(), SendError> {
    use lettre::transport::smtp::client::SmtpConnection;
    use lettre::transport::smtp::commands::{Data, Mail, Rcpt};
    use lettre::transport::smtp::extension::{Extension, MailBodyParameter, MailParameter};
    use lettre::transport::smtp::response::Severity;
    let rejected = |m: String| SendError { kind: SendErrorKind::Rejected, message: m };
    let temporary = |m: String| SendError { kind: SendErrorKind::Temporary, message: m };
    let from_addr: Address = from.trim().parse().map_err(|_| rejected(format!("\"{from}\" is not a valid sender address.")))?;
    let mut to: Vec<Address> = Vec::new();
    for r in recipients {
        let a: Address = r.trim().parse().map_err(|_| rejected(format!("\"{r}\" is not a valid email address.")))?;
        if !to.contains(&a) {
            to.push(a);
        }
    }
    if to.is_empty() {
        return Err(rejected("Add at least one recipient.".into()));
    }
    if server.security == Security::Plain && !server.plain_allowed() {
        return Err(rejected("Unencrypted connections are only allowed to this computer.".into()));
    }
    let tls = || {
        TlsParameters::builder(server.host.clone())
            .dangerous_accept_invalid_certs(server.accept_invalid_certs)
            .dangerous_accept_invalid_hostnames(server.accept_invalid_certs)
            .build_native()
            .map_err(|e| temporary(format!("Could not set up TLS: {e}")))
    };
    let hello = ClientId::Domain("localhost".into());
    let wrapper = if server.security == Security::Tls { Some(tls()?) } else { None };
    let mut conn = SmtpConnection::connect((server.host.as_str(), server.port), Some(Duration::from_secs(60)), &hello, wrapper.as_ref(), None).map_err(classify)?;
    if server.security == Security::StartTls {
        conn.starttls(&tls()?, &hello).map_err(classify)?;
    }
    match creds {
        Credentials::Password { user, password } => {
            conn.auth(&[Mechanism::Plain, Mechanism::Login], &LCred::new(user.clone(), password.clone())).map_err(classify)?;
        }
        Credentials::OAuth { user, token } => {
            conn.auth(&[Mechanism::Xoauth2], &LCred::new(user.clone(), token.clone())).map_err(classify)?;
        }
        Credentials::None => {}
    }
    let mut options = Vec::new();
    if !from_addr.to_string().is_ascii() || to.iter().any(|a| !a.to_string().is_ascii()) {
        if !conn.server_info().supports_feature(Extension::SmtpUtfEight) {
            conn.abort();
            return Err(rejected("The server does not accept addresses with international letters (SMTPUTF8).".into()));
        }
        options.push(MailParameter::SmtpUtfEight);
    }
    if !raw.is_ascii() {
        if !conn.server_info().supports_feature(Extension::EightBitMime) {
            conn.abort();
            return Err(rejected("The server does not accept 8-bit messages (8BITMIME).".into()));
        }
        options.push(MailParameter::Body(MailBodyParameter::EightBitMime));
    }
    let step = |conn: &mut SmtpConnection, r: Result<lettre::transport::smtp::response::Response, lettre::transport::smtp::Error>| {
        r.map_err(|e| {
            conn.abort();
            classify(e)
        })
    };
    let r = conn.command(Mail::new(Some(from_addr), options));
    step(&mut conn, r)?;
    for a in to {
        let r = conn.command(Rcpt::new(a, Vec::new()));
        step(&mut conn, r)?;
    }
    let r = conn.command(Data);
    let r = step(&mut conn, r)?;
    if r.code().severity != Severity::PositiveIntermediate {
        conn.abort();
        return Err(temporary(format!("Could not send right now: unexpected reply {}", r.code())));
    }
    if !before_commit() {
        conn.abort();
        return Err(temporary("Could not record the sending state; the message was not sent.".into()));
    }
    match conn.message(raw) {
        Ok(r) if r.code().severity == Severity::PositiveCompletion => {
            let _ = conn.quit();
            Ok(())
        }
        // A 4xx or 5xx answer: the server did not take the message.
        Err(e) if e.is_transient() || e.is_permanent() => Err(classify(e)),
        Ok(r) => Err(SendError { kind: SendErrorKind::Unknown, message: format!("The server gave an unexpected answer ({}) after the message", r.code()) }),
        Err(e) => {
            conn.abort();
            Err(SendError { kind: SendErrorKind::Unknown, message: format!("The connection broke after the message was handed over: {e}") })
        }
    }
}

/// Connects and signs in without sending anything (account setup check).
pub fn check(server: &Server, creds: &Credentials) -> Result<(), SendError> {
    let t = transport(server, creds)?;
    match t.test_connection() {
        Ok(true) => Ok(()),
        Ok(false) => Err(SendError { kind: SendErrorKind::Temporary, message: "The outgoing server did not answer.".into() }),
        Err(e) => Err(classify(e)),
    }
}

/// Every envelope recipient of a message (To, Cc and Bcc).
pub fn envelope_recipients(p: &crate::mime::Parsed) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for m in p.to.iter().chain(p.cc.iter()).chain(p.bcc.iter()) {
        let e = m.email.trim().to_string();
        if !e.is_empty() && !v.iter().any(|x| x.eq_ignore_ascii_case(&e)) {
            v.push(e);
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testserver::{FakeOptions, FakeServer};

    fn local(port: u16) -> Server {
        Server { host: "127.0.0.1".into(), port, security: Security::Plain, username: "alice@example.test".into(), ..Default::default() }
    }

    #[test]
    fn sends_through_the_local_fake_server() {
        let srv = FakeServer::start(FakeOptions::default());
        srv.add_user("alice@example.test", "pw-alice");
        srv.add_user("bob@example.test", "pw-bob");
        let raw = b"From: alice@example.test\r\nTo: bob@example.test\r\nSubject: hi\r\n\r\nHello Bob\r\n.leading dot\r\n";
        let creds = Credentials::Password { user: "alice@example.test".into(), password: "pw-alice".into() };
        check(&local(srv.smtp_port), &creds).expect("check");
        send(&local(srv.smtp_port), &creds, "alice@example.test", &["bob@example.test".into(), "carol@example.test".into()], raw).expect("send");
        let sent = srv.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].to.len(), 2);
        assert_eq!(sent[0].auth_user.as_deref(), Some("alice@example.test"));
        let inbox = srv.messages("bob@example.test", "INBOX");
        assert_eq!(inbox.len(), 1);
        assert!(String::from_utf8_lossy(&inbox[0].raw).contains("\r\n.leading dot"), "dot-stuffing round trip");
    }

    #[test]
    fn wrong_password_is_an_auth_error() {
        let srv = FakeServer::start(FakeOptions::default());
        srv.add_user("alice@example.test", "pw-alice");
        let creds = Credentials::Password { user: "alice@example.test".into(), password: "nope".into() };
        let e = send(&local(srv.smtp_port), &creds, "alice@example.test", &["bob@example.test".into()], b"Subject: x\r\n\r\nx").unwrap_err();
        assert_eq!(e.kind, SendErrorKind::Auth, "{e}");
    }

    #[test]
    fn oauth_token_is_used() {
        let srv = FakeServer::start(FakeOptions { oauth_token: Some("tok-123".into()), ..Default::default() });
        srv.add_user("alice@example.test", "pw");
        let creds = Credentials::OAuth { user: "alice@example.test".into(), token: "tok-123".into() };
        send(&local(srv.smtp_port), &creds, "alice@example.test", &["bob@example.test".into()], b"Subject: x\r\n\r\nx").expect("xoauth2");
        let bad = Credentials::OAuth { user: "alice@example.test".into(), token: "expired".into() };
        let e = send(&local(srv.smtp_port), &bad, "alice@example.test", &["bob@example.test".into()], b"Subject: x

x").unwrap_err();
        assert_eq!(e.kind, SendErrorKind::Auth, "{e}");
    }

    #[test]
    fn bad_addresses_and_remote_plain_are_refused() {
        let creds = Credentials::None;
        assert_eq!(send(&local(1), &creds, "not an address", &["b@example.test".into()], b"x").unwrap_err().kind, SendErrorKind::Rejected);
        assert_eq!(send(&local(1), &creds, "a@example.test", &[], b"x").unwrap_err().kind, SendErrorKind::Rejected);
        let remote = Server { host: "smtp.example.test".into(), port: 25, security: Security::Plain, ..Default::default() };
        assert_eq!(send(&remote, &creds, "a@example.test", &["b@example.test".into()], b"x").unwrap_err().kind, SendErrorKind::Rejected);
    }

    /// Answers every connection the same way, `reply` to the given command.
    fn scripted(command: &'static str, reply: &'static str) -> u16 {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut w = s.try_clone().unwrap();
                let mut r = BufReader::new(s);
                let _ = w.write_all(b"220 test\r\n");
                let mut line = String::new();
                while r.read_line(&mut line).unwrap_or(0) > 0 {
                    let up = line.to_ascii_uppercase();
                    let answer = if up.starts_with(command) {
                        reply
                    } else if up.starts_with("EHLO") {
                        "250-test\r\n250 AUTH PLAIN"
                    } else if up.starts_with("AUTH") {
                        "235 ok"
                    } else {
                        "250 ok"
                    };
                    let _ = w.write_all(format!("{answer}\r\n").as_bytes());
                    line.clear();
                }
            }
        });
        port
    }

    #[test]
    fn the_code_decides_what_an_error_means() {
        let creds = Credentials::Password { user: "alice@example.test".into(), password: "pw".into() };
        let kind = |port| send(&local(port), &creds, "alice@example.test", &["bob@example.test".into()], b"Subject: x\r\n\r\nx\r\n").unwrap_err().kind;
        assert_eq!(kind(scripted("AUTH", "535 5.7.8 no")), SendErrorKind::Auth);
        assert_eq!(kind(scripted("AUTH", "454 4.7.0 Temporary authentication failure")), SendErrorKind::Temporary);
        assert_eq!(kind(scripted("RCPT", "550 5.1.1 no user 535 here, authentication not the matter")), SendErrorKind::Rejected);
        assert_eq!(kind(scripted("RCPT", "451 4.7.1 greylisted")), SendErrorKind::Temporary);
    }
}
