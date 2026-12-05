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
    if lower.contains("535") || lower.contains("534") || lower.contains("authentication") || lower.contains("credentials")
        // A refused XOAUTH2 token comes back as a 334 error challenge, which
        // lettre reports as an unexpected challenge.
        || lower.contains("does not expect a challenge")
    {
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
}
