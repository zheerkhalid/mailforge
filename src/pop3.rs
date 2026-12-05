//! POP3 (RFC 1939) with STLS and implicit TLS: downloads new messages into
//! the account's local Inbox, optionally leaving them on the server.

use crate::account::{Account, AuthStyle, Security, Server};
use crate::store::{self, NewMessage, Role, Store};
use crate::sync::SyncError;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

enum Conn {
    Plain(TcpStream),
    Tls(Box<native_tls::TlsStream<TcpStream>>),
    Closed,
}

impl Read for Conn {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(b),
            Conn::Tls(s) => s.read(b),
            Conn::Closed => Ok(0),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(b),
            Conn::Tls(s) => s.write(b),
            Conn::Closed => Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "closed")),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
            Conn::Closed => Ok(()),
        }
    }
}

pub struct Client {
    r: BufReader<Conn>,
}

fn io(e: impl std::fmt::Display) -> SyncError {
    SyncError { message: format!("Could not reach the mail server: {e}"), auth: false, transient: true }
}

impl Client {
    pub fn connect(server: &Server) -> Result<Client, SyncError> {
        if server.security == Security::Plain && !server.plain_allowed() {
            return Err("Unencrypted connections are only allowed to this computer.".to_string().into());
        }
        let tcp = crate::imap::tcp_connect(&server.host, server.port, Duration::from_secs(20))?;
        tcp.set_read_timeout(Some(Duration::from_secs(90))).map_err(io)?;
        let stream = match server.security {
            Security::Tls => Conn::Tls(Box::new(crate::imap::tls_wrap(&server.host, tcp, server.accept_invalid_certs)?)),
            _ => Conn::Plain(tcp),
        };
        let mut c = Client { r: BufReader::new(stream) };
        c.ok_line()?;
        if server.security == Security::StartTls {
            c.cmd("STLS")?;
            // Data after the +OK came before encryption: possibly injected.
            if !c.r.buffer().is_empty() {
                return Err("The server sent unexpected data before encryption started. The connection was closed for safety.".to_string().into());
            }
            let Conn::Plain(tcp) = std::mem::replace(&mut c.r, BufReader::new(Conn::Closed)).into_inner() else {
                return Err("STLS failed.".to_string().into());
            };
            c.r = BufReader::new(Conn::Tls(Box::new(crate::imap::tls_wrap(&server.host, tcp, server.accept_invalid_certs)?)));
        }
        Ok(c)
    }

    fn line(&mut self) -> Result<String, SyncError> {
        let mut s = String::new();
        let n = self.r.read_line(&mut s).map_err(io)?;
        if n == 0 {
            return Err(io("the connection was closed"));
        }
        Ok(s.trim_end_matches(['\r', '\n']).to_string())
    }

    fn ok_line(&mut self) -> Result<String, SyncError> {
        let l = self.line()?;
        if let Some(rest) = l.strip_prefix("+OK") {
            Ok(rest.trim().to_string())
        } else {
            Err(format!("The server answered: {}", l.trim_start_matches("-ERR").trim()).into())
        }
    }

    fn cmd(&mut self, c: &str) -> Result<String, SyncError> {
        self.r.get_mut().write_all(format!("{c}\r\n").as_bytes()).map_err(io)?;
        self.ok_line()
    }

    /// Reads a multi-line answer (dot-stuffed, ending with ".").
    fn multi(&mut self) -> Result<Vec<u8>, SyncError> {
        let mut out = Vec::new();
        loop {
            let mut buf = Vec::new();
            let n = self.r.read_until(b'\n', &mut buf).map_err(io)?;
            if n == 0 {
                return Err(io("the connection was closed"));
            }
            let trimmed: &[u8] = buf.strip_suffix(b"\r\n").or_else(|| buf.strip_suffix(b"\n")).unwrap_or(&buf);
            if trimmed == b"." {
                return Ok(out);
            }
            let line = trimmed.strip_prefix(b".").unwrap_or(trimmed);
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
    }

    pub fn login(&mut self, user: &str, password: &str) -> Result<(), SyncError> {
        self.cmd(&format!("USER {user}"))?;
        self.cmd(&format!("PASS {password}")).map_err(|e| SyncError { auth: true, transient: false, message: format!("The server refused the sign-in: {}", e.message) })?;
        Ok(())
    }

    /// (message number, unique id).
    pub fn uidl(&mut self) -> Result<Vec<(u32, String)>, SyncError> {
        self.cmd("UIDL")?;
        let body = self.multi()?;
        Ok(String::from_utf8_lossy(&body)
            .lines()
            .filter_map(|l| {
                let mut w = l.split_whitespace();
                Some((w.next()?.parse().ok()?, w.next()?.to_string()))
            })
            .collect())
    }

    pub fn retr(&mut self, n: u32) -> Result<Vec<u8>, SyncError> {
        self.cmd(&format!("RETR {n}"))?;
        self.multi()
    }

    pub fn dele(&mut self, n: u32) -> Result<(), SyncError> {
        self.cmd(&format!("DELE {n}")).map(|_| ())
    }

    pub fn quit(&mut self) {
        let _ = self.cmd("QUIT");
    }
}

/// Downloads new messages. Returns the new local message ids.
pub fn sync(store: &Store, account: &Account) -> Result<Vec<i64>, SyncError> {
    if account.incoming.auth == AuthStyle::OAuth2 {
        return Err("POP3 accounts sign in with a password.".to_string().into());
    }
    let inbox = crate::actions::local_folder(store, account.id, Role::Inbox).ok_or_else(|| SyncError::from("Could not create the Inbox.".to_string()))?;
    let mut c = Client::connect(&account.incoming)?;
    let user = if account.incoming.username.is_empty() { account.email() } else { account.incoming.username.clone() };
    let pw = store.secret(&account.secret_key("password")).ok_or_else(|| SyncError { message: "Enter the password for this account.".into(), auth: true, transient: false })?;
    c.login(&user, &pw)?;
    store.conn.execute("CREATE TABLE IF NOT EXISTS pop3_seen (account_id INTEGER NOT NULL, uidl TEXT NOT NULL, seen INTEGER NOT NULL, PRIMARY KEY(account_id, uidl))", []).map_err(|e| e.to_string())?;
    let list = c.uidl()?;
    let mut new_ids = Vec::new();
    for (n, uidl) in &list {
        let known = store.conn.query_row("SELECT 1 FROM pop3_seen WHERE account_id=?1 AND uidl=?2", rusqlite::params![account.id, uidl], |_| Ok(())).is_ok();
        if known {
            continue;
        }
        let raw = c.retr(*n)?;
        let uid = store.max_uid(inbox) + 1;
        let (id, _) = store.insert_message(&NewMessage { account_id: account.id, folder_id: inbox, uid, flags: 0, keywords: &[], size: raw.len() as i64, internal_date: crate::util::now(), modseq: 0, raw: &raw, full: true })?;
        store.conn.execute("INSERT OR IGNORE INTO pop3_seen(account_id, uidl, seen) VALUES(?1, ?2, ?3)", rusqlite::params![account.id, uidl, crate::util::now()]).map_err(|e| e.to_string())?;
        if !account.sync.leave_on_server {
            c.dele(*n)?;
        }
        new_ids.push(id);
    }
    // Forget ids the server no longer has.
    let on_server: std::collections::HashSet<&str> = list.iter().map(|(_, u)| u.as_str()).collect();
    let seen: Vec<String> = store.strings(&format!("SELECT uidl FROM pop3_seen WHERE account_id={}", account.id));
    for u in seen {
        if !on_server.contains(u.as_str()) {
            let _ = store.conn.execute("DELETE FROM pop3_seen WHERE account_id=?1 AND uidl=?2", rusqlite::params![account.id, u]);
        }
    }
    c.quit();
    let _ = store::SEEN;
    Ok(new_ids)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{Identity, Kind};
    use crate::testserver::{FakeOptions, FakeServer};

    #[test]
    fn downloads_new_mail_once() {
        let srv = FakeServer::start(FakeOptions::default());
        srv.add_user("alice@example.test", "pw");
        srv.deliver("alice@example.test", "INBOX", b"From: bob@example.test\r\nSubject: one\r\n\r\n.dot line\r\nbody\r\n", &[]);
        srv.deliver("alice@example.test", "INBOX", b"From: bob@example.test\r\nSubject: two\r\n\r\nbody\r\n", &[]);
        let s = Store::open_temp("pop3").unwrap();
        let mut a = Account {
            name: "POP".into(),
            kind: Kind::Pop3,
            incoming: Server { host: "127.0.0.1".into(), port: srv.pop3_port, security: Security::Plain, username: "alice@example.test".into(), ..Default::default() },
            identities: vec![Identity { email: "alice@example.test".into(), ..Default::default() }],
            ..Default::default()
        };
        s.save_account(&mut a).unwrap();
        s.set_secret(&a.secret_key("password"), "pw").unwrap();
        let ids = sync(&s, &a).unwrap();
        assert_eq!(ids.len(), 2);
        let raw = s.raw(ids[0]).unwrap();
        assert!(String::from_utf8_lossy(&raw).contains("\r\n.dot line\r\n") || String::from_utf8_lossy(&s.raw(ids[1]).unwrap()).contains("\r\n.dot line\r\n"), "dot-unstuffing");
        assert!(sync(&s, &a).unwrap().is_empty(), "nothing new the second time");
        assert_eq!(srv.messages("alice@example.test", "INBOX").len(), 2, "left on the server");
        // Delete from the server after download.
        a.sync.leave_on_server = false;
        srv.deliver("alice@example.test", "INBOX", b"Subject: three\r\n\r\nx\r\n", &[]);
        assert_eq!(sync(&s, &a).unwrap().len(), 1);
        assert_eq!(srv.messages("alice@example.test", "INBOX").len(), 2);
        // Wrong password.
        s.set_secret(&a.secret_key("password"), "nope").unwrap();
        assert!(sync(&s, &a).unwrap_err().auth);
    }
}
