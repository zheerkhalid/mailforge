//! POP3 (RFC 1939) with STLS and implicit TLS: downloads new messages into
//! the account's local Inbox, optionally leaving them on the server.

use crate::account::{Account, AuthStyle, Security, Server};
use crate::store::{NewMessage, Role, Store};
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
    SyncError { message: format!("Could not reach the mail server: {e}"), auth: false, transient: true, refused: false }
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
            let message = format!("The server answered: {}", l.trim_start_matches("-ERR").trim());
            // "The mailbox is in use", "try again later" (RFC 2449, RFC 3206).
            let up = l.to_ascii_uppercase();
            let transient = ["[IN-USE]", "[SYS/", "[LOGIN-DELAY]"].iter().any(|c| up.contains(c));
            Err(SyncError { message, auth: false, transient, refused: !transient })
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
        self.cmd(&format!("PASS {password}")).map_err(|e| match e.refused {
            true => SyncError { auth: true, transient: false, refused: false, message: format!("The server refused the sign-in: {}", e.message) },
            // The network, or a busy mailbox: the password may well be right.
            false => e,
        })?;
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

    /// Ends the session; only now does the server delete what was marked.
    pub fn quit(&mut self) -> Result<(), SyncError> {
        self.cmd("QUIT").map(|_| ())
    }
}

/// Downloads new messages. Returns the new local message ids.
pub fn sync(store: &Store, account: &Account) -> Result<Vec<i64>, SyncError> {
    let mut ids = Vec::new();
    sync_into(store, account, &mut ids).map(|_| ids)
}

/// Like [`sync`], but the messages that arrived before an error are in `new_ids`.
pub fn sync_into(store: &Store, account: &Account, new_ids: &mut Vec<i64>) -> Result<(), SyncError> {
    if account.incoming.auth == AuthStyle::OAuth2 {
        return Err("POP3 accounts sign in with a password.".to_string().into());
    }
    let inbox = crate::actions::local_folder(store, account.id, Role::Inbox).ok_or_else(|| SyncError::from("Could not create the Inbox.".to_string()))?;
    let mut c = Client::connect(&account.incoming)?;
    let user = if account.incoming.username.is_empty() { account.email() } else { account.incoming.username.clone() };
    let pw = store.secret(&account.secret_key("password")).ok_or_else(|| SyncError { message: "Enter the password for this account.".into(), auth: true, transient: false, refused: false })?;
    c.login(&user, &pw)?;
    store.conn.execute("CREATE TABLE IF NOT EXISTS pop3_seen (account_id INTEGER NOT NULL, uidl TEXT NOT NULL, seen INTEGER NOT NULL, PRIMARY KEY(account_id, uidl))", []).map_err(|e| e.to_string())?;
    let list = c.uidl()?;
    if !account.sync.leave_on_server {
        // The copy here will be the only one: every change goes to the disk
        // before the server is told to delete the message.
        store.conn.execute_batch("PRAGMA synchronous=FULL").map_err(|e| e.to_string())?;
    }
    // `seen` is negative for a message that was downloaded to be removed from
    // the server, until the server confirmed it at the end of a session.
    let mut skipped = None;
    for (n, uidl) in &list {
        let seen: Option<i64> = store.conn.query_row("SELECT seen FROM pop3_seen WHERE account_id=?1 AND uidl=?2", rusqlite::params![account.id, uidl], |r| r.get(0)).ok();
        if let Some(seen) = seen {
            if seen < 0 && !account.sync.leave_on_server {
                c.dele(*n)?;
            }
            continue;
        }
        let raw = match c.retr(*n) {
            Ok(r) => r,
            // One message the server cannot hand out: the others still come.
            Err(e) if e.refused => {
                skipped = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };
        let uid = store.max_uid(inbox) + 1;
        let (id, _) = store.insert_message(&NewMessage { account_id: account.id, folder_id: inbox, uid, flags: 0, keywords: &[], size: raw.len() as i64, internal_date: crate::util::now(), modseq: 0, raw: &raw, full: true })?;
        new_ids.push(id);
        let seen = if account.sync.leave_on_server { crate::util::now() } else { -crate::util::now() };
        if !account.sync.leave_on_server {
            let blob = store.message(id).and_then(|m| m.blob).ok_or_else(|| SyncError::from("A message was not saved.".to_string()))?;
            store.sync_blob(&blob).map_err(|e| SyncError::from(format!("Could not save the message file: {e}")))?;
        }
        store.conn.execute("INSERT OR IGNORE INTO pop3_seen(account_id, uidl, seen) VALUES(?1, ?2, ?3)", rusqlite::params![account.id, uidl, seen]).map_err(|e| e.to_string())?;
        if !account.sync.leave_on_server {
            c.dele(*n)?;
        }
    }
    // Forget ids the server no longer has.
    let on_server: std::collections::HashSet<&str> = list.iter().map(|(_, u)| u.as_str()).collect();
    let seen: Vec<String> = store.strings(&format!("SELECT uidl FROM pop3_seen WHERE account_id={}", account.id));
    for u in seen {
        if !on_server.contains(u.as_str()) {
            let _ = store.conn.execute("DELETE FROM pop3_seen WHERE account_id=?1 AND uidl=?2", rusqlite::params![account.id, u]);
        }
    }
    c.quit()?;
    match skipped {
        Some(e) => Err(SyncError { message: format!("A message could not be downloaded. {}", e.message), ..e }),
        None => Ok(()),
    }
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

    /// Serves one message; `quit` decides how QUIT is answered.
    #[test]
    fn a_delete_the_server_never_confirmed_is_repeated() {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::{Arc, Mutex};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let log = Arc::new(Mutex::new(Vec::<String>::new()));
        let log2 = log.clone();
        std::thread::spawn(move || {
            for (i, s) in l.incoming().flatten().enumerate() {
                let mut w = s.try_clone().unwrap();
                let mut r = BufReader::new(s);
                let _ = w.write_all(b"+OK\r\n");
                let mut line = String::new();
                while r.read_line(&mut line).unwrap_or(0) > 0 {
                    let up = line.trim().to_ascii_uppercase();
                    log2.lock().unwrap().push(format!("{i} {up}"));
                    let cmd = up.split(' ').next().unwrap_or("").to_string();
                    let answer = match cmd.as_str() {
                        // The first session breaks before the end.
                        "QUIT" if i == 0 => break,
                        "PASS" if i == 1 => "-ERR [IN-USE] mailbox busy\r\n",
                        "UIDL" => "+OK\r\n1 abc\r\n.\r\n",
                        "LIST" => "+OK\r\n1 20\r\n.\r\n",
                        "STAT" => "+OK 1 20\r\n",
                        "CAPA" => "+OK\r\nUIDL\r\nUSER\r\n.\r\n",
                        "RETR" => "+OK\r\nSubject: x\r\n\r\nx\r\n.\r\n",
                        _ => "+OK\r\n",
                    };
                    let _ = w.write_all(answer.as_bytes());
                    line.clear();
                }
            }
        });
        let s = Store::open_temp("pop3-del").unwrap();
        let mut a = Account {
            name: "POP".into(),
            kind: Kind::Pop3,
            incoming: Server { host: "127.0.0.1".into(), port, security: Security::Plain, username: "alice@example.test".into(), ..Default::default() },
            identities: vec![Identity { email: "alice@example.test".into(), ..Default::default() }],
            ..Default::default()
        };
        a.sync.leave_on_server = false;
        s.save_account(&mut a).unwrap();
        s.set_secret(&a.secret_key("password"), "pw").unwrap();
        let mut ids = Vec::new();
        assert!(sync_into(&s, &a, &mut ids).is_err());
        assert_eq!(ids.len(), 1, "what arrived before the error is reported");
        // A busy mailbox is not a wrong password.
        let e = sync(&s, &a).unwrap_err();
        assert!(e.transient && !e.auth, "{e:?}");
        assert!(sync(&s, &a).unwrap().is_empty(), "not downloaded twice");
        let log = log.lock().unwrap();
        assert!(log.iter().any(|l| l == "0 DELE 1") && log.iter().any(|l| l == "2 DELE 1"), "{log:?}");
        assert_eq!(log.iter().filter(|l| l.contains("RETR")).count(), 1);
    }
}
