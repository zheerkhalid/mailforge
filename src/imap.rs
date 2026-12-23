//! A blocking IMAP client (RFC 3501 / 9051) with the extensions a modern
//! client needs: IDLE, CONDSTORE/QRESYNC, UIDPLUS, MOVE, SPECIAL-USE,
//! LITERAL+, ENABLE and SASL PLAIN/XOAUTH2.
//!
//! Responses are read with a small, tolerant tokenizer that understands the
//! generic IMAP grammar (atoms, quoted strings, literals, parenthesised
//! lists, NIL), so unknown server extensions never break parsing; only the
//! responses the program uses are interpreted.

use crate::account::{Security, Server};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    /// Network trouble: retry later.
    Io,
    /// The server refused the user name, password or token.
    Auth,
    /// The server answered NO or BAD.
    Refused,
    /// The server sent something that makes no sense.
    Protocol,
    /// TLS problem (certificate, handshake).
    Tls,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    pub message: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Error {
        Error { kind, message: message.into() }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Error {
        let msg = match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "The server did not answer in time.".to_string(),
            std::io::ErrorKind::ConnectionRefused => "The server refused the connection.".to_string(),
            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted => "The server closed the connection.".to_string(),
            _ => format!("Network error: {e}"),
        };
        Error::new(ErrorKind::Io, msg)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

// ----------------------------------------------------------------------------
// Modified UTF-7 (RFC 3501 5.1.3) for mailbox names
// ----------------------------------------------------------------------------

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

pub fn utf7_encode(s: &str) -> String {
    let mut out = String::new();
    let mut pending: Vec<u16> = Vec::new();
    let flush = |pending: &mut Vec<u16>, out: &mut String| {
        if pending.is_empty() {
            return;
        }
        let bytes: Vec<u8> = pending.iter().flat_map(|u| u.to_be_bytes()).collect();
        out.push('&');
        for chunk in bytes.chunks(3) {
            let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            let chars = match chunk.len() {
                1 => 2,
                2 => 3,
                _ => 4,
            };
            for i in 0..chars {
                out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
        out.push('-');
        pending.clear();
    };
    for c in s.chars() {
        if (' '..='~').contains(&c) {
            flush(&mut pending, &mut out);
            if c == '&' {
                out.push_str("&-");
            } else {
                out.push(c);
            }
        } else {
            let mut buf = [0u16; 2];
            pending.extend_from_slice(c.encode_utf16(&mut buf));
        }
    }
    flush(&mut pending, &mut out);
    out
}

pub fn utf7_decode(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '&' {
            out.push(c);
            continue;
        }
        let mut b64 = String::new();
        for d in chars.by_ref() {
            if d == '-' {
                break;
            }
            b64.push(d);
        }
        if b64.is_empty() {
            out.push('&');
            continue;
        }
        let mut bits: u32 = 0;
        let mut nbits = 0;
        let mut bytes = Vec::new();
        for ch in b64.bytes() {
            let Some(v) = B64.iter().position(|x| *x == ch) else { continue };
            bits = (bits << 6) | v as u32;
            nbits += 6;
            if nbits >= 8 {
                nbits -= 8;
                bytes.push((bits >> nbits) as u8);
                bits &= (1 << nbits) - 1;
            }
        }
        let units: Vec<u16> = bytes.chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        out.push_str(&String::from_utf16_lossy(&units));
    }
    out
}

// ----------------------------------------------------------------------------
// Tokens
// ----------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    Atom(String),
    /// Quoted string or literal.
    Str(Vec<u8>),
    List(Vec<Val>),
    Nil,
}

impl Val {
    pub fn text(&self) -> String {
        match self {
            Val::Atom(a) => a.clone(),
            Val::Str(s) => String::from_utf8_lossy(s).to_string(),
            Val::List(_) | Val::Nil => String::new(),
        }
    }
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            Val::Str(s) => Some(s),
            Val::Atom(a) => Some(a.as_bytes()),
            _ => None,
        }
    }
    pub fn list(&self) -> &[Val] {
        match self {
            Val::List(l) => l,
            _ => &[],
        }
    }
    pub fn num(&self) -> Option<u64> {
        match self {
            Val::Atom(a) => a.parse().ok(),
            Val::Str(s) => std::str::from_utf8(s).ok()?.parse().ok(),
            _ => None,
        }
    }
}

/// Tokenizes one complete response (literals inline as `{n}\r\n<bytes>`).
pub fn tokenize(data: &[u8]) -> Vec<Val> {
    let mut pos = 0;
    let mut stack: Vec<Vec<Val>> = vec![Vec::new()];
    while pos < data.len() {
        let c = data[pos];
        match c {
            b' ' | b'\r' | b'\n' => pos += 1,
            b'(' => {
                stack.push(Vec::new());
                pos += 1;
            }
            b')' => {
                pos += 1;
                if stack.len() > 1 {
                    let l = stack.pop().unwrap_or_default();
                    if let Some(top) = stack.last_mut() {
                        top.push(Val::List(l));
                    }
                }
            }
            b'"' => {
                pos += 1;
                let mut s = Vec::new();
                while pos < data.len() && data[pos] != b'"' {
                    if data[pos] == b'\\' && pos + 1 < data.len() {
                        pos += 1;
                    }
                    s.push(data[pos]);
                    pos += 1;
                }
                pos += 1;
                if let Some(top) = stack.last_mut() {
                    top.push(Val::Str(s));
                }
            }
            b'{' => {
                let end = data[pos..].iter().position(|b| *b == b'}').map(|e| pos + e);
                let lit = end.and_then(|e| {
                    let n: usize = std::str::from_utf8(&data[pos + 1..e]).ok()?.trim_end_matches('+').parse().ok()?;
                    let mut start = e + 1;
                    if data.get(start) == Some(&b'\r') {
                        start += 1;
                    }
                    if data.get(start) == Some(&b'\n') {
                        start += 1;
                    }
                    Some((start, n))
                });
                match lit {
                    Some((start, n)) => {
                        let stop = (start + n).min(data.len());
                        if let Some(top) = stack.last_mut() {
                            top.push(Val::Str(data[start..stop].to_vec()));
                        }
                        pos = stop;
                    }
                    None => {
                        // Not a literal after all: treat as an atom.
                        let (atom, next) = read_atom(data, pos);
                        if let Some(top) = stack.last_mut() {
                            top.push(Val::Atom(atom));
                        }
                        pos = next;
                    }
                }
            }
            _ => {
                let (atom, next) = read_atom(data, pos);
                if let Some(top) = stack.last_mut() {
                    if atom.eq_ignore_ascii_case("NIL") {
                        top.push(Val::Nil);
                    } else {
                        top.push(Val::Atom(atom));
                    }
                }
                pos = next.max(pos + 1);
            }
        }
    }
    while stack.len() > 1 {
        let l = stack.pop().unwrap_or_default();
        if let Some(top) = stack.last_mut() {
            top.push(Val::List(l));
        }
    }
    stack.pop().unwrap_or_default()
}

/// An atom; brackets (`BODY[HEADER.FIELDS (A B)]`) may contain spaces.
fn read_atom(data: &[u8], mut pos: usize) -> (String, usize) {
    let start = pos;
    let mut depth = 0;
    while pos < data.len() {
        let c = data[pos];
        if c == b'[' {
            depth += 1;
        } else if c == b']' && depth > 0 {
            depth -= 1;
        } else if depth == 0 && (c == b' ' || c == b'(' || c == b')' || c == b'\r' || c == b'\n') {
            break;
        }
        pos += 1;
    }
    (String::from_utf8_lossy(&data[start..pos]).to_string(), pos)
}

// ----------------------------------------------------------------------------
// Responses
// ----------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fetch {
    pub seq: u32,
    pub uid: Option<u32>,
    pub flags: Option<Vec<String>>,
    pub modseq: Option<u64>,
    pub size: Option<u64>,
    pub internal_date: Option<i64>,
    /// BODY[] / RFC822.
    pub body: Option<Vec<u8>>,
    /// BODY[HEADER…] / RFC822.HEADER.
    pub header: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Untagged {
    Capability(Vec<String>),
    /// OK / NO / BAD / PREAUTH / BYE with an optional [code].
    Status { kind: String, code: Option<String>, text: String },
    Exists(u32),
    Recent(u32),
    Expunge(u32),
    Fetch(Fetch),
    Flags(Vec<String>),
    List { flags: Vec<String>, delim: String, name: String },
    StatusItems { name: String, items: Vec<(String, u64)> },
    Search { ids: Vec<u32>, modseq: Option<u64> },
    Vanished { earlier: bool, uids: Vec<u32> },
    Enabled(Vec<String>),
    Other(String),
}

/// Parses "05-Dec-2026 13:04:05 +0000".
pub fn parse_internal_date(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, rest) = s.split_once(' ')?;
    let mut d = date.trim().split('-');
    let day: u32 = d.next()?.trim().parse().ok()?;
    let mon = d.next()?;
    let month = crate::util::MONTHS.iter().position(|m| m.eq_ignore_ascii_case(mon))? as u32 + 1;
    let year: i64 = d.next()?.parse().ok()?;
    let mut r = rest.split_whitespace();
    let time = r.next()?;
    let zone = r.next().unwrap_or("+0000");
    let t: Vec<u32> = time.split(':').filter_map(|x| x.parse().ok()).collect();
    if t.len() != 3 {
        return None;
    }
    let ts = crate::util::timestamp(year, month, day, t[0], t[1], t[2]);
    let sign = if zone.starts_with('-') { -1 } else { 1 };
    let z = zone.trim_start_matches(['+', '-']);
    let zh: i64 = z.get(0..2)?.parse().ok()?;
    let zm: i64 = z.get(2..4)?.parse().ok()?;
    Some(ts - sign * (zh * 3600 + zm * 60))
}

/// Formats a date for APPEND: "05-Dec-2026 13:04:05 +0000".
pub fn format_internal_date(ts: i64) -> String {
    let c = crate::util::civil(ts, 0);
    format!("{:02}-{}-{} {:02}:{:02}:{:02} +0000", c.day, crate::util::MONTHS[(c.month - 1) as usize], c.year, c.hour, c.minute, c.second)
}

/// Expands a sequence set like "1:3,7,9:*" (max = value of "*").
pub fn parse_set(s: &str, max: u32) -> Vec<u32> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let mut it = part.split(':');
        let a = it.next().unwrap_or("");
        let b = it.next();
        let num = |x: &str| if x == "*" { Some(max) } else { x.parse::<u32>().ok() };
        match (num(a), b.map(num)) {
            (Some(x), None) => out.push(x),
            (Some(x), Some(Some(y))) => {
                let (lo, hi) = if x <= y { (x, y) } else { (y, x) };
                if hi - lo > 5_000_000 {
                    continue;
                }
                out.extend(lo..=hi);
            }
            _ => {}
        }
    }
    out
}

/// Compresses UIDs into a set: [1,2,3,7] -> "1:3,7".
pub fn make_set(uids: &[u32]) -> String {
    let mut v: Vec<u32> = uids.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let start = v[i];
        let mut end = start;
        while i + 1 < v.len() && v[i + 1] == end + 1 {
            i += 1;
            end = v[i];
        }
        out.push(if start == end { start.to_string() } else { format!("{start}:{end}") });
        i += 1;
    }
    out.join(",")
}

fn status_code(rest: &str) -> (Option<String>, String) {
    let rest = rest.trim_start();
    if let Some(r) = rest.strip_prefix('[') {
        if let Some(end) = r.find(']') {
            return (Some(r[..end].to_string()), r[end + 1..].trim().to_string());
        }
    }
    (None, rest.to_string())
}

fn parse_fetch(seq: u32, items: &[Val]) -> Fetch {
    let mut f = Fetch { seq, ..Default::default() };
    let mut i = 0;
    while i + 1 < items.len() {
        let key = items[i].text().to_ascii_uppercase();
        let v = &items[i + 1];
        match key.as_str() {
            "UID" => f.uid = v.num().map(|n| n as u32),
            "FLAGS" => f.flags = Some(v.list().iter().map(|x| x.text()).collect()),
            "MODSEQ" => f.modseq = v.list().first().and_then(|x| x.num()).or(v.num()),
            "RFC822.SIZE" => f.size = v.num(),
            "INTERNALDATE" => f.internal_date = parse_internal_date(&v.text()),
            "RFC822" | "BODY[]" => f.body = v.bytes().map(|b| b.to_vec()),
            "RFC822.HEADER" => f.header = v.bytes().map(|b| b.to_vec()),
            k if k.starts_with("BODY[]<") => f.body = v.bytes().map(|b| b.to_vec()),
            k if k.starts_with("BODY[HEADER") => f.header = v.bytes().map(|b| b.to_vec()),
            _ => {}
        }
        i += 2;
    }
    f
}

pub fn parse_untagged(data: &[u8]) -> Untagged {
    // data starts after "* ".
    let line_end = data.iter().position(|b| *b == b'\r' || *b == b'\n').unwrap_or(data.len());
    let first_line = String::from_utf8_lossy(&data[..line_end]).to_string();
    let mut words = first_line.splitn(3, ' ');
    let w1 = words.next().unwrap_or("").to_string();
    let w1u = w1.to_ascii_uppercase();
    match w1u.as_str() {
        "OK" | "NO" | "BAD" | "PREAUTH" | "BYE" => {
            let rest = first_line[w1.len()..].to_string();
            let (code, text) = status_code(&rest);
            return Untagged::Status { kind: w1u, code, text };
        }
        "CAPABILITY" => return Untagged::Capability(first_line.split_whitespace().skip(1).map(|s| s.to_ascii_uppercase()).collect()),
        "ENABLED" => return Untagged::Enabled(first_line.split_whitespace().skip(1).map(|s| s.to_ascii_uppercase()).collect()),
        _ => {}
    }
    let toks = tokenize(data);
    let head = toks.first().map(|v| v.text().to_ascii_uppercase()).unwrap_or_default();
    match head.as_str() {
        "FLAGS" => Untagged::Flags(toks.get(1).map(|l| l.list().iter().map(|x| x.text()).collect()).unwrap_or_default()),
        "LIST" | "LSUB" | "XLIST" => {
            let flags = toks.get(1).map(|l| l.list().iter().map(|x| x.text()).collect()).unwrap_or_default();
            let delim = match toks.get(2) {
                Some(Val::Nil) | None => String::new(),
                Some(v) => v.text(),
            };
            let name = toks.get(3).map(|v| v.text()).unwrap_or_default();
            Untagged::List { flags, delim, name }
        }
        "STATUS" => {
            let name = toks.get(1).map(|v| v.text()).unwrap_or_default();
            let l = toks.get(2).map(|v| v.list().to_vec()).unwrap_or_default();
            let items = l.chunks(2).filter_map(|c| Some((c.first()?.text().to_ascii_uppercase(), c.get(1)?.num()?))).collect();
            Untagged::StatusItems { name, items }
        }
        "SEARCH" => {
            let mut ids = Vec::new();
            let mut modseq = None;
            for t in &toks[1..] {
                match t {
                    Val::List(l) => {
                        if l.first().map(|x| x.text().eq_ignore_ascii_case("MODSEQ")).unwrap_or(false) {
                            modseq = l.get(1).and_then(|x| x.num());
                        }
                    }
                    v => {
                        if let Some(n) = v.num() {
                            ids.push(n as u32);
                        }
                    }
                }
            }
            Untagged::Search { ids, modseq }
        }
        "ESEARCH" => {
            // * ESEARCH (TAG "a") UID ALL 1:3,5
            let mut ids = Vec::new();
            let mut i = 0;
            while i < toks.len() {
                if toks[i].text().eq_ignore_ascii_case("ALL") {
                    if let Some(v) = toks.get(i + 1) {
                        ids = parse_set(&v.text(), u32::MAX).into_iter().collect();
                    }
                }
                i += 1;
            }
            Untagged::Search { ids, modseq: None }
        }
        "VANISHED" => {
            let earlier = matches!(toks.get(1), Some(Val::List(l)) if l.first().map(|x| x.text().eq_ignore_ascii_case("EARLIER")).unwrap_or(false));
            let set = toks.last().map(|v| v.text()).unwrap_or_default();
            Untagged::Vanished { earlier, uids: parse_set(&set, u32::MAX) }
        }
        _ => {
            // "<n> EXISTS" and friends.
            let n: Option<u32> = head.parse().ok();
            let kind = toks.get(1).map(|v| v.text().to_ascii_uppercase()).unwrap_or_default();
            match (n, kind.as_str()) {
                (Some(n), "EXISTS") => Untagged::Exists(n),
                (Some(n), "RECENT") => Untagged::Recent(n),
                (Some(n), "EXPUNGE") => Untagged::Expunge(n),
                (Some(n), "FETCH") => Untagged::Fetch(parse_fetch(n, toks.get(2).map(|v| v.list()).unwrap_or(&[]))),
                _ => Untagged::Other(first_line),
            }
        }
    }
}

// ----------------------------------------------------------------------------
// Connection
// ----------------------------------------------------------------------------

enum Stream {
    Plain(TcpStream),
    Tls(Box<native_tls::TlsStream<TcpStream>>),
    None,
}

impl Stream {
    fn tcp(&self) -> Option<&TcpStream> {
        match self {
            Stream::Plain(s) => Some(s),
            Stream::Tls(t) => Some(t.get_ref()),
            Stream::None => None,
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(buf),
            Stream::Tls(t) => t.read(buf),
            Stream::None => Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "closed")),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.write(buf),
            Stream::Tls(t) => t.write(buf),
            Stream::None => Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "closed")),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Plain(s) => s.flush(),
            Stream::Tls(t) => t.flush(),
            Stream::None => Ok(()),
        }
    }
}

/// Opens a TCP connection, trying every address of the host.
pub fn tcp_connect(host: &str, port: u16, timeout: Duration) -> std::result::Result<TcpStream, Error> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|_| Error::new(ErrorKind::Io, format!("The server name \"{host}\" could not be found.")))?
        .collect();
    let mut last = Error::new(ErrorKind::Io, format!("Could not reach {host}:{port}."));
    for a in addrs {
        match TcpStream::connect_timeout(&a, timeout) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last = Error::from(e),
        }
    }
    Err(last)
}

pub fn tls_wrap(host: &str, tcp: TcpStream, accept_invalid: bool) -> std::result::Result<native_tls::TlsStream<TcpStream>, Error> {
    let connector = native_tls::TlsConnector::builder()
        .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
        .danger_accept_invalid_certs(accept_invalid)
        .danger_accept_invalid_hostnames(accept_invalid)
        .build()
        .map_err(|e| Error::new(ErrorKind::Tls, format!("Could not start TLS: {e}")))?;
    connector.connect(host, tcp).map_err(|e| {
        let text = e.to_string();
        let msg = if text.to_lowercase().contains("certificate") || text.contains("0x800B") {
            format!("The server's certificate is not trusted ({text}). If this is your own server, you can allow its certificate in the account settings.")
        } else {
            format!("The secure connection failed: {text}")
        };
        Error::new(ErrorKind::Tls, msg)
    })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mailbox {
    /// Decoded name.
    pub name: String,
    /// Name as sent by the server (modified UTF-7).
    pub raw: String,
    pub delim: String,
    pub flags: Vec<String>,
}

impl Mailbox {
    pub fn has_flag(&self, f: &str) -> bool {
        self.flags.iter().any(|x| x.eq_ignore_ascii_case(f))
    }

    /// The special-use role, if the server says.
    pub fn role(&self) -> crate::store::Role {
        use crate::store::Role;
        if self.name.eq_ignore_ascii_case("INBOX") {
            return Role::Inbox;
        }
        for (flag, role) in [("\\Sent", Role::Sent), ("\\Drafts", Role::Drafts), ("\\Trash", Role::Trash), ("\\Junk", Role::Junk), ("\\Spam", Role::Junk), ("\\Archive", Role::Archive), ("\\All", Role::All), ("\\AllMail", Role::All), ("\\Flagged", Role::Flagged), ("\\Starred", Role::Flagged)] {
            if self.has_flag(flag) {
                return role;
            }
        }
        crate::store::guess_role(&self.name)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Selected {
    pub name: String,
    pub exists: u32,
    pub uidvalidity: u32,
    pub uidnext: u32,
    pub highestmodseq: u64,
    pub read_only: bool,
    /// From QRESYNC: UIDs expunged since the known modseq.
    pub vanished: Vec<u32>,
    /// From QRESYNC: messages changed since the known modseq.
    pub changed: Vec<Fetch>,
    pub permanent_keywords: bool,
}

/// What an IDLE wait ended with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdleEnd {
    /// The mailbox changed (new mail, flags, expunge).
    Changed,
    /// The time ran out; nothing happened.
    Timeout,
    /// The caller asked to stop.
    Stopped,
}

pub struct Client {
    stream: Stream,
    buf: Vec<u8>,
    tag: u32,
    pub caps: Vec<String>,
    pub enabled: Vec<String>,
    /// Untagged responses that arrived while running commands.
    pub pending: Vec<Untagged>,
    pub selected: Option<Selected>,
    host: String,
    /// Optional protocol log (passwords and tokens are never written).
    pub log: Option<Box<dyn FnMut(&str) + Send>>,
}

impl Client {
    /// Connects and reads the greeting; with STARTTLS, upgrades first.
    pub fn connect(server: &Server, timeout: Duration) -> Result<Client> {
        if server.security == Security::Plain && !server.plain_allowed() {
            return Err(Error::new(ErrorKind::Tls, "Unencrypted connections are only allowed to this computer."));
        }
        let tcp = tcp_connect(&server.host, server.port, timeout)?;
        tcp.set_read_timeout(Some(Duration::from_secs(90)))?;
        tcp.set_write_timeout(Some(Duration::from_secs(90)))?;
        let stream = match server.security {
            Security::Tls => Stream::Tls(Box::new(tls_wrap(&server.host, tcp, server.accept_invalid_certs)?)),
            _ => Stream::Plain(tcp),
        };
        let mut c = Client { stream, buf: Vec::new(), tag: 0, caps: Vec::new(), enabled: Vec::new(), pending: Vec::new(), selected: None, host: server.host.clone(), log: None };
        let greeting = c.read_response()?;
        let text = String::from_utf8_lossy(&greeting).to_string();
        if !text.starts_with("* OK") && !text.starts_with("* PREAUTH") {
            return Err(Error::new(ErrorKind::Protocol, format!("The server did not greet as an IMAP server: {}", text.trim())));
        }
        if let Untagged::Status { code: Some(code), .. } = parse_untagged(&greeting[2..]) {
            if code.to_ascii_uppercase().starts_with("CAPABILITY ") {
                c.caps = code.split_whitespace().skip(1).map(|s| s.to_ascii_uppercase()).collect();
            }
        }
        if server.security == Security::StartTls {
            c.run("STARTTLS")?;
            // Anything already received after the OK was sent before TLS
            // and could have been injected by someone on the network
            // (STARTTLS response injection): refuse rather than read it later
            // as if it came through the encrypted channel.
            if !c.buf.is_empty() {
                return Err(Error::new(ErrorKind::Tls, "The server sent unexpected data before encryption started. The connection was closed for safety."));
            }
            c.pending.clear();
            let tcp = match std::mem::replace(&mut c.stream, Stream::None) {
                Stream::Plain(t) => t,
                _ => return Err(Error::new(ErrorKind::Tls, "STARTTLS on a connection that is not plain.")),
            };
            c.stream = Stream::Tls(Box::new(tls_wrap(&server.host, tcp, server.accept_invalid_certs)?));
            c.caps.clear();
        }
        if c.caps.is_empty() {
            c.capability()?;
        }
        Ok(c)
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn has(&self, cap: &str) -> bool {
        self.caps.iter().any(|c| c.eq_ignore_ascii_case(cap))
    }

    fn trace(&mut self, dir: &str, line: &str) {
        if let Some(log) = &mut self.log {
            log(&format!("{dir} {}", line.trim_end()));
        }
    }

    fn read_line(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(p) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=p).collect();
                return Ok(line);
            }
            if self.buf.len() > 64 * 1024 * 1024 {
                return Err(Error::new(ErrorKind::Protocol, "The server sent an overlong line."));
            }
            let mut chunk = [0u8; 16384];
            let n = self.stream.read(&mut chunk)?;
            if n == 0 {
                return Err(Error::new(ErrorKind::Io, "The server closed the connection."));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn read_exact_n(&mut self, n: usize) -> Result<Vec<u8>> {
        while self.buf.len() < n {
            let mut chunk = vec![0u8; (n - self.buf.len()).clamp(4096, 1 << 20)];
            let got = self.stream.read(&mut chunk)?;
            if got == 0 {
                return Err(Error::new(ErrorKind::Io, "The server closed the connection."));
            }
            self.buf.extend_from_slice(&chunk[..got]);
        }
        Ok(self.buf.drain(..n).collect())
    }

    /// Reads one whole response, literals included.
    fn read_response(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let line = self.read_line()?;
            out.extend_from_slice(&line);
            // Ends with {n}\r\n (or {n+}) -> a literal follows.
            let trimmed = line.strip_suffix(b"\r\n").or_else(|| line.strip_suffix(b"\n")).unwrap_or(&line);
            if trimmed.ends_with(b"}") {
                if let Some(open) = trimmed.iter().rposition(|b| *b == b'{') {
                    let num = std::str::from_utf8(&trimmed[open + 1..trimmed.len() - 1]).unwrap_or("").trim_end_matches('+');
                    if let Ok(n) = num.parse::<usize>() {
                        if n > crate::mime::MAX_PARSE * 2 {
                            return Err(Error::new(ErrorKind::Protocol, "The server sent a message that is too large."));
                        }
                        let lit = self.read_exact_n(n)?;
                        out.extend_from_slice(&lit);
                        continue;
                    }
                }
            }
            break;
        }
        if self.log.is_some() {
            let shown = String::from_utf8_lossy(&out[..out.len().min(300)]).to_string();
            self.trace("S:", &shown);
        }
        Ok(out)
    }

    fn next_tag(&mut self) -> String {
        self.tag += 1;
        format!("a{}", self.tag)
    }

    fn send(&mut self, data: &[u8]) -> Result<()> {
        self.stream.write_all(data)?;
        self.stream.flush()?;
        Ok(())
    }

    /// Waits for the server's "go on" ("+"). Other news may come first.
    fn wait_continuation(&mut self, tag: &str) -> Result<()> {
        loop {
            let resp = self.read_response()?;
            if resp.starts_with(b"+") {
                return Ok(());
            }
            if resp.starts_with(b"* ") {
                match parse_untagged(&resp[2..]) {
                    Untagged::Capability(c) => self.caps = c,
                    u @ (Untagged::Exists(_) | Untagged::Expunge(_) | Untagged::Fetch(_) | Untagged::Vanished { .. }) => self.pending.push(u),
                    _ => {}
                }
                continue;
            }
            let text = String::from_utf8_lossy(&resp).to_string();
            let Some(rest) = text.trim().strip_prefix(tag) else { continue };
            let (_, msg) = status_code(rest.trim_start().split_once(' ').map(|x| x.1).unwrap_or(""));
            return Err(Error::new(ErrorKind::Refused, if msg.trim().is_empty() { "The server refused the request.".into() } else { msg.trim().to_string() }));
        }
    }

    /// Reads until the tagged answer; returns the untagged responses and the
    /// tagged status code/text. NO and BAD become errors.
    fn finish(&mut self, tag: &str) -> Result<(Vec<Untagged>, Option<String>, String)> {
        let mut untagged = Vec::new();
        loop {
            let resp = self.read_response()?;
            if resp.starts_with(b"* ") {
                let u = parse_untagged(&resp[2..]);
                if let Untagged::Capability(c) = &u {
                    self.caps = c.clone();
                }
                if let Untagged::Status { kind, text, .. } = &u {
                    if kind == "BYE" {
                        // Keep reading: the tagged answer may still come; if the
                        // socket closes, read_response reports it.
                        let _ = text;
                    }
                }
                untagged.push(u);
                continue;
            }
            if resp.starts_with(b"+") {
                // An unexpected continuation: cancel.
                self.send(b"*\r\n")?;
                continue;
            }
            let text = String::from_utf8_lossy(&resp).to_string();
            let line = text.lines().next().unwrap_or("").to_string();
            let mut parts = line.splitn(3, ' ');
            let t = parts.next().unwrap_or("");
            if t != tag {
                continue;
            }
            let kind = parts.next().unwrap_or("").to_ascii_uppercase();
            let (code, msg) = status_code(parts.next().unwrap_or(""));
            match kind.as_str() {
                "OK" => {
                    if let Some(c) = &code {
                        if c.to_ascii_uppercase().starts_with("CAPABILITY ") {
                            self.caps = c.split_whitespace().skip(1).map(|s| s.to_ascii_uppercase()).collect();
                        }
                    }
                    return Ok((untagged, code, msg));
                }
                "NO" => {
                    self.pending.extend(untagged);
                    let auth = code.as_deref().is_some_and(|c| {
                        let c = c.to_ascii_uppercase();
                        c.starts_with("AUTHENTICATIONFAILED") || c.starts_with("AUTHORIZATIONFAILED") || c.starts_with("EXPIRED")
                    });
                    let kind = if auth { ErrorKind::Auth } else { ErrorKind::Refused };
                    return Err(Error::new(kind, if msg.is_empty() { "The server refused the request.".into() } else { msg }));
                }
                _ => {
                    self.pending.extend(untagged);
                    return Err(Error::new(ErrorKind::Refused, format!("The server did not understand a request: {msg}")));
                }
            }
        }
    }

    /// Runs a command (no literals) and waits for its result.
    pub fn run(&mut self, cmd: &str) -> Result<(Vec<Untagged>, Option<String>, String)> {
        let tag = self.next_tag();
        let shown = if cmd.starts_with("LOGIN") || cmd.starts_with("AUTHENTICATE") { cmd.split(' ').next().unwrap_or("").to_string() + " ***" } else { cmd.to_string() };
        self.trace("C:", &format!("{tag} {shown}"));
        self.send(format!("{tag} {cmd}\r\n").as_bytes())?;
        let r = self.finish(&tag)?;
        // The answers to a FETCH are the caller's, not news: copying them
        // here held every message's flags twice during a resynchronisation.
        let fetching = cmd.starts_with("FETCH") || cmd.starts_with("UID FETCH");
        // Keep mailbox-change notifications for the sync engine.
        for u in &r.0 {
            if matches!(u, Untagged::Exists(_) | Untagged::Expunge(_) | Untagged::Vanished { .. }) {
                self.pending.push(u.clone());
            }
            if let Untagged::Fetch(f) = u {
                if !fetching && f.body.is_none() && f.header.is_none() && f.flags.is_some() {
                    self.pending.push(u.clone());
                }
            }
        }
        Ok(r)
    }

    pub fn capability(&mut self) -> Result<()> {
        self.run("CAPABILITY")?;
        Ok(())
    }

    /// Logs in with a user name and password (AUTHENTICATE PLAIN when
    /// offered, else LOGIN).
    pub fn login(&mut self, user: &str, password: &str) -> Result<()> {
        if self.has("LOGINDISABLED") && self.has("AUTH=PLAIN") || (self.has("AUTH=PLAIN") && !(user.is_ascii() && password.is_ascii())) {
            let payload = format!("\0{user}\0{password}");
            return self.authenticate("PLAIN", payload.as_bytes());
        }
        if self.has("LOGINDISABLED") {
            return Err(Error::new(ErrorKind::Auth, "The server does not allow password sign-in on this connection."));
        }
        let cmd = format!("LOGIN {} {}", quote(user), quote(password));
        self.run(&cmd).map_err(auth_error)?;
        if self.caps.is_empty() || !self.caps.iter().any(|c| c == "IMAP4REV1" || c == "IMAP4REV2") {
            self.capability()?;
        }
        Ok(())
    }

    /// SASL XOAUTH2 with an OAuth access token.
    pub fn login_oauth(&mut self, user: &str, token: &str) -> Result<()> {
        let payload = format!("user={user}\x01auth=Bearer {token}\x01\x01");
        self.authenticate("XOAUTH2", payload.as_bytes())
    }

    fn authenticate(&mut self, mech: &str, payload: &[u8]) -> Result<()> {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(payload);
        let tag = self.next_tag();
        self.trace("C:", &format!("{tag} AUTHENTICATE {mech} ***"));
        if self.has("SASL-IR") {
            self.send(format!("{tag} AUTHENTICATE {mech} {b64}\r\n").as_bytes())?;
        } else {
            self.send(format!("{tag} AUTHENTICATE {mech}\r\n").as_bytes())?;
            self.wait_continuation(&tag).map_err(auth_error)?;
            self.send(format!("{b64}\r\n").as_bytes())?;
        }
        // An error challenge ("+ <base64 json>") must be answered with an empty line.
        loop {
            let resp = self.read_response()?;
            if resp.starts_with(b"+") {
                self.send(b"\r\n")?;
                continue;
            }
            if resp.starts_with(b"* ") {
                if let Untagged::Capability(c) = parse_untagged(&resp[2..]) {
                    self.caps = c;
                }
                continue;
            }
            let text = String::from_utf8_lossy(&resp).to_string();
            let mut parts = text.splitn(3, ' ');
            if parts.next() != Some(tag.as_str()) {
                continue;
            }
            let kind = parts.next().unwrap_or("").to_ascii_uppercase();
            let (code, msg) = status_code(parts.next().unwrap_or(""));
            if kind == "OK" {
                if let Some(c) = code.filter(|c| c.to_ascii_uppercase().starts_with("CAPABILITY ")) {
                    self.caps = c.split_whitespace().skip(1).map(|s| s.to_ascii_uppercase()).collect();
                } else {
                    self.capability()?;
                }
                return Ok(());
            }
            return Err(Error::new(ErrorKind::Auth, if msg.trim().is_empty() { "The server refused the sign-in.".to_string() } else { format!("The server refused the sign-in: {}", msg.trim()) }));
        }
    }

    /// Turns on CONDSTORE/QRESYNC where available (needed before SELECT).
    /// Not UTF8=ACCEPT: it changes how folder names are written, and the
    /// names here are always in modified UTF-7.
    pub fn enable_extensions(&mut self) -> Result<()> {
        if !self.has("ENABLE") {
            return Ok(());
        }
        let mut want = Vec::new();
        if self.has("QRESYNC") {
            want.push("QRESYNC");
        } else if self.has("CONDSTORE") {
            want.push("CONDSTORE");
        }
        if want.is_empty() {
            return Ok(());
        }
        let (u, _, _) = self.run(&format!("ENABLE {}", want.join(" ")))?;
        for x in u {
            if let Untagged::Enabled(list) = x {
                self.enabled.extend(list);
            }
        }
        if self.enabled.iter().any(|e| e == "QRESYNC") {
            self.enabled.push("CONDSTORE".into());
        }
        Ok(())
    }

    pub fn qresync(&self) -> bool {
        self.enabled.iter().any(|e| e == "QRESYNC")
    }

    pub fn condstore(&self) -> bool {
        self.has("CONDSTORE") || self.qresync()
    }

    pub fn list(&mut self) -> Result<Vec<Mailbox>> {
        let (u, _, _) = self.run("LIST \"\" \"*\"")?;
        let mut out = Vec::new();
        for x in u {
            if let Untagged::List { flags, delim, name } = x {
                out.push(Mailbox { name: utf7_decode(&name), raw: name, delim, flags });
            }
        }
        if !out.iter().any(|m| m.name.eq_ignore_ascii_case("INBOX")) {
            out.insert(0, Mailbox { name: "INBOX".into(), raw: "INBOX".into(), delim: "/".into(), flags: Vec::new() });
        }
        Ok(out)
    }

    /// Selects a mailbox. With `qresync` = (uidvalidity, modseq), the server
    /// reports what vanished and changed since then.
    pub fn select(&mut self, raw_name: &str, qresync: Option<(u32, u64)>, read_only: bool) -> Result<Selected> {
        let verb = if read_only { "EXAMINE" } else { "SELECT" };
        let mut cmd = format!("{verb} {}", quote(raw_name));
        if let (Some((v, m)), true) = (qresync, self.qresync()) {
            if v > 0 && m > 0 {
                cmd.push_str(&format!(" (QRESYNC ({v} {m}))"));
            } else {
                cmd.push_str(" (CONDSTORE)");
            }
        } else if self.condstore() && self.has("CONDSTORE") {
            cmd.push_str(" (CONDSTORE)");
        }
        self.selected = None;
        let (u, code, _) = self.run(&cmd)?;
        let mut s = Selected { name: raw_name.to_string(), read_only: code.as_deref().is_some_and(|c| c.eq_ignore_ascii_case("READ-ONLY")), ..Default::default() };
        for x in u {
            match x {
                Untagged::Exists(n) => s.exists = n,
                Untagged::Status { code: Some(c), .. } => {
                    let mut w = c.split_whitespace();
                    let k = w.next().unwrap_or("").to_ascii_uppercase();
                    let v = w.next().unwrap_or("");
                    match k.as_str() {
                        "UIDVALIDITY" => s.uidvalidity = v.parse().unwrap_or(0),
                        "UIDNEXT" => s.uidnext = v.parse().unwrap_or(0),
                        "HIGHESTMODSEQ" => s.highestmodseq = v.parse().unwrap_or(0),
                        "PERMANENTFLAGS" => s.permanent_keywords = c.contains("\\*"),
                        _ => {}
                    }
                }
                Untagged::Vanished { uids, .. } => s.vanished.extend(uids),
                Untagged::Fetch(f) => s.changed.push(f),
                _ => {}
            }
        }
        // These were consumed here, not news for the caller.
        self.pending.clear();
        self.selected = Some(s.clone());
        Ok(s)
    }

    pub fn status(&mut self, raw_name: &str) -> Result<Vec<(String, u64)>> {
        let items = if self.condstore() { "(MESSAGES UIDNEXT UIDVALIDITY UNSEEN HIGHESTMODSEQ)" } else { "(MESSAGES UIDNEXT UIDVALIDITY UNSEEN)" };
        let (u, _, _) = self.run(&format!("STATUS {} {items}", quote(raw_name)))?;
        Ok(u.into_iter().find_map(|x| if let Untagged::StatusItems { items, .. } = x { Some(items) } else { None }).unwrap_or_default())
    }

    pub fn uid_search(&mut self, criteria: &str) -> Result<Vec<u32>> {
        let (u, _, _) = self.run(&format!("UID SEARCH {criteria}"))?;
        let mut ids = Vec::new();
        for x in u {
            if let Untagged::Search { ids: i, .. } = x {
                ids.extend(i);
            }
        }
        ids.sort_unstable();
        ids.dedup();
        Ok(ids)
    }

    /// UID FETCH; only responses carrying a UID are returned.
    pub fn uid_fetch(&mut self, set: &str, items: &str) -> Result<Vec<Fetch>> {
        if set.is_empty() {
            return Ok(Vec::new());
        }
        let (u, _, _) = self.run(&format!("UID FETCH {set} {items}"))?;
        let mut out = Vec::new();
        for x in u {
            match x {
                Untagged::Fetch(f) if f.uid.is_some() => out.push(f),
                Untagged::Vanished { .. } | Untagged::Expunge(_) => self.pending.push(x),
                _ => {}
            }
        }
        Ok(out)
    }

    pub fn uid_store(&mut self, set: &str, op: &str, flags: &[&str]) -> Result<()> {
        if set.is_empty() {
            return Ok(());
        }
        self.run(&format!("UID STORE {set} {op} ({})", flags.join(" ")))?;
        Ok(())
    }

    /// Moves messages; returns (source uid, new uid) pairs when the server reports them.
    pub fn uid_move(&mut self, set: &str, dest_raw: &str) -> Result<Vec<(u32, u32)>> {
        if self.has("MOVE") {
            let (u, code, _) = self.run(&format!("UID MOVE {set} {}", quote(dest_raw)))?;
            let mut pairs = Vec::new();
            for x in &u {
                if let Untagged::Status { code: Some(c), .. } = x {
                    pairs.extend(copyuid(c));
                }
            }
            if let Some(c) = code {
                pairs.extend(copyuid(&c));
            }
            return Ok(pairs);
        }
        let pairs = self.uid_copy(set, dest_raw)?;
        self.uid_store(set, "+FLAGS.SILENT", &["\\Deleted"])?;
        self.uid_expunge(set)?;
        Ok(pairs)
    }

    pub fn uid_copy(&mut self, set: &str, dest_raw: &str) -> Result<Vec<(u32, u32)>> {
        let (_, code, _) = self.run(&format!("UID COPY {set} {}", quote(dest_raw)))?;
        Ok(code.map(|c| copyuid(&c)).unwrap_or_default())
    }

    /// Removes \Deleted messages: only the given UIDs when UIDPLUS allows.
    ///
    /// Without UIDPLUS, a plain EXPUNGE would also remove messages that
    /// another mail program only marked as deleted (for example Thunderbird's
    /// "mark as deleted" mode). Those are unmarked for the moment of the
    /// EXPUNGE and marked again afterwards.
    pub fn uid_expunge(&mut self, set: &str) -> Result<()> {
        if self.has("UIDPLUS") {
            self.run(&format!("UID EXPUNGE {set}"))?;
            return Ok(());
        }
        let others = self.uid_search(&format!("DELETED NOT UID {set}"))?;
        let others = make_set(&others);
        if !others.is_empty() {
            self.uid_store(&others, "-FLAGS.SILENT", &["\\Deleted"])?;
        }
        let result = self.run("EXPUNGE");
        if !others.is_empty() {
            let _ = self.uid_store(&others, "+FLAGS.SILENT", &["\\Deleted"]);
        }
        result.map(|_| ())
    }

    /// Uploads a message; returns its new UID when the server reports it.
    pub fn append(&mut self, raw_name: &str, flags: &[&str], date: Option<i64>, data: &[u8]) -> Result<Option<(u32, u32)>> {
        let tag = self.next_tag();
        let flag_part = if flags.is_empty() { String::new() } else { format!(" ({})", flags.join(" ")) };
        let date_part = date.map(|d| format!(" \"{}\"", format_internal_date(d))).unwrap_or_default();
        let plus = self.has("LITERAL+");
        let head = format!("{tag} APPEND {}{flag_part}{date_part} {{{}{}}}\r\n", quote(raw_name), data.len(), if plus { "+" } else { "" });
        self.trace("C:", head.trim_end());
        self.send(head.as_bytes())?;
        if !plus {
            self.wait_continuation(&tag).map_err(|e| match e.kind {
                ErrorKind::Refused => Error::new(ErrorKind::Refused, format!("The server refused to store the message: {}", e.message)),
                _ => e,
            })?;
        }
        self.stream.write_all(data)?;
        self.send(b"\r\n")?;
        let (_, code, _) = self.finish(&tag)?;
        Ok(code.and_then(|c| {
            let mut w = c.split_whitespace();
            if !w.next()?.eq_ignore_ascii_case("APPENDUID") {
                return None;
            }
            let v: u32 = w.next()?.parse().ok()?;
            let uid: u32 = w.next()?.parse().ok()?;
            Some((v, uid))
        }))
    }

    pub fn create(&mut self, raw_name: &str) -> Result<()> {
        self.run(&format!("CREATE {}", quote(raw_name)))?;
        let _ = self.run(&format!("SUBSCRIBE {}", quote(raw_name)));
        Ok(())
    }

    pub fn delete(&mut self, raw_name: &str) -> Result<()> {
        self.run(&format!("DELETE {}", quote(raw_name)))?;
        Ok(())
    }

    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.run(&format!("RENAME {} {}", quote(from), quote(to)))?;
        Ok(())
    }

    pub fn noop(&mut self) -> Result<()> {
        self.run("NOOP")?;
        Ok(())
    }

    /// Waits for changes to the selected mailbox with IDLE (falls back to
    /// NOOP polling). Returns at the latest after `max`.
    pub fn idle(&mut self, max: Duration, stop: &AtomicBool) -> Result<IdleEnd> {
        if !self.has("IDLE") {
            let started = Instant::now();
            while started.elapsed() < max {
                if stop.load(Ordering::Relaxed) {
                    return Ok(IdleEnd::Stopped);
                }
                std::thread::sleep(Duration::from_millis(500));
                if started.elapsed().as_secs().is_multiple_of(60) {
                    self.noop()?;
                    if !self.pending.is_empty() {
                        return Ok(IdleEnd::Changed);
                    }
                }
            }
            return Ok(IdleEnd::Timeout);
        }
        if !self.pending.is_empty() {
            return Ok(IdleEnd::Changed);
        }
        let tag = self.next_tag();
        self.trace("C:", &format!("{tag} IDLE"));
        self.send(format!("{tag} IDLE\r\n").as_bytes())?;
        self.wait_continuation(&tag)?;
        let started = Instant::now();
        let tcp_timeout = Duration::from_millis(500);
        if let Some(t) = self.stream.tcp() {
            let _ = t.set_read_timeout(Some(tcp_timeout));
        }
        // News may have come just before the server started waiting.
        let mut end = if self.pending.is_empty() { IdleEnd::Timeout } else { IdleEnd::Changed };
        while end != IdleEnd::Changed {
            if stop.load(Ordering::Relaxed) {
                end = IdleEnd::Stopped;
                break;
            }
            if started.elapsed() >= max {
                break;
            }
            match self.read_line_nonfatal() {
                Ok(Some(line)) => {
                    if line.starts_with(b"* ") {
                        let u = parse_untagged(&line[2..]);
                        let change = matches!(u, Untagged::Exists(_) | Untagged::Expunge(_) | Untagged::Fetch(_) | Untagged::Vanished { .. });
                        if let Untagged::Status { kind, .. } = &u {
                            if kind == "BYE" {
                                if let Some(t) = self.stream.tcp() {
                                    let _ = t.set_read_timeout(Some(Duration::from_secs(90)));
                                }
                                return Err(Error::new(ErrorKind::Io, "The server ended the connection."));
                            }
                        }
                        if change {
                            self.pending.push(u);
                            end = IdleEnd::Changed;
                            break;
                        }
                    }
                }
                Ok(None) => continue,
                Err(e) => {
                    if let Some(t) = self.stream.tcp() {
                        let _ = t.set_read_timeout(Some(Duration::from_secs(90)));
                    }
                    return Err(e);
                }
            }
        }
        if let Some(t) = self.stream.tcp() {
            let _ = t.set_read_timeout(Some(Duration::from_secs(90)));
        }
        self.trace("C:", "DONE");
        self.send(b"DONE\r\n")?;
        let (u, _, _) = self.finish(&tag)?;
        for x in u {
            if matches!(x, Untagged::Exists(_) | Untagged::Expunge(_) | Untagged::Fetch(_) | Untagged::Vanished { .. }) {
                self.pending.push(x);
                end = IdleEnd::Changed;
            }
        }
        Ok(end)
    }

    /// Reads a line if one arrives before the socket timeout; `None` on timeout.
    fn read_line_nonfatal(&mut self) -> Result<Option<Vec<u8>>> {
        if let Some(p) = self.buf.iter().position(|b| *b == b'\n') {
            return Ok(Some(self.buf.drain(..=p).collect()));
        }
        let mut chunk = [0u8; 8192];
        match self.stream.read(&mut chunk) {
            Ok(0) => Err(Error::new(ErrorKind::Io, "The server closed the connection.")),
            Ok(n) => {
                self.buf.extend_from_slice(&chunk[..n]);
                if let Some(p) = self.buf.iter().position(|b| *b == b'\n') {
                    // A literal inside an IDLE notification is unusual; read it whole.
                    let line: Vec<u8> = self.buf.drain(..=p).collect();
                    return Ok(Some(line));
                }
                Ok(None)
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn take_pending(&mut self) -> Vec<Untagged> {
        std::mem::take(&mut self.pending)
    }

    pub fn logout(&mut self) {
        let _ = self.run("LOGOUT");
    }
}

fn auth_error(e: Error) -> Error {
    if e.kind == ErrorKind::Refused {
        Error::new(ErrorKind::Auth, format!("The server refused the user name or password. {}", e.message))
    } else {
        e
    }
}

/// "[COPYUID 38 1:3 100:102]" -> [(1,100),(2,101),(3,102)].
pub fn copyuid(code: &str) -> Vec<(u32, u32)> {
    let mut w = code.split_whitespace();
    if !w.next().is_some_and(|k| k.eq_ignore_ascii_case("COPYUID")) {
        return Vec::new();
    }
    let _validity = w.next();
    let (Some(src), Some(dst)) = (w.next(), w.next()) else { return Vec::new() };
    let a = parse_set(src, u32::MAX);
    let b = parse_set(dst, u32::MAX);
    if a.len() != b.len() {
        return Vec::new();
    }
    a.into_iter().zip(b).collect()
}

/// Quotes a string for a command (mailbox names, user names, passwords).
pub fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server on 127.0.0.1 that answers STARTTLS and then, in the same
    /// packet, a forged response (what an attacker on the path would add).
    #[test]
    fn starttls_response_injection_is_refused() {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut w = s.try_clone().unwrap();
            let mut r = BufReader::new(s);
            w.write_all(b"* OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] ready\r\n").unwrap();
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let tag = line.split(' ').next().unwrap().to_string();
            w.write_all(format!("{tag} OK Begin TLS\r\n* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n").as_bytes()).unwrap();
            let mut rest = Vec::new();
            let _ = std::io::Read::read_to_end(&mut r, &mut rest);
        });
        let server = Server { host: "127.0.0.1".into(), port, security: Security::StartTls, username: "u".into(), ..Default::default() };
        let err = Client::connect(&server, Duration::from_secs(5)).err().expect("must not connect");
        assert_eq!(err.kind, ErrorKind::Tls);
        assert!(err.message.contains("before encryption"), "{}", err.message);
        let _ = h.join();
    }

    #[test]
    fn starttls_refused_fails_closed() {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut w = s.try_clone().unwrap();
            let mut r = BufReader::new(s);
            w.write_all(b"* OK ready\r\n").unwrap();
            let mut line = String::new();
            while r.read_line(&mut line).unwrap_or(0) > 0 {
                let tag = line.split(' ').next().unwrap().to_string();
                if line.to_ascii_uppercase().contains("CAPABILITY") {
                    w.write_all(format!("* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n{tag} OK done\r\n").as_bytes()).unwrap();
                } else {
                    w.write_all(format!("{tag} BAD no TLS here\r\n").as_bytes()).unwrap();
                }
                line.clear();
            }
        });
        let server = Server { host: "127.0.0.1".into(), port, security: Security::StartTls, username: "u".into(), ..Default::default() };
        assert!(Client::connect(&server, Duration::from_secs(5)).is_err(), "a refused STARTTLS must not fall back to plain text");
        drop(h);
    }

    #[test]
    fn modified_utf7() {
        for (plain, enc) in [("INBOX", "INBOX"), ("Entwürfe", "Entw&APw-rfe"), ("A&B", "A&-B"), ("~peter/mail/日本語/台北", "~peter/mail/&ZeVnLIqe-/&U,BTFw-"), ("نامەکان", "&BkYGJwZFBtUGqQYnBkY-")] {
            assert_eq!(utf7_encode(plain), enc, "{plain}");
            assert_eq!(utf7_decode(enc), plain);
        }
        assert_eq!(utf7_decode(&utf7_encode("📬 Post")), "📬 Post");
    }

    #[test]
    fn tokenizer_handles_literals_lists_and_brackets() {
        let data = b"12 FETCH (UID 55 FLAGS (\\Seen $Label1) RFC822.SIZE 1234 BODY[HEADER.FIELDS (FROM SUBJECT)] {12}\r\nSubject: x\r\n MODSEQ (77) INTERNALDATE \"05-Dec-2026 13:04:05 +0100\")\r\n";
        let u = parse_untagged(data);
        let Untagged::Fetch(f) = u else { panic!("{u:?}") };
        assert_eq!(f.seq, 12);
        assert_eq!(f.uid, Some(55));
        assert_eq!(f.flags, Some(vec!["\\Seen".into(), "$Label1".into()]));
        assert_eq!(f.size, Some(1234));
        assert_eq!(f.header.as_deref(), Some(&b"Subject: x\r\n"[..]));
        assert_eq!(f.modseq, Some(77));
        assert_eq!(f.internal_date, Some(crate::util::timestamp(2026, 12, 5, 12, 4, 5)));
        let t = tokenize(b"(\"a \\\"q\\\" b\" NIL atom (x))");
        assert_eq!(t[0].list()[0], Val::Str(b"a \"q\" b".to_vec()));
        assert_eq!(t[0].list()[1], Val::Nil);
        // Unbalanced garbage does not panic.
        let _ = tokenize(b"((( \" {99999}\r\nabc ]]] [[[");
        let _ = parse_untagged(b"");
        let _ = parse_untagged(b"FETCH");
    }

    #[test]
    fn untagged_variants() {
        assert_eq!(parse_untagged(b"OK [UIDVALIDITY 3857529045] UIDs valid\r\n"), Untagged::Status { kind: "OK".into(), code: Some("UIDVALIDITY 3857529045".into()), text: "UIDs valid".into() });
        assert_eq!(parse_untagged(b"23 EXISTS\r\n"), Untagged::Exists(23));
        assert_eq!(parse_untagged(b"4 EXPUNGE\r\n"), Untagged::Expunge(4));
        assert_eq!(parse_untagged(b"LIST (\\HasNoChildren \\Sent) \"/\" \"Sent Items\"\r\n"), Untagged::List { flags: vec!["\\HasNoChildren".into(), "\\Sent".into()], delim: "/".into(), name: "Sent Items".into() });
        assert_eq!(parse_untagged(b"LIST (\\Noselect) NIL \"\"\r\n"), Untagged::List { flags: vec!["\\Noselect".into()], delim: "".into(), name: "".into() });
        assert_eq!(parse_untagged(b"SEARCH 2 4 9 (MODSEQ 917162500)\r\n"), Untagged::Search { ids: vec![2, 4, 9], modseq: Some(917162500) });
        assert_eq!(parse_untagged(b"VANISHED (EARLIER) 300:302,405\r\n"), Untagged::Vanished { earlier: true, uids: vec![300, 301, 302, 405] });
        assert_eq!(parse_untagged(b"STATUS \"INBOX\" (MESSAGES 17 UNSEEN 3)\r\n"), Untagged::StatusItems { name: "INBOX".into(), items: vec![("MESSAGES".into(), 17), ("UNSEEN".into(), 3)] });
        assert_eq!(parse_untagged(b"CAPABILITY IMAP4rev1 IDLE MOVE\r\n"), Untagged::Capability(vec!["IMAP4REV1".into(), "IDLE".into(), "MOVE".into()]));
        // A literal mailbox name.
        assert_eq!(parse_untagged(b"LIST () \"/\" {9}\r\nA \"b\" c/d\r\n"), Untagged::List { flags: vec![], delim: "/".into(), name: "A \"b\" c/d".into() });
    }

    #[test]
    fn sets_and_dates() {
        assert_eq!(parse_set("1:3,7,9:*", 10), vec![1, 2, 3, 7, 9, 10]);
        assert_eq!(parse_set("5:3", 0), vec![3, 4, 5]);
        assert_eq!(make_set(&[7, 1, 2, 3, 9, 10, 3]), "1:3,7,9:10");
        assert_eq!(make_set(&[]), "");
        assert_eq!(copyuid("COPYUID 38 1:3,5 100:103"), vec![(1, 100), (2, 101), (3, 102), (5, 103)]);
        let ts = crate::util::timestamp(2026, 12, 5, 13, 4, 5);
        assert_eq!(parse_internal_date(&format_internal_date(ts)), Some(ts));
        assert_eq!(parse_internal_date(" 5-Dec-2026 13:04:05 -0500"), Some(ts + 5 * 3600));
        assert_eq!(quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
    }

    #[test]
    fn news_before_the_go_ahead_is_not_a_refusal() {
        use std::io::{BufRead, BufReader, Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut w = s.try_clone().unwrap();
            let mut r = BufReader::new(s);
            w.write_all(b"* PREAUTH [CAPABILITY IMAP4rev1] ready\r\n").unwrap();
            let mut line = String::new();
            let mut stored = Vec::new();
            while r.read_line(&mut line).unwrap_or(0) > 0 {
                let tag = line.split(' ').next().unwrap().to_string();
                if line.contains("APPEND") {
                    w.write_all(b"* 5 EXISTS\r\n+ go on\r\n").unwrap();
                    let n: usize = line.trim_end().trim_end_matches('}').rsplit('{').next().unwrap().trim_end_matches('+').parse().unwrap();
                    stored = vec![0; n];
                    r.read_exact(&mut stored).unwrap();
                    line.clear();
                    r.read_line(&mut line).unwrap();
                }
                let caps = if line.contains("CAPABILITY") { "* CAPABILITY IMAP4rev1\r\n" } else { "" };
                w.write_all(format!("{caps}{tag} OK done\r\n").as_bytes()).unwrap();
                line.clear();
            }
            stored
        });
        let server = Server { host: "127.0.0.1".into(), port, security: Security::Plain, username: "u".into(), ..Default::default() };
        let mut c = Client::connect(&server, Duration::from_secs(5)).unwrap();
        c.append("Sent", &["\\Seen"], None, b"Subject: x\r\n\r\nx\r\n").unwrap();
        c.logout();
        drop(c);
        assert_eq!(h.join().unwrap(), b"Subject: x\r\n\r\nx\r\n");
    }
}
