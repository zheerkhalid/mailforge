//! An in-process fake mail server (IMAP, SMTP and POP3) for tests.
//!
//! The client's integration tests and the app's `--selftest` start one of
//! these, add a few users and messages, point the client at `127.0.0.1` and
//! then look at what happened through the control API (`messages`, `sent`,
//! `imap_log`, ...).
//!
//! Design: plain `std::net` with blocking I/O and one thread per connection.
//! All mailboxes live in one `Mutex<State>`; a `Condvar` wakes sessions that
//! are in IDLE when anything changes. There is no TLS. Listeners bind only to
//! `127.0.0.1` on an OS-assigned port.
//!
//! The server is meant to survive garbage: malformed commands get `BAD` (or
//! the protocol's error reply), over-long lines close the connection, and
//! nothing a client sends can panic the server.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::util;

/// Longest command line we accept before dropping the connection.
const MAX_LINE: usize = 1 << 20;
/// Largest literal or message we accept.
const MAX_LITERAL: usize = 64 << 20;
/// SMTP SIZE limit we advertise.
const SMTP_SIZE: usize = 35_882_577;
/// How long an idle connection may sit without sending anything.
const SESSION_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Poll interval while a session is in IDLE.
const IDLE_POLL: Duration = Duration::from_millis(40);

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Which protocol extensions the fake server offers.
#[derive(Clone, Debug)]
pub struct FakeOptions {
    /// RFC 7162 CONDSTORE (mod-sequences, CHANGEDSINCE, UNCHANGEDSINCE).
    pub condstore: bool,
    /// RFC 7162 QRESYNC (VANISHED, SELECT ... (QRESYNC ...)).
    pub qresync: bool,
    /// RFC 6851 MOVE.
    pub move_ext: bool,
    /// RFC 4315 UIDPLUS (APPENDUID, COPYUID, UID EXPUNGE).
    pub uidplus: bool,
    /// RFC 2177 IDLE.
    pub idle: bool,
    /// RFC 6154 SPECIAL-USE attributes in LIST.
    pub special_use: bool,
    /// RFC 7888 LITERAL+ (non-synchronising literals).
    pub literal_plus: bool,
    /// When set, AUTH=XOAUTH2 is offered and this bearer token is accepted
    /// for every user.
    pub oauth_token: Option<String>,
    /// When set, mail sent through SMTP to a local user's address is also
    /// put into that user's INBOX.
    pub smtp_deliver_locally: bool,
}

impl Default for FakeOptions {
    fn default() -> Self {
        FakeOptions {
            condstore: true,
            qresync: true,
            move_ext: true,
            uidplus: true,
            idle: true,
            special_use: true,
            literal_plus: true,
            oauth_token: None,
            smtp_deliver_locally: true,
        }
    }
}

/// A copy of one stored message, as returned by [`FakeServer::messages`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeMessage {
    pub uid: u32,
    pub flags: Vec<String>,
    pub raw: Vec<u8>,
    pub modseq: u64,
    /// Unix seconds.
    pub internal_date: i64,
}

/// One message received over SMTP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtpEnvelope {
    pub from: String,
    pub to: Vec<String>,
    /// The message after dot-unstuffing, with CRLF line ends.
    pub data: Vec<u8>,
    /// The user that authenticated, if any.
    pub auth_user: Option<String>,
}

/// A running fake server. Dropping it stops the listeners and closes all
/// open connections (best effort).
pub struct FakeServer {
    pub imap_port: u16,
    pub smtp_port: u16,
    pub pop3_port: u16,
    shared: Arc<Shared>,
}

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Msg {
    uid: u32,
    flags: Vec<String>,
    raw: Arc<Vec<u8>>,
    modseq: u64,
    internal_date: i64,
}

#[derive(Debug)]
struct Mailbox {
    /// Never reused; sessions remember the selected mailbox by id so that a
    /// rename does not lose it.
    id: u64,
    name: String,
    special_use: Option<String>,
    subscribed: bool,
    uidvalidity: u32,
    uidnext: u32,
    highestmodseq: u64,
    /// Sorted by UID.
    msgs: Vec<Msg>,
    /// Expunged UIDs and the mod-sequence at which they went away.
    vanished: Vec<(u32, u64)>,
}

impl Mailbox {
    fn bump(&mut self) -> u64 {
        self.highestmodseq += 1;
        self.highestmodseq
    }

    fn find(&self, uid: u32) -> Option<usize> {
        self.msgs.binary_search_by_key(&uid, |m| m.uid).ok()
    }

    fn add(&mut self, raw: Arc<Vec<u8>>, flags: Vec<String>, date: i64) -> u32 {
        let uid = self.uidnext;
        self.uidnext += 1;
        let modseq = self.bump();
        self.msgs.push(Msg { uid, flags: clean_flags(flags), raw, modseq, internal_date: date });
        uid
    }

    /// Replaces a message's flags; bumps its mod-sequence if they changed.
    fn set_flags(&mut self, idx: usize, flags: Vec<String>) -> bool {
        let flags = clean_flags(flags);
        if same_flags(&self.msgs[idx].flags, &flags) {
            return false;
        }
        let modseq = self.bump();
        let m = &mut self.msgs[idx];
        m.flags = flags;
        m.modseq = modseq;
        true
    }

    /// Removes the given UIDs (those that exist) and records them as vanished.
    fn expunge(&mut self, uids: &[u32]) -> Vec<u32> {
        let gone: Vec<u32> = uids.iter().copied().filter(|u| self.find(*u).is_some()).collect();
        if gone.is_empty() {
            return gone;
        }
        let modseq = self.bump();
        self.msgs.retain(|m| !gone.contains(&m.uid));
        for &u in &gone {
            self.vanished.push((u, modseq));
        }
        gone
    }

    fn unseen(&self) -> usize {
        self.msgs.iter().filter(|m| !has_flag(&m.flags, "\\Seen")).count()
    }
}

#[derive(Debug)]
struct User {
    password: String,
    mailboxes: Vec<Mailbox>,
}

#[derive(Debug, Default)]
struct State {
    users: BTreeMap<String, User>,
    sent: Vec<SmtpEnvelope>,
    imap_log: Vec<String>,
    /// Command lines containing one of these are answered with NO.
    refuse: Vec<String>,
    next_uidvalidity: u32,
    next_mbox_id: u64,
    /// Bumped after anything changes, so IDLE sessions know to look.
    generation: u64,
}

impl State {
    fn mbox(&self, user: &str, name: &str) -> Option<&Mailbox> {
        let n = norm_name(name);
        self.users.get(user)?.mailboxes.iter().find(|m| m.name == n)
    }

    fn mbox_mut(&mut self, user: &str, name: &str) -> Option<&mut Mailbox> {
        let n = norm_name(name);
        self.users.get_mut(user)?.mailboxes.iter_mut().find(|m| m.name == n)
    }

    fn mbox_id(&self, user: &str, id: u64) -> Option<&Mailbox> {
        self.users.get(user)?.mailboxes.iter().find(|m| m.id == id)
    }

    fn mbox_id_mut(&mut self, user: &str, id: u64) -> Option<&mut Mailbox> {
        self.users.get_mut(user)?.mailboxes.iter_mut().find(|m| m.id == id)
    }

    /// Creates a mailbox; returns false if the user is missing or it exists.
    fn create(&mut self, user: &str, name: &str, special_use: Option<&str>) -> bool {
        let name = norm_name(name);
        if self.mbox(user, &name).is_some() || !self.users.contains_key(user) {
            return false;
        }
        self.next_uidvalidity = self.next_uidvalidity.wrapping_add(1).max(1);
        self.next_mbox_id += 1;
        let mb = Mailbox {
            id: self.next_mbox_id,
            name,
            special_use: special_use.map(str::to_string),
            subscribed: true,
            uidvalidity: self.next_uidvalidity,
            uidnext: 1,
            highestmodseq: 1,
            msgs: Vec::new(),
            vanished: Vec::new(),
        };
        if let Some(u) = self.users.get_mut(user) {
            u.mailboxes.push(mb);
        }
        true
    }

    fn deliver(&mut self, user: &str, folder: &str, raw: &[u8], flags: &[&str], date: i64) -> Option<u32> {
        if !self.users.contains_key(user) {
            return None;
        }
        if self.mbox(user, folder).is_none() {
            self.create(user, folder, None);
        }
        let mb = self.mbox_mut(user, folder)?;
        let flags = flags.iter().map(|f| f.to_string()).collect();
        Some(mb.add(Arc::new(raw.to_vec()), flags, date))
    }

    fn check_password(&self, user: &str, pass: &str) -> bool {
        self.users.get(user).map(|u| u.password == pass).unwrap_or(false)
    }
}

struct Shared {
    opts: FakeOptions,
    state: Mutex<State>,
    cond: Condvar,
    stop: AtomicBool,
    conns: Mutex<HashMap<u64, TcpStream>>,
    next_conn: AtomicU64,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// Records that something changed and wakes IDLE sessions.
    fn changed(&self, st: &mut State) {
        st.generation += 1;
        self.cond.notify_all();
    }

    fn check_token(&self, st: &State, user: &str, token: &str) -> bool {
        match &self.opts.oauth_token {
            Some(t) => t == token && st.users.contains_key(user),
            None => false,
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// Control API
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Proto {
    Imap,
    Smtp,
    Pop3,
}

impl FakeServer {
    /// Starts IMAP, SMTP and POP3 listeners on `127.0.0.1` with OS-assigned
    /// ports.
    ///
    /// # Panics
    /// Panics if the loopback listeners cannot be bound, which only happens
    /// when the machine has no usable network stack.
    pub fn start(opts: FakeOptions) -> FakeServer {
        let state = State {
            // Different per server instance, stable for its lifetime.
            next_uidvalidity: (util::now() % 1_000_000) as u32 * 100 + 1000,
            ..State::default()
        };
        let shared = Arc::new(Shared {
            opts,
            state: Mutex::new(state),
            cond: Condvar::new(),
            stop: AtomicBool::new(false),
            conns: Mutex::new(HashMap::new()),
            next_conn: AtomicU64::new(1),
        });
        let bind = || TcpListener::bind("127.0.0.1:0").expect("fake mail server: cannot bind 127.0.0.1");
        let (imap, smtp, pop3) = (bind(), bind(), bind());
        let port = |l: &TcpListener| l.local_addr().map(|a| a.port()).unwrap_or(0);
        let server = FakeServer {
            imap_port: port(&imap),
            smtp_port: port(&smtp),
            pop3_port: port(&pop3),
            shared: shared.clone(),
        };
        spawn_listener(imap, shared.clone(), Proto::Imap);
        spawn_listener(smtp, shared.clone(), Proto::Smtp);
        spawn_listener(pop3, shared, Proto::Pop3);
        server
    }

    /// Adds a user (normally a full address such as `bob@example.test`) with
    /// INBOX, Sent, Drafts, Trash, Junk and Archive. Adding an existing user
    /// changes the password and leaves the mailboxes alone.
    pub fn add_user(&self, user: &str, password: &str) {
        let mut st = self.shared.lock();
        st.users
            .entry(user.to_string())
            .and_modify(|u| u.password = password.to_string())
            .or_insert_with(|| User { password: password.to_string(), mailboxes: Vec::new() });
        st.create(user, "INBOX", None);
        for (name, su) in [
            ("Sent", "\\Sent"),
            ("Drafts", "\\Drafts"),
            ("Trash", "\\Trash"),
            ("Junk", "\\Junk"),
            ("Archive", "\\Archive"),
        ] {
            st.create(user, name, Some(su));
        }
        self.shared.changed(&mut st);
    }

    /// Adds a folder (e.g. `"Archive/2026"`). If it exists, only its
    /// special-use attribute is updated. Does nothing for an unknown user.
    pub fn add_folder(&self, user: &str, name: &str, special_use: Option<&str>) {
        let mut st = self.shared.lock();
        if !st.create(user, name, special_use) {
            if let Some(mb) = st.mbox_mut(user, name) {
                mb.special_use = special_use.map(str::to_string);
            }
        }
        self.shared.changed(&mut st);
    }

    /// Deletes a folder and its mail, as another program would.
    pub fn remove_folder(&self, user: &str, name: &str) {
        let mut st = self.shared.lock();
        if let Some(u) = st.users.get_mut(user) {
            u.mailboxes.retain(|m| m.name != name);
        }
        self.shared.changed(&mut st);
    }

    /// Puts a message into a folder (creating the folder if needed) and wakes
    /// IDLE sessions. Returns the new UID, or 0 if the user does not exist.
    pub fn deliver(&self, user: &str, folder: &str, raw: &[u8], flags: &[&str]) -> u32 {
        let mut st = self.shared.lock();
        let uid = st.deliver(user, folder, raw, flags, util::now()).unwrap_or(0);
        self.shared.changed(&mut st);
        uid
    }

    /// A copy of every message in a folder, in UID order.
    pub fn messages(&self, user: &str, folder: &str) -> Vec<FakeMessage> {
        let st = self.shared.lock();
        st.mbox(user, folder)
            .map(|mb| {
                mb.msgs
                    .iter()
                    .map(|m| FakeMessage {
                        uid: m.uid,
                        flags: m.flags.clone(),
                        raw: m.raw.to_vec(),
                        modseq: m.modseq,
                        internal_date: m.internal_date,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Replaces a message's flags as another client would: bumps the
    /// mod-sequence and notifies sessions.
    pub fn set_flags(&self, user: &str, folder: &str, uid: u32, flags: &[&str]) {
        let mut st = self.shared.lock();
        if let Some(mb) = st.mbox_mut(user, folder) {
            if let Some(i) = mb.find(uid) {
                mb.set_flags(i, flags.iter().map(|f| f.to_string()).collect());
            }
        }
        self.shared.changed(&mut st);
    }

    /// Expunges one message as another client would.
    pub fn expunge_uid(&self, user: &str, folder: &str, uid: u32) {
        let mut st = self.shared.lock();
        if let Some(mb) = st.mbox_mut(user, folder) {
            mb.expunge(&[uid]);
        }
        self.shared.changed(&mut st);
    }

    /// Simulates a server rebuild: sets UIDVALIDITY and renumbers the UIDs
    /// from 1. Sessions that have the folder selected are disconnected.
    pub fn set_uidvalidity(&self, user: &str, folder: &str, v: u32) {
        let mut st = self.shared.lock();
        if let Some(mb) = st.mbox_mut(user, folder) {
            mb.uidvalidity = v;
            for (i, m) in mb.msgs.iter_mut().enumerate() {
                m.uid = i as u32 + 1;
            }
            mb.uidnext = mb.msgs.len() as u32 + 1;
            mb.vanished.clear();
            mb.bump();
        }
        self.shared.changed(&mut st);
    }

    /// Every message received over SMTP, oldest first.
    pub fn sent(&self) -> Vec<SmtpEnvelope> {
        self.shared.lock().sent.clone()
    }

    /// From now on, every IMAP command line that contains `text` is refused.
    pub fn refuse(&self, text: &str) {
        self.shared.lock().refuse.push(text.to_string());
    }

    /// Takes back every [`FakeServer::refuse`].
    pub fn refuse_nothing(&self) {
        self.shared.lock().refuse.clear();
    }

    /// Every IMAP command line received (tag and command; literals appear
    /// only as their `{n}` marker).
    pub fn imap_log(&self) -> Vec<String> {
        self.shared.lock().imap_log.clone()
    }

    /// The user's folder names, INBOX first, then sorted.
    pub fn folders(&self, user: &str) -> Vec<String> {
        let st = self.shared.lock();
        let mut v: Vec<String> = st
            .users
            .get(user)
            .map(|u| u.mailboxes.iter().map(|m| m.name.clone()).collect())
            .unwrap_or_default();
        v.sort_by(|a, b| (a != "INBOX").cmp(&(b != "INBOX")).then(a.cmp(b)));
        v
    }

    /// The UIDVALIDITY of a folder, if it exists.
    pub fn uidvalidity(&self, user: &str, folder: &str) -> Option<u32> {
        self.shared.lock().mbox(user, folder).map(|m| m.uidvalidity)
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        for port in [self.imap_port, self.smtp_port, self.pop3_port] {
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(500));
        }
        for (_, c) in lock(&self.shared.conns).drain() {
            let _ = c.shutdown(Shutdown::Both);
        }
        self.shared.cond.notify_all();
    }
}

fn spawn_listener(listener: TcpListener, shared: Arc<Shared>, proto: Proto) {
    let _ = thread::Builder::new().name("fake-mail-accept".into()).spawn(move || {
        for conn in listener.incoming() {
            if shared.stop.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = conn else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            let sh = shared.clone();
            let _ = thread::Builder::new()
                .name("fake-mail-session".into())
                .spawn(move || serve(stream, sh, proto));
        }
    });
}

fn serve(stream: TcpStream, sh: Arc<Shared>, proto: Proto) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(SESSION_TIMEOUT));
    let id = sh.next_conn.fetch_add(1, Ordering::SeqCst);
    if let Ok(c) = stream.try_clone() {
        lock(&sh.conns).insert(id, c);
    }
    let conn = Conn::new(stream);
    let sh2 = sh.clone();
    // A bug in the fake must not take the test process down with it.
    let _ = catch_unwind(AssertUnwindSafe(move || match proto {
        Proto::Imap => Imap::new(conn, sh2).run(),
        Proto::Smtp => Smtp::new(conn, sh2).run(),
        Proto::Pop3 => Pop3::new(conn, sh2).run(),
    }));
    lock(&sh.conns).remove(&id);
}

// ---------------------------------------------------------------------------
// Line-oriented connection with its own buffer (survives read timeouts)
// ---------------------------------------------------------------------------

enum Line {
    Got(Vec<u8>),
    Timeout,
    Closed,
}

enum Fill {
    Data,
    Timeout,
    Closed,
}

struct Conn {
    s: TcpStream,
    buf: Vec<u8>,
}

impl Conn {
    fn new(s: TcpStream) -> Conn {
        Conn { s, buf: Vec::new() }
    }

    fn fill(&mut self) -> Fill {
        let mut tmp = [0u8; 16 * 1024];
        match self.s.read(&mut tmp) {
            Ok(0) => Fill::Closed,
            Ok(n) => {
                self.buf.extend_from_slice(&tmp[..n]);
                Fill::Data
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Fill::Timeout,
            Err(e) if e.kind() == ErrorKind::Interrupted => Fill::Data,
            Err(_) => Fill::Closed,
        }
    }

    /// One line without its CRLF (or bare LF).
    fn read_line(&mut self) -> Line {
        loop {
            if let Some(p) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=p).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Line::Got(line);
            }
            if self.buf.len() > MAX_LINE {
                return Line::Closed;
            }
            match self.fill() {
                Fill::Data => {}
                Fill::Timeout => return Line::Timeout,
                Fill::Closed => return Line::Closed,
            }
        }
    }

    /// A line, treating a timeout as the end of the connection.
    fn line(&mut self) -> Option<Vec<u8>> {
        match self.read_line() {
            Line::Got(l) => Some(l),
            _ => None,
        }
    }

    fn read_n(&mut self, n: usize) -> Option<Vec<u8>> {
        while self.buf.len() < n {
            match self.fill() {
                Fill::Data => {}
                _ => return None,
            }
        }
        Some(self.buf.drain(..n).collect())
    }

    fn send(&mut self, b: &[u8]) -> bool {
        self.s.write_all(b).and_then(|_| self.s.flush()).is_ok()
    }
}

// ---------------------------------------------------------------------------
// Small helpers: flags, names, sets, dates, strings
// ---------------------------------------------------------------------------

fn norm_name(name: &str) -> String {
    if name.eq_ignore_ascii_case("INBOX") {
        "INBOX".to_string()
    } else {
        name.trim_end_matches('/').to_string()
    }
}

const SYSTEM_FLAGS: [&str; 5] = ["\\Answered", "\\Flagged", "\\Deleted", "\\Seen", "\\Draft"];

/// System flags get their canonical spelling; keywords are kept as given.
fn canon_flag(f: &str) -> String {
    SYSTEM_FLAGS
        .iter()
        .find(|s| s.eq_ignore_ascii_case(f))
        .map(|s| s.to_string())
        .unwrap_or_else(|| f.to_string())
}

fn clean_flags(flags: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for f in flags {
        let f = canon_flag(&f);
        if f.is_empty() || f.eq_ignore_ascii_case("\\Recent") || has_flag(&out, &f) {
            continue;
        }
        out.push(f);
    }
    out
}

fn has_flag(flags: &[String], f: &str) -> bool {
    flags.iter().any(|x| x.eq_ignore_ascii_case(f))
}

fn same_flags(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().all(|f| has_flag(b, f))
}

#[derive(Clone, Copy, Debug)]
enum Bound {
    N(u32),
    Star,
}

type SeqSet = Vec<(Bound, Bound)>;

/// Parses `1:*`, `5,7:9`, `*`, `3:1`. Zero is invalid.
fn parse_set(s: &str) -> Option<SeqSet> {
    fn bound(s: &str) -> Option<Bound> {
        if s == "*" {
            return Some(Bound::Star);
        }
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        match s.parse::<u32>().ok()? {
            0 => None,
            n => Some(Bound::N(n)),
        }
    }
    if s.is_empty() {
        return None;
    }
    let mut v = Vec::new();
    for part in s.split(',') {
        match part.split_once(':') {
            Some((a, b)) => v.push((bound(a)?, bound(b)?)),
            None => {
                let x = bound(part)?;
                v.push((x, x));
            }
        }
    }
    Some(v)
}

/// Whether `n` is in the set, where `*` means `max`.
fn set_contains(set: &SeqSet, n: u32, max: u32) -> bool {
    let r = |b: Bound| match b {
        Bound::N(x) => x,
        Bound::Star => max,
    };
    set.iter().any(|&(a, b)| {
        let (a, b) = (r(a), r(b));
        n >= a.min(b) && n <= a.max(b)
    })
}

/// `1,3:5,9` from a list of numbers.
fn fmt_set(nums: &[u32]) -> String {
    let mut v = nums.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut parts = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let start = v[i];
        let mut end = start;
        while i + 1 < v.len() && v[i + 1] == end + 1 {
            i += 1;
            end = v[i];
        }
        parts.push(if start == end { start.to_string() } else { format!("{start}:{end}") });
        i += 1;
    }
    parts.join(",")
}

/// Same as [`fmt_set`] but keeps the given order (for COPYUID pairs).
fn fmt_list(nums: &[u32]) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0;
    while i < nums.len() {
        let start = nums[i];
        let mut end = start;
        while i + 1 < nums.len() && nums[i + 1] == end.wrapping_add(1) {
            i += 1;
            end = nums[i];
        }
        parts.push(if start == end { start.to_string() } else { format!("{start}:{end}") });
        i += 1;
    }
    parts.join(",")
}

fn month_index(m: &str) -> Option<u32> {
    util::MONTHS.iter().position(|x| x.eq_ignore_ascii_case(m)).map(|i| i as u32 + 1)
}

/// `05-Dec-2026 10:00:00 +0000`
fn imap_date(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let (y, m, d) = util::civil_from_days(days);
    format!(
        "{:02}-{}-{:04} {:02}:{:02}:{:02} +0000",
        d,
        util::MONTHS[(m as usize - 1).min(11)],
        y,
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

/// Days since the epoch for `d-Mon-yyyy`.
fn parse_day(s: &str) -> Option<i64> {
    let mut it = s.trim().split('-');
    let d: u32 = it.next()?.trim().parse().ok()?;
    let m = month_index(it.next()?)?;
    let y: i64 = it.next()?.parse().ok()?;
    if it.next().is_some() || !(1..=31).contains(&d) {
        return None;
    }
    Some(util::days_from_civil(y, m, d))
}

/// Unix seconds for an APPEND date-time such as `05-Dec-2026 10:00:00 +0100`.
fn parse_date_time(s: &str) -> Option<i64> {
    let mut it = s.split_whitespace();
    let day = parse_day(it.next()?)?;
    let t: Vec<i64> = it.next()?.split(':').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    if t.len() != 3 {
        return None;
    }
    let zone = it.next()?;
    if zone.len() != 5 {
        return None;
    }
    let sign = match &zone[..1] {
        "+" => 1,
        "-" => -1,
        _ => return None,
    };
    let z: i64 = zone[1..].parse().ok()?;
    let offset = sign * ((z / 100) * 3600 + (z % 100) * 60);
    Some(day * 86_400 + t[0] * 3600 + t[1] * 60 + t[2] - offset)
}

fn quote(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            o.push('\\');
        }
        o.push(c);
    }
    o.push('"');
    o
}

/// A quoted string if the bytes are plain printable ASCII, otherwise a literal.
fn put_str(out: &mut Vec<u8>, b: &[u8]) {
    if b.len() < 4096 && b.iter().all(|&c| (0x20..0x7f).contains(&c)) {
        out.push(b'"');
        for &c in b {
            if c == b'"' || c == b'\\' {
                out.push(b'\\');
            }
            out.push(c);
        }
        out.push(b'"');
    } else {
        put_lit(out, b);
    }
}

fn put_lit(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(format!("{{{}}}\r\n", b.len()).as_bytes());
    out.extend_from_slice(b);
}

fn put_nstr(out: &mut Vec<u8>, v: Option<&str>) {
    match v {
        None => out.extend_from_slice(b"NIL"),
        Some(s) => put_str(out, s.as_bytes()),
    }
}

fn b64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let t: Vec<u8> = s.iter().copied().filter(|c| !c.is_ascii_whitespace()).collect();
    if t == b"=" {
        return Some(Vec::new());
    }
    B64.decode(&t).ok()
}

/// `user=U\x01auth=Bearer TOKEN\x01\x01` → (user, token).
fn parse_xoauth2(b: &[u8]) -> Option<(String, String)> {
    let s = String::from_utf8_lossy(b);
    let mut user = None;
    let mut token = None;
    for part in s.split('\x01') {
        if let Some(u) = part.strip_prefix("user=") {
            user = Some(u.to_string());
        } else if let Some(a) = part.strip_prefix("auth=") {
            let a = a.trim();
            if a.len() > 7 && a[..7].eq_ignore_ascii_case("Bearer ") {
                token = Some(a[7..].trim().to_string());
            }
        }
    }
    Some((user?, token?))
}

/// `authzid \0 authcid \0 password` → (user, password).
fn parse_plain(b: &[u8]) -> Option<(String, String)> {
    let parts: Vec<&[u8]> = b.split(|&c| c == 0).collect();
    if parts.len() != 3 {
        return None;
    }
    let user = String::from_utf8_lossy(parts[1]).into_owned();
    let pass = String::from_utf8_lossy(parts[2]).into_owned();
    Some((user, pass))
}

const XOAUTH2_ERROR: &str = r#"{"status":"401","schemes":"Bearer","scope":"https://mail.example.test/"}"#;

// ---------------------------------------------------------------------------
// Message parsing: headers, MIME tree, ENVELOPE, BODYSTRUCTURE
// ---------------------------------------------------------------------------

/// Header fields: (lower-case name, byte span of the whole field incl. its
/// continuation lines and line end).
fn header_spans(hdr: &[u8]) -> Vec<(String, usize, usize)> {
    let mut out: Vec<(String, usize, usize)> = Vec::new();
    let mut i = 0;
    while i < hdr.len() {
        let end = hdr[i..].iter().position(|&b| b == b'\n').map(|p| i + p + 1).unwrap_or(hdr.len());
        let line = &hdr[i..end];
        let content = trim_eol(line);
        if content.is_empty() {
            break;
        }
        if (line[0] == b' ' || line[0] == b'\t') && !out.is_empty() {
            if let Some(last) = out.last_mut() {
                last.2 = end;
            }
        } else {
            let name = match content.iter().position(|&b| b == b':') {
                Some(p) => String::from_utf8_lossy(&content[..p]).trim().to_ascii_lowercase(),
                None => String::new(),
            };
            out.push((name, i, end));
        }
        i = end;
    }
    out
}

fn trim_eol(b: &[u8]) -> &[u8] {
    let mut e = b.len();
    while e > 0 && (b[e - 1] == b'\n' || b[e - 1] == b'\r') {
        e -= 1;
    }
    &b[..e]
}

/// All unfolded values of a header field.
fn header_values(hdr: &[u8], name: &str) -> Vec<String> {
    header_spans(hdr)
        .into_iter()
        .filter(|(n, _, _)| n == name)
        .map(|(_, s, e)| {
            let field = String::from_utf8_lossy(&hdr[s..e]).into_owned();
            let value = field.split_once(':').map(|(_, v)| v).unwrap_or("");
            value.replace("\r\n", "").replace('\n', "").trim().to_string()
        })
        .collect()
}

fn header_value(hdr: &[u8], name: &str) -> Option<String> {
    header_values(hdr, name).into_iter().next()
}

/// Offset where the body starts (just after the blank line).
fn body_offset(raw: &[u8], start: usize, end: usize) -> usize {
    let s = &raw[start..end];
    if s.starts_with(b"\r\n") {
        return start + 2;
    }
    if s.starts_with(b"\n") {
        return start + 1;
    }
    let a = find(s, b"\n\r\n").map(|p| p + 3);
    let b = find(s, b"\n\n").map(|p| p + 2);
    match (a, b) {
        (Some(x), Some(y)) => start + x.min(y),
        (Some(x), None) | (None, Some(x)) => start + x,
        (None, None) => end,
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `type/sub; a=b; c="d"` → ("type/sub", [(a, b), (c, d)]).
fn parse_ctype(v: &str) -> (String, Vec<(String, String)>) {
    let parts = split_unquoted(v, ';');
    let mime = parts.first().map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
    let mut params = Vec::new();
    for p in parts.iter().skip(1) {
        if let Some((k, val)) = p.split_once('=') {
            let mut k = k.trim().to_ascii_lowercase();
            let mut val = val.trim().to_string();
            if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                val = val[1..val.len() - 1].replace("\\\"", "\"").replace("\\\\", "\\");
            }
            // RFC 2231 `name*=utf-8''caf%C3%A9`.
            if let Some(stripped) = k.strip_suffix('*') {
                k = stripped.to_string();
                if val.matches('\'').count() >= 2 {
                    if let Some(p) = val.rfind('\'') {
                        val = percent_decode(&val[p + 1..]);
                    }
                }
            }
            if !k.is_empty() {
                params.push((k, val));
            }
        }
    }
    (mime, params)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Splits on `sep` outside double quotes.
fn split_unquoted(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut inq = false;
    let mut esc = false;
    for c in s.chars() {
        if esc {
            cur.push(c);
            esc = false;
            continue;
        }
        match c {
            '\\' if inq => {
                cur.push(c);
                esc = true;
            }
            '"' => {
                inq = !inq;
                cur.push(c);
            }
            c if c == sep && !inq => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// A MIME entity: offsets into the raw message.
struct Entity {
    start: usize,
    body_start: usize,
    end: usize,
    mime: String,
    params: Vec<(String, String)>,
    children: Vec<Entity>,
    /// The encapsulated message of a message/rfc822 part.
    inner: Option<Box<Entity>>,
}

fn parse_entity(raw: &[u8], start: usize, end: usize, default_mime: &str, depth: u32) -> Entity {
    let body_start = body_offset(raw, start, end);
    let hdr = &raw[start..body_start];
    let (mime, params) = match header_value(hdr, "content-type") {
        Some(v) if v.contains('/') => parse_ctype(&v),
        _ => (default_mime.to_string(), Vec::new()),
    };
    let mut e = Entity { start, body_start, end, mime, params, children: Vec::new(), inner: None };
    if depth < 20 {
        if e.mime.starts_with("multipart/") {
            if let Some(b) = param(&e.params, "boundary") {
                let child_default = if e.mime == "multipart/digest" { "message/rfc822" } else { "text/plain" };
                for (s, t) in split_multipart(raw, body_start, end, b) {
                    e.children.push(parse_entity(raw, s, t, child_default, depth + 1));
                }
            }
        } else if e.mime == "message/rfc822" {
            e.inner = Some(Box::new(parse_entity(raw, body_start, end, "text/plain", depth + 1)));
        }
    }
    e
}

fn param<'a>(params: &'a [(String, String)], k: &str) -> Option<&'a str> {
    params.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

/// Spans of the parts of a multipart body (excluding the CRLF before each
/// delimiter).
fn split_multipart(raw: &[u8], s: usize, e: usize, boundary: &str) -> Vec<(usize, usize)> {
    let delim = format!("--{boundary}");
    let delim = delim.as_bytes();
    // (line start, next line start, is close delimiter)
    let mut marks: Vec<(usize, usize, bool)> = Vec::new();
    let mut i = s;
    while i < e {
        let line_end = raw[i..e].iter().position(|&b| b == b'\n').map(|p| i + p).unwrap_or(e);
        let line = trim_eol(&raw[i..line_end]);
        if line.starts_with(delim) {
            let rest = &line[delim.len()..];
            if rest.starts_with(b"--") {
                marks.push((i, (line_end + 1).min(e), true));
                break;
            } else if rest.iter().all(|c| c.is_ascii_whitespace()) {
                marks.push((i, (line_end + 1).min(e), false));
            }
        }
        i = line_end + 1;
    }
    let mut parts = Vec::new();
    for k in 0..marks.len() {
        if marks[k].2 {
            break;
        }
        let cs = marks[k].1;
        let mut ce = marks.get(k + 1).map(|m| m.0).unwrap_or(e);
        if marks.get(k + 1).is_some() && ce > cs && raw[ce - 1] == b'\n' {
            ce -= 1;
            if ce > cs && raw[ce - 1] == b'\r' {
                ce -= 1;
            }
        }
        parts.push((cs, ce.max(cs)));
    }
    parts
}

/// Child `n` (1-based) of a message-like entity, following RFC 3501 part
/// numbering.
fn child(e: &Entity, n: usize) -> Option<&Entity> {
    let m = e.inner.as_deref().unwrap_or(e);
    if !m.children.is_empty() {
        m.children.get(n.checked_sub(1)?)
    } else if n == 1 {
        Some(m)
    } else {
        None
    }
}

/// The bytes of a BODY[section].
fn section_bytes(raw: &[u8], section: &str) -> Option<Vec<u8>> {
    let root = parse_entity(raw, 0, raw.len(), "text/plain", 0);
    let up = section.trim().to_ascii_uppercase();
    let mut rest = up.as_str();
    let mut path = Vec::new();
    loop {
        let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            break;
        }
        path.push(rest[..digits].parse::<usize>().ok()?);
        rest = &rest[digits..];
        if let Some(r) = rest.strip_prefix('.') {
            rest = r;
        } else if rest.is_empty() {
            break;
        } else {
            return None;
        }
    }
    let mut ent = &root;
    // The first step from the root counts the root's own parts.
    for (i, &n) in path.iter().enumerate() {
        ent = if i == 0 {
            if !root.children.is_empty() {
                root.children.get(n.checked_sub(1)?)?
            } else if n == 1 {
                &root
            } else {
                return None;
            }
        } else {
            child(ent, n)?
        };
    }
    let spec = rest.trim();
    // HEADER/TEXT apply to a message: the root, or an encapsulated one.
    let msg = if path.is_empty() { Some(&root) } else { ent.inner.as_deref() };
    if spec.is_empty() {
        return Some(if path.is_empty() { raw.to_vec() } else { raw[ent.body_start..ent.end].to_vec() });
    }
    if spec == "MIME" {
        return if path.is_empty() { None } else { Some(raw[ent.start..ent.body_start].to_vec()) };
    }
    let m = msg?;
    if spec == "HEADER" {
        return Some(raw[m.start..m.body_start].to_vec());
    }
    if spec == "TEXT" {
        return Some(raw[m.body_start..m.end].to_vec());
    }
    let (not, list) = if let Some(l) = spec.strip_prefix("HEADER.FIELDS.NOT") {
        (true, l)
    } else {
        (false, spec.strip_prefix("HEADER.FIELDS")?)
    };
    let names: Vec<String> = list
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .split_whitespace()
        .map(|n| n.trim_matches('"').to_ascii_lowercase())
        .collect();
    let hdr = &raw[m.start..m.body_start];
    let mut out = Vec::new();
    for (name, s, e) in header_spans(hdr) {
        if names.contains(&name) != not {
            out.extend_from_slice(&hdr[s..e]);
            if !out.ends_with(b"\n") {
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    out.extend_from_slice(b"\r\n");
    Some(out)
}

/// Splits an address list on commas outside quotes, angle brackets and
/// comments.
fn split_addrs(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut q, mut a, mut c, mut esc) = (false, 0i32, 0i32, false);
    for ch in s.chars() {
        if esc {
            esc = false;
            cur.push(ch);
            continue;
        }
        match ch {
            '\\' if q => esc = true,
            '"' => q = !q,
            '<' if !q => a += 1,
            '>' if !q => a -= 1,
            '(' if !q => c += 1,
            ')' if !q => c -= 1,
            ',' if !q && a <= 0 && c <= 0 => {
                out.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(ch);
    }
    out.push(cur);
    out
}

/// (display name, mailbox, host) of one address.
fn parse_addr(item: &str) -> Option<(Option<String>, String, Option<String>)> {
    let mut item = item.trim();
    // Group syntax: "Friends: a@b, c@d;" — drop the group label.
    if let Some(colon) = item.find(':') {
        let before = &item[..colon];
        if !before.contains('<') && !before.contains('@') && !before.contains('"') {
            item = item[colon + 1..].trim();
        }
    }
    let item = item.trim_end_matches(';').trim();
    let (name, addr) = match item.rfind('<') {
        Some(lt) => {
            let close = item[lt..].find('>').map(|p| lt + p).unwrap_or(item.len());
            let name = item[..lt].trim().trim_matches('"').replace("\\\"", "\"");
            (if name.is_empty() { None } else { Some(name) }, item[lt + 1..close].trim().to_string())
        }
        None => {
            let a = match item.find('(') {
                Some(p) => &item[..p],
                None => item,
            };
            (None, a.trim().to_string())
        }
    };
    if addr.is_empty() {
        return None;
    }
    Some(match addr.rfind('@') {
        Some(at) => (name, addr[..at].to_string(), Some(addr[at + 1..].to_string())),
        None => (name, addr, None),
    })
}

fn put_addrs(out: &mut Vec<u8>, v: Option<&str>) {
    let list: Vec<_> = v.map(|s| split_addrs(s).iter().filter_map(|a| parse_addr(a)).collect()).unwrap_or_default();
    if list.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for (name, mbox, host) in list {
        out.push(b'(');
        put_nstr(out, name.as_deref());
        out.extend_from_slice(b" NIL ");
        put_str(out, mbox.as_bytes());
        out.push(b' ');
        put_nstr(out, host.as_deref());
        out.push(b')');
    }
    out.push(b')');
}

fn put_envelope(out: &mut Vec<u8>, hdr: &[u8]) {
    let get = |n: &str| header_value(hdr, n);
    let from = get("from");
    out.push(b'(');
    put_nstr(out, get("date").as_deref());
    out.push(b' ');
    put_nstr(out, get("subject").as_deref());
    out.push(b' ');
    put_addrs(out, from.as_deref());
    out.push(b' ');
    put_addrs(out, get("sender").or_else(|| from.clone()).as_deref());
    out.push(b' ');
    put_addrs(out, get("reply-to").or_else(|| from.clone()).as_deref());
    for f in ["to", "cc", "bcc"] {
        out.push(b' ');
        put_addrs(out, get(f).as_deref());
    }
    out.push(b' ');
    put_nstr(out, get("in-reply-to").as_deref());
    out.push(b' ');
    put_nstr(out, get("message-id").as_deref());
    out.push(b')');
}

fn put_params(out: &mut Vec<u8>, params: &[(String, String)]) {
    if params.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for (i, (k, v)) in params.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        put_str(out, k.to_ascii_uppercase().as_bytes());
        out.push(b' ');
        put_str(out, v.as_bytes());
    }
    out.push(b')');
}

fn put_disposition(out: &mut Vec<u8>, hdr: &[u8]) {
    match header_value(hdr, "content-disposition") {
        Some(v) if !v.trim().is_empty() => {
            let parts = split_unquoted(&v, ';');
            let kind = parts[0].trim().to_ascii_uppercase();
            let (_, params) = parse_ctype(&format!("x/x;{}", parts[1..].join(";")));
            out.push(b'(');
            put_str(out, kind.as_bytes());
            out.push(b' ');
            put_params(out, &params);
            out.push(b')');
        }
        _ => out.extend_from_slice(b"NIL"),
    }
}

fn put_bodystructure(out: &mut Vec<u8>, raw: &[u8], e: &Entity, ext: bool) {
    if !e.children.is_empty() {
        out.push(b'(');
        for c in &e.children {
            put_bodystructure(out, raw, c, ext);
        }
        out.push(b' ');
        let sub = e.mime.split_once('/').map(|x| x.1).unwrap_or("mixed").to_ascii_uppercase();
        put_str(out, sub.as_bytes());
        if ext {
            out.push(b' ');
            put_params(out, &e.params);
            out.push(b' ');
            put_disposition(out, &raw[e.start..e.body_start]);
            out.extend_from_slice(b" NIL NIL");
        }
        out.push(b')');
        return;
    }
    let hdr = &raw[e.start..e.body_start];
    let body = &raw[e.body_start..e.end];
    // A multipart without parts is not representable; call it text/plain.
    let mime = if e.mime.starts_with("multipart/") { "text/plain" } else { e.mime.as_str() };
    let (typ, sub) = mime.split_once('/').unwrap_or(("text", "plain"));
    let mut params = e.params.clone();
    if typ == "text" && param(&params, "charset").is_none() {
        params.insert(0, ("charset".into(), "us-ascii".into()));
    }
    let enc = header_value(hdr, "content-transfer-encoding").unwrap_or_else(|| "7BIT".into()).to_ascii_uppercase();
    let lines = body.iter().filter(|&&b| b == b'\n').count();
    out.push(b'(');
    put_str(out, typ.to_ascii_uppercase().as_bytes());
    out.push(b' ');
    put_str(out, sub.to_ascii_uppercase().as_bytes());
    out.push(b' ');
    put_params(out, &params);
    out.push(b' ');
    put_nstr(out, header_value(hdr, "content-id").as_deref());
    out.push(b' ');
    put_nstr(out, header_value(hdr, "content-description").as_deref());
    out.push(b' ');
    put_str(out, enc.as_bytes());
    out.extend_from_slice(format!(" {}", body.len()).as_bytes());
    if mime == "message/rfc822" {
        if let Some(inner) = &e.inner {
            out.push(b' ');
            put_envelope(out, &raw[inner.start..inner.body_start]);
            out.push(b' ');
            put_bodystructure(out, raw, inner, ext);
        }
        out.extend_from_slice(format!(" {lines}").as_bytes());
    } else if typ == "text" {
        out.extend_from_slice(format!(" {lines}").as_bytes());
    }
    if ext {
        out.extend_from_slice(b" NIL ");
        put_disposition(out, hdr);
        out.extend_from_slice(b" NIL NIL");
    }
    out.push(b')');
}

/// Decodes RFC 2047 encoded words (`=?utf-8?B?...?=`), best effort.
fn decode_words(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    let mut last_encoded = false;
    while let Some(start) = rest.find("=?") {
        let after = &rest[start + 2..];
        let parsed = (|| {
            let (charset, r) = after.split_once('?')?;
            let (enc, r) = r.split_once('?')?;
            let end = r.find("?=")?;
            let text = &r[..end];
            let bytes = match enc.to_ascii_uppercase().as_str() {
                "B" => B64.decode(text.trim()).ok()?,
                "Q" => {
                    let t = text.replace('_', " ");
                    let b = t.as_bytes();
                    let mut v = Vec::new();
                    let mut i = 0;
                    while i < b.len() {
                        if b[i] == b'=' && i + 2 < b.len() {
                            if let Ok(x) = u8::from_str_radix(&t[i + 1..i + 3], 16) {
                                v.push(x);
                                i += 3;
                                continue;
                            }
                        }
                        v.push(b[i]);
                        i += 1;
                    }
                    v
                }
                _ => return None,
            };
            let cs = charset.to_ascii_lowercase();
            let text = if cs.contains("8859-1") || cs.contains("1252") || cs == "latin1" {
                bytes.iter().map(|&b| b as char).collect()
            } else {
                String::from_utf8_lossy(&bytes).into_owned()
            };
            let consumed = start + 2 + charset.len() + 1 + enc.len() + 1 + end + 2;
            Some((text, consumed))
        })();
        match parsed {
            Some((text, consumed)) => {
                let between = &rest[..start];
                // Whitespace between two encoded words is dropped.
                if !(last_encoded && between.trim().is_empty()) {
                    out.push_str(between);
                }
                out.push_str(&text);
                last_encoded = true;
                rest = &rest[consumed.min(rest.len())..];
            }
            None => {
                last_encoded = false;
                out.push_str(&rest[..start + 2]);
                rest = &rest[start + 2..];
            }
        }
    }
    out.push_str(rest);
    out
}

// ---------------------------------------------------------------------------
// IMAP command tokenizer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Tok {
    Atom(String),
    Str(Vec<u8>),
    List(Vec<Tok>),
}

impl Tok {
    fn atom(&self) -> Option<&str> {
        match self {
            Tok::Atom(a) => Some(a),
            _ => None,
        }
    }

    fn upper(&self) -> Option<String> {
        self.atom().map(|a| a.to_ascii_uppercase())
    }

    /// An astring: atom, quoted string or literal.
    fn astr(&self) -> Option<String> {
        match self {
            Tok::Atom(a) => Some(a.clone()),
            Tok::Str(b) => Some(String::from_utf8_lossy(b).into_owned()),
            Tok::List(_) => None,
        }
    }

    fn num<T: std::str::FromStr>(&self) -> Option<T> {
        self.atom()?.parse().ok()
    }
}

struct Lexer<'a> {
    s: &'a [u8],
    i: usize,
    lits: VecDeque<Vec<u8>>,
}

fn tokenize(s: &[u8], lits: VecDeque<Vec<u8>>) -> Result<Vec<Tok>, ()> {
    let mut lx = Lexer { s, i: 0, lits };
    lx.items(0)
}

impl Lexer<'_> {
    fn items(&mut self, depth: u32) -> Result<Vec<Tok>, ()> {
        let mut v = Vec::new();
        loop {
            while self.i < self.s.len() && self.s[self.i] == b' ' {
                self.i += 1;
            }
            if self.i >= self.s.len() {
                return if depth > 0 { Err(()) } else { Ok(v) };
            }
            match self.s[self.i] {
                b'(' => {
                    if depth > 32 {
                        return Err(());
                    }
                    self.i += 1;
                    v.push(Tok::List(self.items(depth + 1)?));
                }
                b')' => {
                    if depth == 0 {
                        return Err(());
                    }
                    self.i += 1;
                    return Ok(v);
                }
                b'"' => v.push(self.quoted()?),
                b'{' => v.push(self.literal()?),
                _ => v.push(self.atom()),
            }
        }
    }

    fn quoted(&mut self) -> Result<Tok, ()> {
        self.i += 1;
        let mut out = Vec::new();
        while self.i < self.s.len() {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'\\' => {
                    let n = *self.s.get(self.i).ok_or(())?;
                    out.push(n);
                    self.i += 1;
                }
                b'"' => return Ok(Tok::Str(out)),
                _ => out.push(c),
            }
        }
        Err(())
    }

    fn literal(&mut self) -> Result<Tok, ()> {
        let close = self.s[self.i..].iter().position(|&b| b == b'}').ok_or(())? + self.i;
        let inner = &self.s[self.i + 1..close];
        let inner = inner.strip_suffix(b"+").unwrap_or(inner);
        if inner.is_empty() || !inner.iter().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        self.i = close + 1;
        self.lits.pop_front().map(Tok::Str).ok_or(())
    }

    fn atom(&mut self) -> Tok {
        let start = self.i;
        let mut br = 0u32;
        while self.i < self.s.len() {
            let c = self.s[self.i];
            if c == b'[' {
                br += 1;
            } else if c == b']' {
                br = br.saturating_sub(1);
            } else if br == 0 && (c == b' ' || c == b'(' || c == b')') {
                break;
            }
            self.i += 1;
        }
        Tok::Atom(String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
    }
}

/// If the line ends with `{n}` or `{n+}`, returns (n, plus).
fn trailing_literal(line: &[u8]) -> Option<(usize, bool)> {
    let body = line.strip_suffix(b"}")?;
    let open = body.iter().rposition(|&b| b == b'{')?;
    let inner = &body[open + 1..];
    let (digits, plus) = match inner.strip_suffix(b"+") {
        Some(d) => (d, true),
        None => (inner, false),
    };
    if digits.is_empty() || digits.len() > 12 || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((std::str::from_utf8(digits).ok()?.parse().ok()?, plus))
}

// ---------------------------------------------------------------------------
// IMAP session
// ---------------------------------------------------------------------------

/// The selected mailbox as this session has seen it.
struct Sel {
    id: u64,
    uidvalidity: u32,
    read_only: bool,
    /// UIDs by sequence number (index + 1), as last reported to the client.
    view: Vec<u32>,
    /// Mod-sequence of each message as last reported.
    known: HashMap<u32, u64>,
}

enum Done {
    Ok(String),
    No(String),
    Bad(String),
    /// LOGOUT: send the tagged OK, then close.
    Logout,
    /// Close the connection without a tagged reply.
    Close,
}

fn bad(s: &str) -> Done {
    Done::Bad(s.to_string())
}

#[derive(Clone, Debug, PartialEq)]
enum FItem {
    Flags,
    Uid,
    IDate,
    Size,
    Env,
    /// BODY (false) or BODYSTRUCTURE (true).
    Bs(bool),
    ModSeq,
    Sec { peek: bool, sec: String, partial: Option<(usize, usize)>, label: String },
}

fn parse_fetch_item(a: &str) -> Result<FItem, String> {
    let up = a.to_ascii_uppercase();
    let sec = |peek: bool, sec: &str, label: &str| FItem::Sec {
        peek,
        sec: sec.into(),
        partial: None,
        label: label.into(),
    };
    Ok(match up.as_str() {
        "FLAGS" => FItem::Flags,
        "UID" => FItem::Uid,
        "INTERNALDATE" => FItem::IDate,
        "RFC822.SIZE" => FItem::Size,
        "ENVELOPE" => FItem::Env,
        "BODY" => FItem::Bs(false),
        "BODYSTRUCTURE" => FItem::Bs(true),
        "MODSEQ" => FItem::ModSeq,
        "RFC822" => sec(false, "", "RFC822"),
        "RFC822.HEADER" => sec(true, "HEADER", "RFC822.HEADER"),
        "RFC822.TEXT" => sec(false, "TEXT", "RFC822.TEXT"),
        _ => {
            let lb = a.find('[').ok_or_else(|| format!("Unknown fetch item {a}"))?;
            let rb = a.rfind(']').ok_or("Missing ]")?;
            if rb < lb {
                return Err("Bad section".into());
            }
            let peek = match &up[..lb] {
                "BODY" => false,
                "BODY.PEEK" => true,
                _ => return Err(format!("Unknown fetch item {a}")),
            };
            let section = &a[lb + 1..rb];
            let after = &a[rb + 1..];
            let partial = if after.is_empty() {
                None
            } else {
                let p = after.strip_prefix('<').and_then(|x| x.strip_suffix('>')).ok_or("Bad partial")?;
                let (o, n) = p.split_once('.').ok_or("Bad partial")?;
                Some((o.parse().map_err(|_| "Bad partial")?, n.parse().map_err(|_| "Bad partial")?))
            };
            let mut label = format!("BODY[{section}]");
            if let Some((o, _)) = partial {
                label.push_str(&format!("<{o}>"));
            }
            FItem::Sec { peek, sec: section.to_string(), partial, label }
        }
    })
}

fn parse_fetch_items(t: &Tok) -> Result<Vec<FItem>, String> {
    use FItem::*;
    match t {
        Tok::Atom(a) => Ok(match a.to_ascii_uppercase().as_str() {
            "ALL" => vec![Flags, IDate, Size, Env],
            "FAST" => vec![Flags, IDate, Size],
            "FULL" => vec![Flags, IDate, Size, Env, Bs(false)],
            _ => vec![parse_fetch_item(a)?],
        }),
        Tok::List(l) => l
            .iter()
            .map(|x| x.atom().ok_or_else(|| "Bad fetch item".to_string()).and_then(parse_fetch_item))
            .collect(),
        Tok::Str(_) => Err("Bad fetch item".into()),
    }
}

/// A parsed SEARCH key.
enum SKey {
    All,
    Nothing,
    Flag(String, bool),
    Seq(SeqSet),
    Uid(SeqSet),
    /// (op: -1 before, 0 on, 1 since; sent date?; day)
    Date(i8, bool, i64),
    Larger(u64),
    Smaller(u64),
    Header(String, String),
    Text(String),
    Body(String),
    ModSeq(u64),
    Not(Box<SKey>),
    Or(Box<SKey>, Box<SKey>),
    And(Vec<SKey>),
}

fn parse_search_key(t: &[Tok], i: &mut usize, used_modseq: &mut bool) -> Result<SKey, String> {
    let tok = t.get(*i).ok_or("Missing search key")?;
    *i += 1;
    let arg = |i: &mut usize| -> Result<String, String> {
        let v = t.get(*i).and_then(Tok::astr).ok_or("Missing search argument")?;
        *i += 1;
        Ok(v)
    };
    let a = match tok {
        Tok::List(l) => {
            let mut j = 0;
            let mut v = Vec::new();
            while j < l.len() {
                v.push(parse_search_key(l, &mut j, used_modseq)?);
            }
            return Ok(SKey::And(v));
        }
        Tok::Str(_) => return Err("Unexpected string in search".into()),
        Tok::Atom(a) => a,
    };
    let flag = |f: &str, on: bool| Ok(SKey::Flag(f.to_string(), on));
    match a.to_ascii_uppercase().as_str() {
        "ALL" | "OLD" => Ok(SKey::All),
        "NEW" | "RECENT" => Ok(SKey::Nothing),
        "ANSWERED" => flag("\\Answered", true),
        "UNANSWERED" => flag("\\Answered", false),
        "DELETED" => flag("\\Deleted", true),
        "UNDELETED" => flag("\\Deleted", false),
        "DRAFT" => flag("\\Draft", true),
        "UNDRAFT" => flag("\\Draft", false),
        "FLAGGED" => flag("\\Flagged", true),
        "UNFLAGGED" => flag("\\Flagged", false),
        "SEEN" => flag("\\Seen", true),
        "UNSEEN" => flag("\\Seen", false),
        "KEYWORD" => Ok(SKey::Flag(arg(i)?, true)),
        "UNKEYWORD" => Ok(SKey::Flag(arg(i)?, false)),
        k @ ("SINCE" | "BEFORE" | "ON" | "SENTSINCE" | "SENTBEFORE" | "SENTON") => {
            let day = parse_day(&arg(i)?).ok_or("Bad date")?;
            let op = if k.ends_with("SINCE") {
                1
            } else if k.ends_with("BEFORE") {
                -1
            } else {
                0
            };
            Ok(SKey::Date(op, k.starts_with("SENT"), day))
        }
        "LARGER" => Ok(SKey::Larger(arg(i)?.parse().map_err(|_| "Bad number")?)),
        "SMALLER" => Ok(SKey::Smaller(arg(i)?.parse().map_err(|_| "Bad number")?)),
        "HEADER" => {
            let name = arg(i)?.to_ascii_lowercase();
            Ok(SKey::Header(name, arg(i)?))
        }
        h @ ("SUBJECT" | "FROM" | "TO" | "CC" | "BCC") => Ok(SKey::Header(h.to_ascii_lowercase(), arg(i)?)),
        "TEXT" => Ok(SKey::Text(arg(i)?)),
        "BODY" => Ok(SKey::Body(arg(i)?)),
        "UID" => Ok(SKey::Uid(parse_set(&arg(i)?).ok_or("Bad UID set")?)),
        "MODSEQ" => {
            // Optional entry name and type before the number.
            if matches!(t.get(*i), Some(Tok::Str(_))) {
                *i += 2;
            }
            *used_modseq = true;
            Ok(SKey::ModSeq(arg(i)?.parse().map_err(|_| "Bad mod-sequence")?))
        }
        "NOT" => Ok(SKey::Not(Box::new(parse_search_key(t, i, used_modseq)?))),
        "OR" => {
            let x = parse_search_key(t, i, used_modseq)?;
            let y = parse_search_key(t, i, used_modseq)?;
            Ok(SKey::Or(Box::new(x), Box::new(y)))
        }
        _ => parse_set(a).map(SKey::Seq).ok_or_else(|| format!("Unknown search key {a}")),
    }
}

struct SearchCtx {
    seq: u32,
    max_seq: u32,
    max_uid: u32,
}

fn contains_ci(hay: &str, needle: &str) -> bool {
    hay.to_lowercase().contains(&needle.to_lowercase())
}

fn search_match(k: &SKey, c: &SearchCtx, m: &Msg) -> bool {
    let raw = &m.raw[..];
    let hdr_end = body_offset(raw, 0, raw.len());
    let hdr = &raw[..hdr_end];
    match k {
        SKey::All => true,
        SKey::Nothing => false,
        SKey::Flag(f, on) => has_flag(&m.flags, f) == *on,
        SKey::Seq(s) => set_contains(s, c.seq, c.max_seq),
        SKey::Uid(s) => set_contains(s, m.uid, c.max_uid),
        SKey::Date(op, sent, day) => {
            let ts = if *sent {
                mail_parser::MessageParser::default()
                    .parse_headers(raw)
                    .and_then(|p| p.date().map(|d| d.to_timestamp()))
                    .unwrap_or(m.internal_date)
            } else {
                m.internal_date
            };
            let d = ts.div_euclid(86_400);
            match op {
                1 => d >= *day,
                -1 => d < *day,
                _ => d == *day,
            }
        }
        SKey::Larger(n) => raw.len() as u64 > *n,
        SKey::Smaller(n) => (raw.len() as u64) < *n,
        SKey::Header(name, v) => header_values(hdr, name)
            .iter()
            .any(|h| v.is_empty() || contains_ci(h, v) || contains_ci(&decode_words(h), v)),
        SKey::Text(v) => {
            contains_ci(&String::from_utf8_lossy(raw), v)
                || header_spans(hdr).iter().any(|(_, s, e)| contains_ci(&decode_words(&String::from_utf8_lossy(&hdr[*s..*e])), v))
        }
        SKey::Body(v) => contains_ci(&String::from_utf8_lossy(&raw[hdr_end..]), v),
        SKey::ModSeq(n) => m.modseq >= *n,
        SKey::Not(x) => !search_match(x, c, m),
        SKey::Or(x, y) => search_match(x, c, m) || search_match(y, c, m),
        SKey::And(v) => v.iter().all(|x| search_match(x, c, m)),
    }
}

/// Wildcard match for LIST: `*` matches anything, `%` anything but `/`.
fn wild(p: &[u8], n: &[u8]) -> bool {
    if p.len() > 512 {
        return false;
    }
    // dp[i][j]: p[i..] matches n[j..]
    let (pl, nl) = (p.len(), n.len());
    let mut dp = vec![vec![false; nl + 1]; pl + 1];
    dp[pl][nl] = true;
    for i in (0..pl).rev() {
        for j in (0..=nl).rev() {
            dp[i][j] = match p[i] {
                b'*' => dp[i + 1][j] || (j < nl && dp[i][j + 1]),
                b'%' => dp[i + 1][j] || (j < nl && n[j] != b'/' && dp[i][j + 1]),
                c => j < nl && n[j] == c && dp[i + 1][j + 1],
            };
        }
    }
    dp[0][0]
}

fn list_match(pattern: &str, name: &str) -> bool {
    wild(pattern.as_bytes(), name.as_bytes())
        || (name == "INBOX" && wild(pattern.to_ascii_uppercase().as_bytes(), b"INBOX"))
}

fn capabilities(o: &FakeOptions) -> String {
    let mut c = vec!["IMAP4rev1"];
    if o.literal_plus {
        c.push("LITERAL+");
    }
    c.extend(["SASL-IR", "ID", "NAMESPACE", "ENABLE", "UNSELECT", "CHILDREN"]);
    for (on, name) in [
        (o.idle, "IDLE"),
        (o.uidplus, "UIDPLUS"),
        (o.move_ext, "MOVE"),
        (o.condstore, "CONDSTORE"),
        (o.qresync, "QRESYNC"),
        (o.special_use, "SPECIAL-USE"),
    ] {
        if on {
            c.push(name);
        }
    }
    c.push("AUTH=PLAIN");
    if o.oauth_token.is_some() {
        c.push("AUTH=XOAUTH2");
    }
    c.join(" ")
}

fn flag_list(flags: &[String]) -> String {
    format!("({})", flags.join(" "))
}

struct Imap {
    conn: Conn,
    sh: Arc<Shared>,
    out: Vec<u8>,
    user: Option<String>,
    sel: Option<Sel>,
    condstore: bool,
    qresync: bool,
}

impl Imap {
    fn new(conn: Conn, sh: Arc<Shared>) -> Imap {
        Imap { conn, sh, out: Vec::new(), user: None, sel: None, condstore: false, qresync: false }
    }

    fn put(&mut self, s: &str) {
        self.out.extend_from_slice(s.as_bytes());
        self.out.extend_from_slice(b"\r\n");
    }

    fn flush(&mut self) -> bool {
        let out = std::mem::take(&mut self.out);
        out.is_empty() || self.conn.send(&out)
    }

    fn run(mut self) {
        let greeting = format!("* OK [CAPABILITY {}] MailForge fake IMAP ready", capabilities(&self.sh.opts));
        self.put(&greeting);
        if !self.flush() {
            return;
        }
        loop {
            if self.sh.stop.load(Ordering::SeqCst) {
                return;
            }
            let Some((text, lits)) = self.read_command() else { return };
            if text.iter().all(|b| b.is_ascii_whitespace()) && lits.is_empty() {
                continue;
            }
            if !self.command(text, lits) {
                let _ = self.flush();
                return;
            }
            if !self.flush() {
                return;
            }
        }
    }

    /// Reads one command line, collecting literals.
    fn read_command(&mut self) -> Option<(Vec<u8>, VecDeque<Vec<u8>>)> {
        let mut text = Vec::new();
        let mut lits = VecDeque::new();
        loop {
            let line = self.conn.line()?;
            text.extend_from_slice(&line);
            match trailing_literal(&line) {
                Some((n, plus)) => {
                    if n > MAX_LITERAL || text.len() > MAX_LINE {
                        self.put("* BYE Literal too large");
                        let _ = self.flush();
                        return None;
                    }
                    if !plus {
                        self.put("+ Ready for literal data");
                        if !self.flush() {
                            return None;
                        }
                    }
                    lits.push_back(self.conn.read_n(n)?);
                }
                None => return Some((text, lits)),
            }
        }
    }

    /// Runs one command; false means close the connection.
    fn command(&mut self, text: Vec<u8>, lits: VecDeque<Vec<u8>>) -> bool {
        let line = String::from_utf8_lossy(&text).into_owned();
        lock(&self.sh.state).imap_log.push(line.clone());
        let first_word = line.split(' ').next().unwrap_or("").to_string();
        let good_tag = |t: &str| !t.is_empty() && t != "*" && t != "+" && !t.contains(['(', ')', '{', '"', '%']);
        let toks = match tokenize(&text, lits) {
            Ok(t) => t,
            Err(()) => {
                let tag = if good_tag(&first_word) { first_word } else { "*".into() };
                self.put(&format!("{tag} BAD Syntax error"));
                return true;
            }
        };
        let tag = match toks.first() {
            Some(Tok::Atom(t)) if good_tag(t) => t.clone(),
            _ => {
                self.put("* BAD Missing or invalid tag");
                return true;
            }
        };
        let Some(cmd) = toks.get(1).and_then(Tok::upper) else {
            self.put(&format!("{tag} BAD Missing command"));
            return true;
        };
        let (cmd, uid, args) = if cmd == "UID" {
            match toks.get(2).and_then(Tok::upper) {
                Some(sub) => (sub, true, &toks[3..]),
                None => {
                    self.put(&format!("{tag} BAD Missing UID command"));
                    return true;
                }
            }
        } else {
            (cmd, false, &toks[2..])
        };
        let needs_sel = matches!(
            cmd.as_str(),
            "CHECK" | "CLOSE" | "UNSELECT" | "EXPUNGE" | "SEARCH" | "FETCH" | "STORE" | "COPY" | "MOVE"
        );
        if uid && !matches!(cmd.as_str(), "FETCH" | "STORE" | "SEARCH" | "COPY" | "MOVE" | "EXPUNGE") {
            self.put(&format!("{tag} BAD Unknown UID command"));
            return true;
        }
        let pre_auth = matches!(
            cmd.as_str(),
            "CAPABILITY" | "NOOP" | "LOGOUT" | "ID" | "LOGIN" | "AUTHENTICATE" | "STARTTLS"
        );
        let refused = {
            let st = lock(&self.sh.state);
            let line = st.imap_log.last().cloned().unwrap_or_default();
            st.refuse.iter().any(|t| line.contains(t))
        };
        let done = if refused {
            Done::No("refused by the test".into())
        } else if !pre_auth && self.user.is_none() {
            bad("Not authenticated")
        } else if needs_sel && self.sel.is_none() {
            bad("No mailbox selected")
        } else {
            if needs_sel {
                let sh = self.sh.clone();
                let st = sh.lock();
                if !self.sync(&st, false) {
                    return false;
                }
            }
            self.run_cmd(&tag, &cmd, uid, args)
        };
        let (status, text) = match done {
            Done::Close => return false,
            Done::Logout => {
                self.put(&format!("{tag} OK LOGOUT completed"));
                return false;
            }
            Done::Ok(t) => ("OK", t),
            Done::No(t) => ("NO", t),
            Done::Bad(t) => ("BAD", t),
        };
        // Report pending changes before the tagged reply, like real servers.
        // No EXPUNGEs during FETCH, STORE, SEARCH and COPY (RFC 3501 7.4.1).
        if self.sel.is_some() {
            let allow = uid || !matches!(cmd.as_str(), "FETCH" | "STORE" | "SEARCH" | "COPY");
            let sh = self.sh.clone();
            let mut st = sh.lock();
            sh.changed(&mut st);
            if !self.sync(&st, allow) {
                return false;
            }
        } else {
            let sh = self.sh.clone();
            let mut st = sh.lock();
            sh.changed(&mut st);
        }
        self.put(&format!("{tag} {status} {text}"));
        true
    }

    /// Sends untagged updates for changes made since the client last looked.
    /// Returns false (after writing BYE) if the session must end.
    fn sync(&mut self, st: &State, allow_expunge: bool) -> bool {
        let Some(user) = self.user.clone() else { return true };
        let Some(sel) = self.sel.as_mut() else { return true };
        let Some(mb) = st.mbox_id(&user, sel.id) else {
            self.out.extend_from_slice(b"* BYE Selected mailbox was deleted\r\n");
            self.sel = None;
            return false;
        };
        if mb.uidvalidity != sel.uidvalidity {
            self.out.extend_from_slice(b"* BYE UIDVALIDITY changed, please reconnect\r\n");
            self.sel = None;
            return false;
        }
        let mut out = String::new();
        if allow_expunge {
            let gone: Vec<usize> = (0..sel.view.len()).filter(|&i| mb.find(sel.view[i]).is_none()).collect();
            if !gone.is_empty() {
                if self.qresync {
                    let uids: Vec<u32> = gone.iter().map(|&i| sel.view[i]).collect();
                    out.push_str(&format!("* VANISHED {}\r\n", fmt_set(&uids)));
                } else {
                    for &i in gone.iter().rev() {
                        out.push_str(&format!("* {} EXPUNGE\r\n", i + 1));
                    }
                }
                for &i in gone.iter().rev() {
                    let u = sel.view.remove(i);
                    sel.known.remove(&u);
                }
            }
        }
        for (i, &uid) in sel.view.iter().enumerate() {
            if let Some(idx) = mb.find(uid) {
                let m = &mb.msgs[idx];
                if sel.known.get(&uid) != Some(&m.modseq) {
                    let ms = if self.condstore { format!(" MODSEQ ({})", m.modseq) } else { String::new() };
                    out.push_str(&format!("* {} FETCH (FLAGS {} UID {}{})\r\n", i + 1, flag_list(&m.flags), uid, ms));
                    sel.known.insert(uid, m.modseq);
                }
            }
        }
        let last = sel.view.last().copied().unwrap_or(0);
        let mut added = false;
        for m in mb.msgs.iter().filter(|m| m.uid > last) {
            sel.view.push(m.uid);
            sel.known.insert(m.uid, m.modseq);
            added = true;
        }
        if added {
            out.push_str(&format!("* {} EXISTS\r\n* 0 RECENT\r\n", sel.view.len()));
        }
        self.out.extend_from_slice(out.as_bytes());
        true
    }

    fn run_cmd(&mut self, tag: &str, cmd: &str, uid: bool, args: &[Tok]) -> Done {
        let sh = self.sh.clone();
        let o = &sh.opts;
        match cmd {
            "CAPABILITY" => {
                self.put(&format!("* CAPABILITY {}", capabilities(o)));
                Done::Ok("CAPABILITY completed".into())
            }
            "NOOP" | "CHECK" => Done::Ok(format!("{cmd} completed")),
            "LOGOUT" => {
                self.put("* BYE MailForge fake IMAP logging out");
                Done::Logout
            }
            "ID" => {
                self.put("* ID (\"name\" \"MailForge fake server\" \"version\" \"1\")");
                Done::Ok("ID completed".into())
            }
            "STARTTLS" => bad("TLS is not available on the fake server"),
            "LOGIN" => self.cmd_login(args),
            "AUTHENTICATE" => self.cmd_authenticate(args),
            "ENABLE" => {
                if args.is_empty() {
                    return bad("Missing arguments");
                }
                let mut en = Vec::new();
                for a in args {
                    match a.upper().as_deref() {
                        Some("CONDSTORE") if o.condstore => {
                            self.condstore = true;
                            en.push("CONDSTORE");
                        }
                        Some("QRESYNC") if o.qresync => {
                            self.condstore = true;
                            self.qresync = true;
                            en.push("QRESYNC");
                        }
                        Some(_) => {}
                        None => return bad("Bad ENABLE argument"),
                    }
                }
                self.put(format!("* ENABLED {}", en.join(" ")).trim_end());
                Done::Ok("ENABLE completed".into())
            }
            "NAMESPACE" => {
                self.put("* NAMESPACE ((\"\" \"/\")) NIL NIL");
                Done::Ok("NAMESPACE completed".into())
            }
            "IDLE" => self.cmd_idle(tag),
            _ => {
                let mut st = sh.lock();
                self.cmd_locked(&mut st, cmd, uid, args)
            }
        }
    }

    fn cmd_locked(&mut self, st: &mut State, cmd: &str, uid: bool, args: &[Tok]) -> Done {
        match cmd {
            "LIST" => self.cmd_list(st, args, false),
            "LSUB" => self.cmd_list(st, args, true),
            "STATUS" => self.cmd_status(st, args),
            "SELECT" => self.cmd_select(st, args, false),
            "EXAMINE" => self.cmd_select(st, args, true),
            "CREATE" => self.cmd_create(st, args),
            "DELETE" => self.cmd_delete(st, args),
            "RENAME" => self.cmd_rename(st, args),
            "SUBSCRIBE" | "UNSUBSCRIBE" => {
                let Some(name) = args.first().and_then(Tok::astr) else { return bad("Missing mailbox") };
                let user = self.user.clone().unwrap_or_default();
                if let Some(mb) = st.mbox_mut(&user, &name) {
                    mb.subscribed = cmd == "SUBSCRIBE";
                }
                Done::Ok(format!("{cmd} completed"))
            }
            "APPEND" => self.cmd_append(st, args),
            "CLOSE" | "UNSELECT" => {
                if cmd == "CLOSE" {
                    let user = self.user.clone().unwrap_or_default();
                    if let Some(sel) = &self.sel {
                        if !sel.read_only {
                            if let Some(mb) = st.mbox_id_mut(&user, sel.id) {
                                let del: Vec<u32> =
                                    mb.msgs.iter().filter(|m| has_flag(&m.flags, "\\Deleted")).map(|m| m.uid).collect();
                                mb.expunge(&del);
                            }
                        }
                    }
                }
                self.sel = None;
                Done::Ok(format!("{cmd} completed"))
            }
            "EXPUNGE" => self.cmd_expunge(st, uid, args),
            "SEARCH" => self.cmd_search(st, uid, args),
            "FETCH" => self.cmd_fetch(st, uid, args),
            "STORE" => self.cmd_store(st, uid, args),
            "COPY" => self.cmd_copy(st, uid, false, args),
            "MOVE" if self.sh.opts.move_ext => self.cmd_copy(st, uid, true, args),
            _ => bad("Unknown command"),
        }
    }

    fn login_ok(&mut self, user: String) -> Done {
        self.user = Some(user);
        Done::Ok(format!("[CAPABILITY {}] Logged in", capabilities(&self.sh.opts)))
    }

    fn cmd_login(&mut self, args: &[Tok]) -> Done {
        if self.user.is_some() {
            return bad("Already logged in");
        }
        let (Some(u), Some(p)) = (args.first().and_then(Tok::astr), args.get(1).and_then(Tok::astr)) else {
            return bad("LOGIN needs a user name and a password");
        };
        if args.len() > 2 {
            return bad("Too many arguments");
        }
        if self.sh.lock().check_password(&u, &p) {
            self.login_ok(u)
        } else {
            Done::No("[AUTHENTICATIONFAILED] Invalid credentials".into())
        }
    }

    fn cmd_authenticate(&mut self, args: &[Tok]) -> Done {
        if self.user.is_some() {
            return bad("Already logged in");
        }
        let Some(mech) = args.first().and_then(Tok::upper) else { return bad("Missing mechanism") };
        let xoauth = mech == "XOAUTH2" && self.sh.opts.oauth_token.is_some();
        if mech != "PLAIN" && !xoauth {
            return Done::No("Unsupported authentication mechanism".into());
        }
        let resp = match args.get(1) {
            Some(t) => match t.astr() {
                Some(s) => b64_decode(s.as_bytes()),
                None => None,
            },
            None => {
                self.put("+ ");
                if !self.flush() {
                    return Done::Close;
                }
                let Some(line) = self.conn.line() else { return Done::Close };
                if line == b"*" {
                    return bad("Authentication cancelled");
                }
                b64_decode(&line)
            }
        };
        let Some(resp) = resp else { return bad("Invalid base64") };
        if mech == "PLAIN" {
            let Some((u, p)) = parse_plain(&resp) else { return bad("Malformed PLAIN response") };
            if self.sh.lock().check_password(&u, &p) {
                return self.login_ok(u);
            }
            return Done::No("[AUTHENTICATIONFAILED] Invalid credentials".into());
        }
        let ok = parse_xoauth2(&resp).filter(|(u, t)| {
            let st = self.sh.lock();
            self.sh.check_token(&st, u, t)
        });
        match ok {
            Some((u, _)) => self.login_ok(u),
            None => {
                let e = B64.encode(XOAUTH2_ERROR);
                self.put(&format!("+ {e}"));
                if !self.flush() {
                    return Done::Close;
                }
                if self.conn.line().is_none() {
                    return Done::Close;
                }
                Done::No("[AUTHENTICATIONFAILED] Invalid token".into())
            }
        }
    }

    fn cmd_list(&mut self, st: &State, args: &[Tok], lsub: bool) -> Done {
        let mut i = 0;
        let (mut only_special, mut only_subscribed, mut ret_special, mut ret_subscribed) = (false, false, false, false);
        if let (false, Some(Tok::List(l))) = (lsub, args.first()) {
            for x in l {
                match x.upper().as_deref() {
                    Some("SPECIAL-USE") => only_special = true,
                    Some("SUBSCRIBED") => only_subscribed = true,
                    Some("RECURSIVEMATCH") | Some("REMOTE") => {}
                    _ => return bad("Unsupported LIST selection option"),
                }
            }
            i = 1;
        }
        let Some(reference) = args.get(i).and_then(Tok::astr) else { return bad("Missing reference") };
        let pats: Vec<String> = match args.get(i + 1) {
            Some(Tok::List(l)) => l.iter().filter_map(Tok::astr).collect(),
            Some(t) => match t.astr() {
                Some(p) => vec![p],
                None => return bad("Bad pattern"),
            },
            None => return bad("Missing pattern"),
        };
        i += 2;
        if !lsub && args.get(i).and_then(Tok::upper).as_deref() == Some("RETURN") {
            let Some(Tok::List(l)) = args.get(i + 1) else { return bad("Bad RETURN options") };
            for x in l {
                match x.upper().as_deref() {
                    Some("SPECIAL-USE") => ret_special = true,
                    Some("SUBSCRIBED") => ret_subscribed = true,
                    _ => {}
                }
            }
            i += 2;
        }
        if args.len() > i {
            return bad("Too many arguments");
        }
        let word = if lsub { "LSUB" } else { "LIST" };
        if pats.len() == 1 && pats[0].is_empty() {
            self.put(&format!("* {word} (\\Noselect) \"/\" \"\""));
            return Done::Ok(format!("{word} completed"));
        }
        let user = self.user.clone().unwrap_or_default();
        let Some(u) = st.users.get(&user) else { return Done::No("No such user".into()) };
        let mut boxes: Vec<&Mailbox> = u.mailboxes.iter().collect();
        boxes.sort_by(|a, b| (a.name != "INBOX").cmp(&(b.name != "INBOX")).then(a.name.cmp(&b.name)));
        let show_special = self.sh.opts.special_use || ret_special;
        let mut lines = Vec::new();
        for mb in &boxes {
            if !pats.iter().any(|p| list_match(&format!("{reference}{p}"), &mb.name)) {
                continue;
            }
            if (only_special && mb.special_use.is_none()) || ((only_subscribed || lsub) && !mb.subscribed) {
                continue;
            }
            let prefix = format!("{}/", mb.name);
            let mut attrs = Vec::new();
            if boxes.iter().any(|b| b.name.starts_with(&prefix)) {
                attrs.push("\\HasChildren".to_string());
            } else {
                attrs.push("\\HasNoChildren".to_string());
            }
            if (ret_subscribed || only_subscribed) && mb.subscribed {
                attrs.push("\\Subscribed".into());
            }
            if let (true, Some(su)) = (show_special, &mb.special_use) {
                attrs.push(su.clone());
            }
            lines.push(format!("* {word} ({}) \"/\" {}", attrs.join(" "), quote(&mb.name)));
        }
        for l in lines {
            self.put(&l);
        }
        Done::Ok(format!("{word} completed"))
    }

    fn cmd_status(&mut self, st: &State, args: &[Tok]) -> Done {
        let (Some(name), Some(Tok::List(items))) = (args.first().and_then(Tok::astr), args.get(1)) else {
            return bad("STATUS needs a mailbox and a list of items");
        };
        let user = self.user.clone().unwrap_or_default();
        let Some(mb) = st.mbox(&user, &name) else { return Done::No("[NONEXISTENT] No such mailbox".into()) };
        let mut parts = Vec::new();
        for it in items {
            let Some(k) = it.upper() else { return bad("Bad STATUS item") };
            let v: u64 = match k.as_str() {
                "MESSAGES" => mb.msgs.len() as u64,
                "RECENT" => 0,
                "UIDNEXT" => mb.uidnext as u64,
                "UIDVALIDITY" => mb.uidvalidity as u64,
                "UNSEEN" => mb.unseen() as u64,
                "SIZE" => mb.msgs.iter().map(|m| m.raw.len() as u64).sum(),
                "HIGHESTMODSEQ" if self.sh.opts.condstore => mb.highestmodseq,
                _ => return bad("Unknown STATUS item"),
            };
            parts.push(format!("{k} {v}"));
        }
        let line = format!("* STATUS {} ({})", quote(&mb.name), parts.join(" "));
        self.put(&line);
        Done::Ok("STATUS completed".into())
    }

    fn cmd_select(&mut self, st: &State, args: &[Tok], read_only: bool) -> Done {
        let o = self.sh.opts.clone();
        let Some(name) = args.first().and_then(Tok::astr) else { return bad("Missing mailbox name") };
        let mut qr: Option<(u32, u64, Option<SeqSet>)> = None;
        match args.get(1) {
            None => {}
            Some(Tok::List(params)) => {
                let mut i = 0;
                while i < params.len() {
                    match params[i].upper().as_deref() {
                        Some("CONDSTORE") if o.condstore => self.condstore = true,
                        Some("QRESYNC") if o.qresync => {
                            let Some(Tok::List(q)) = params.get(i + 1) else { return bad("Bad QRESYNC parameter") };
                            let (Some(uv), Some(ms)) = (q.first().and_then(Tok::num::<u32>), q.get(1).and_then(Tok::num::<u64>))
                            else {
                                return bad("Bad QRESYNC parameter");
                            };
                            let known = match q.get(2) {
                                Some(Tok::Atom(a)) => match parse_set(a) {
                                    Some(s) => Some(s),
                                    None => return bad("Bad known-uids set"),
                                },
                                _ => None,
                            };
                            qr = Some((uv, ms, known));
                            self.condstore = true;
                            self.qresync = true;
                            i += 1;
                        }
                        _ => return bad("Unsupported SELECT parameter"),
                    }
                    i += 1;
                }
            }
            Some(_) => return bad("Bad SELECT parameters"),
        }
        if args.len() > 2 {
            return bad("Too many arguments");
        }
        if self.sel.is_some() && self.qresync {
            self.put("* OK [CLOSED] Previous mailbox closed");
        }
        self.sel = None;
        let user = self.user.clone().unwrap_or_default();
        let Some(mb) = st.mbox(&user, &name) else { return Done::No("[NONEXISTENT] No such mailbox".into()) };
        let mut flags: Vec<String> = SYSTEM_FLAGS.iter().map(|s| s.to_string()).collect();
        for m in &mb.msgs {
            for f in &m.flags {
                if !has_flag(&flags, f) {
                    flags.push(f.clone());
                }
            }
        }
        let mut lines = vec![format!("* FLAGS {}", flag_list(&flags))];
        let mut perm = if read_only { Vec::new() } else { flags.clone() };
        if !read_only {
            perm.push("\\*".into());
        }
        lines.push(format!("* OK [PERMANENTFLAGS {}] Flags permitted", flag_list(&perm)));
        lines.push(format!("* {} EXISTS", mb.msgs.len()));
        lines.push("* 0 RECENT".into());
        if let Some(p) = mb.msgs.iter().position(|m| !has_flag(&m.flags, "\\Seen")) {
            lines.push(format!("* OK [UNSEEN {}] First unseen", p + 1));
        }
        lines.push(format!("* OK [UIDVALIDITY {}] UIDs valid", mb.uidvalidity));
        lines.push(format!("* OK [UIDNEXT {}] Predicted next UID", mb.uidnext));
        if o.condstore {
            lines.push(format!("* OK [HIGHESTMODSEQ {}] Highest", mb.highestmodseq));
        }
        if let Some((uv, ms, known)) = qr {
            if uv == mb.uidvalidity {
                let maxu = mb.uidnext.saturating_sub(1);
                let in_known = |u: u32| known.as_ref().map(|k| set_contains(k, u, maxu)).unwrap_or(true);
                let v: Vec<u32> = mb.vanished.iter().filter(|(u, m)| *m > ms && in_known(*u)).map(|(u, _)| *u).collect();
                if !v.is_empty() {
                    lines.push(format!("* VANISHED (EARLIER) {}", fmt_set(&v)));
                }
                for (i, m) in mb.msgs.iter().enumerate() {
                    if m.modseq > ms && in_known(m.uid) {
                        lines.push(format!(
                            "* {} FETCH (UID {} FLAGS {} MODSEQ ({}))",
                            i + 1,
                            m.uid,
                            flag_list(&m.flags),
                            m.modseq
                        ));
                    }
                }
            }
        }
        for l in lines {
            self.put(&l);
        }
        self.sel = Some(Sel {
            id: mb.id,
            uidvalidity: mb.uidvalidity,
            read_only,
            view: mb.msgs.iter().map(|m| m.uid).collect(),
            known: mb.msgs.iter().map(|m| (m.uid, m.modseq)).collect(),
        });
        let mode = if read_only { "READ-ONLY" } else { "READ-WRITE" };
        Done::Ok(format!("[{mode}] {} completed", if read_only { "EXAMINE" } else { "SELECT" }))
    }

    fn cmd_create(&mut self, st: &mut State, args: &[Tok]) -> Done {
        let Some(name) = args.first().and_then(Tok::astr) else { return bad("Missing mailbox name") };
        let name = norm_name(&name);
        if name.is_empty() {
            return bad("Empty mailbox name");
        }
        let mut special = None;
        if let Some(Tok::List(l)) = args.get(1) {
            if l.first().and_then(Tok::upper).as_deref() == Some("USE") {
                if let Some(Tok::List(u)) = l.get(1) {
                    special = u.first().and_then(Tok::atom).map(str::to_string);
                }
            }
        }
        let user = self.user.clone().unwrap_or_default();
        if st.create(&user, &name, special.as_deref()) {
            Done::Ok("CREATE completed".into())
        } else {
            Done::No("[ALREADYEXISTS] Mailbox already exists".into())
        }
    }

    fn cmd_delete(&mut self, st: &mut State, args: &[Tok]) -> Done {
        let Some(name) = args.first().and_then(Tok::astr) else { return bad("Missing mailbox name") };
        let name = norm_name(&name);
        if name == "INBOX" {
            return Done::No("Cannot delete INBOX".into());
        }
        let user = self.user.clone().unwrap_or_default();
        let Some(id) = st.mbox(&user, &name).map(|m| m.id) else {
            return Done::No("[NONEXISTENT] No such mailbox".into());
        };
        if self.sel.as_ref().map(|s| s.id) == Some(id) {
            self.sel = None;
        }
        if let Some(u) = st.users.get_mut(&user) {
            u.mailboxes.retain(|m| m.id != id);
        }
        Done::Ok("DELETE completed".into())
    }

    fn cmd_rename(&mut self, st: &mut State, args: &[Tok]) -> Done {
        let (Some(from), Some(to)) = (args.first().and_then(Tok::astr), args.get(1).and_then(Tok::astr)) else {
            return bad("RENAME needs two names");
        };
        let (from, to) = (norm_name(&from), norm_name(&to));
        if from == "INBOX" {
            return Done::No("Renaming INBOX is not supported by the fake server".into());
        }
        if to.is_empty() {
            return bad("Empty mailbox name");
        }
        let user = self.user.clone().unwrap_or_default();
        if st.mbox(&user, &from).is_none() {
            return Done::No("[NONEXISTENT] No such mailbox".into());
        }
        if st.mbox(&user, &to).is_some() {
            return Done::No("[ALREADYEXISTS] Target exists".into());
        }
        let prefix = format!("{from}/");
        if let Some(u) = st.users.get_mut(&user) {
            for mb in u.mailboxes.iter_mut() {
                if mb.name == from {
                    mb.name = to.clone();
                } else if let Some(rest) = mb.name.strip_prefix(&prefix) {
                    mb.name = format!("{to}/{rest}");
                }
            }
        }
        Done::Ok("RENAME completed".into())
    }

    fn cmd_append(&mut self, st: &mut State, args: &[Tok]) -> Done {
        let Some(name) = args.first().and_then(Tok::astr) else { return bad("Missing mailbox name") };
        let Some(Tok::Str(msg)) = args.last().filter(|_| args.len() >= 2) else {
            return bad("Missing message literal");
        };
        let mut flags = Vec::new();
        let mut date = util::now();
        for t in &args[1..args.len() - 1] {
            match t {
                Tok::List(l) => {
                    for f in l {
                        match f.atom() {
                            Some(a) => flags.push(a.to_string()),
                            None => return bad("Bad flag"),
                        }
                    }
                }
                Tok::Str(d) => match parse_date_time(&String::from_utf8_lossy(d)) {
                    Some(ts) => date = ts,
                    None => return bad("Bad date-time"),
                },
                Tok::Atom(_) => return bad("Unexpected APPEND argument"),
            }
        }
        let user = self.user.clone().unwrap_or_default();
        let uidplus = self.sh.opts.uidplus;
        let Some(mb) = st.mbox_mut(&user, &name) else { return Done::No("[TRYCREATE] No such mailbox".into()) };
        let uid = mb.add(Arc::new(msg.clone()), flags, date);
        if uidplus {
            Done::Ok(format!("[APPENDUID {} {}] APPEND completed", mb.uidvalidity, uid))
        } else {
            Done::Ok("APPEND completed".into())
        }
    }

    /// (seq, uid) of the selected messages that the set names and that
    /// still exist.
    fn targets(&self, st: &State, uid_mode: bool, set: &SeqSet) -> Vec<(u32, u32)> {
        let user = self.user.clone().unwrap_or_default();
        let Some(sel) = &self.sel else { return Vec::new() };
        let Some(mb) = st.mbox_id(&user, sel.id) else { return Vec::new() };
        let n = sel.view.len() as u32;
        let max_uid = sel.view.last().copied().unwrap_or(0);
        sel.view
            .iter()
            .enumerate()
            .map(|(i, &u)| (i as u32 + 1, u))
            .filter(|&(s, u)| if uid_mode { set_contains(set, u, max_uid) } else { set_contains(set, s, n) })
            .filter(|&(_, u)| mb.find(u).is_some())
            .collect()
    }

    fn cmd_expunge(&mut self, st: &mut State, uid_mode: bool, args: &[Tok]) -> Done {
        let set = if uid_mode {
            if !self.sh.opts.uidplus {
                return bad("UID EXPUNGE not supported");
            }
            match args.first().and_then(Tok::atom).and_then(parse_set) {
                Some(s) => Some(s),
                None => return bad("Bad UID set"),
            }
        } else {
            None
        };
        let Some(sel) = &self.sel else { return bad("No mailbox selected") };
        if sel.read_only {
            return Done::No("Mailbox is read-only".into());
        }
        let max_uid = sel.view.last().copied().unwrap_or(0);
        let user = self.user.clone().unwrap_or_default();
        let Some(mb) = st.mbox_id_mut(&user, sel.id) else { return Done::No("Mailbox is gone".into()) };
        let del: Vec<u32> = mb
            .msgs
            .iter()
            .filter(|m| has_flag(&m.flags, "\\Deleted"))
            .filter(|m| set.as_ref().map(|s| set_contains(s, m.uid, max_uid)).unwrap_or(true))
            .map(|m| m.uid)
            .collect();
        mb.expunge(&del);
        Done::Ok("EXPUNGE completed".into())
    }

    fn cmd_search(&mut self, st: &State, uid_mode: bool, args: &[Tok]) -> Done {
        let mut i = 0;
        if args.first().and_then(Tok::upper).as_deref() == Some("RETURN") {
            return bad("ESEARCH is not supported");
        }
        if args.first().and_then(Tok::upper).as_deref() == Some("CHARSET") {
            i = 2;
        }
        if i >= args.len() {
            return bad("Missing search criteria");
        }
        let mut used_modseq = false;
        let mut keys = Vec::new();
        while i < args.len() {
            match parse_search_key(args, &mut i, &mut used_modseq) {
                Ok(k) => keys.push(k),
                Err(e) => return Done::Bad(e),
            }
        }
        if used_modseq {
            self.condstore = true;
        }
        let key = SKey::And(keys);
        let user = self.user.clone().unwrap_or_default();
        let Some(sel) = &self.sel else { return bad("No mailbox selected") };
        let Some(mb) = st.mbox_id(&user, sel.id) else { return Done::No("Mailbox is gone".into()) };
        let max_seq = sel.view.len() as u32;
        let max_uid = sel.view.last().copied().unwrap_or(0);
        let mut hits = Vec::new();
        let mut top = 0u64;
        for (i, &u) in sel.view.iter().enumerate() {
            let Some(idx) = mb.find(u) else { continue };
            let m = &mb.msgs[idx];
            let ctx = SearchCtx { seq: i as u32 + 1, max_seq, max_uid };
            if search_match(&key, &ctx, m) {
                hits.push(if uid_mode { u } else { ctx.seq });
                top = top.max(m.modseq);
            }
        }
        let mut line = String::from("* SEARCH");
        for h in &hits {
            line.push_str(&format!(" {h}"));
        }
        if used_modseq && !hits.is_empty() {
            line.push_str(&format!(" (MODSEQ {top})"));
        }
        self.put(&line);
        Done::Ok("SEARCH completed".into())
    }

    fn cmd_fetch(&mut self, st: &mut State, uid_mode: bool, args: &[Tok]) -> Done {
        let (Some(set_tok), Some(items_tok)) = (args.first(), args.get(1)) else { return bad("Missing arguments") };
        let Some(set) = set_tok.atom().and_then(parse_set) else { return bad("Invalid sequence set") };
        let mut items = match parse_fetch_items(items_tok) {
            Ok(v) => v,
            Err(e) => return Done::Bad(e),
        };
        let mut changedsince = None;
        let mut vanished = false;
        if let Some(m) = args.get(2) {
            let Tok::List(l) = m else { return bad("Bad FETCH modifiers") };
            let mut i = 0;
            while i < l.len() {
                match l[i].upper().as_deref() {
                    Some("CHANGEDSINCE") => match l.get(i + 1).and_then(Tok::num::<u64>) {
                        Some(n) => {
                            changedsince = Some(n);
                            i += 2;
                        }
                        None => return bad("Bad CHANGEDSINCE value"),
                    },
                    Some("VANISHED") => {
                        vanished = true;
                        i += 1;
                    }
                    _ => return bad("Unknown FETCH modifier"),
                }
            }
        }
        if args.len() > 3 {
            return bad("Too many arguments");
        }
        if changedsince.is_some() {
            if !self.sh.opts.condstore {
                return bad("CONDSTORE is not enabled");
            }
            self.condstore = true;
            if !items.contains(&FItem::ModSeq) {
                items.push(FItem::ModSeq);
            }
        }
        if vanished && (!uid_mode || changedsince.is_none() || !self.qresync) {
            return bad("VANISHED needs UID FETCH, CHANGEDSINCE and an enabled QRESYNC");
        }
        if uid_mode && !items.contains(&FItem::Uid) {
            items.insert(0, FItem::Uid);
        }
        if items.contains(&FItem::ModSeq) {
            self.condstore = true;
        }
        let user = self.user.clone().unwrap_or_default();
        let Some(sel) = self.sel.as_mut() else { return bad("No mailbox selected") };
        let read_only = sel.read_only;
        let Some(mb) = st.mbox_id_mut(&user, sel.id) else { return Done::No("Mailbox is gone".into()) };
        let n = sel.view.len() as u32;
        let max_uid = sel.view.last().copied().unwrap_or(0);
        let mut out: Vec<u8> = Vec::new();
        if let (true, Some(cs)) = (vanished, changedsince) {
            let maxv = mb.uidnext.saturating_sub(1);
            let v: Vec<u32> =
                mb.vanished.iter().filter(|(u, m)| *m > cs && set_contains(&set, *u, maxv)).map(|(u, _)| *u).collect();
            if !v.is_empty() {
                out.extend_from_slice(format!("* VANISHED (EARLIER) {}\r\n", fmt_set(&v)).as_bytes());
            }
        }
        let sets_seen_items = items.iter().any(|it| matches!(it, FItem::Sec { peek: false, .. }));
        for i in 0..sel.view.len() {
            let uid = sel.view[i];
            let seq = i as u32 + 1;
            let hit = if uid_mode { set_contains(&set, uid, max_uid) } else { set_contains(&set, seq, n) };
            if !hit {
                continue;
            }
            let Some(idx) = mb.find(uid) else { continue };
            if let Some(cs) = changedsince {
                if mb.msgs[idx].modseq <= cs {
                    continue;
                }
            }
            let mut seen_now = false;
            if sets_seen_items && !read_only && !has_flag(&mb.msgs[idx].flags, "\\Seen") {
                let mut f = mb.msgs[idx].flags.clone();
                f.push("\\Seen".into());
                seen_now = mb.set_flags(idx, f);
            }
            let m = &mb.msgs[idx];
            if seen_now || items.contains(&FItem::Flags) {
                sel.known.insert(uid, m.modseq);
            }
            let raw = &m.raw[..];
            let hdr_end = body_offset(raw, 0, raw.len());
            out.extend_from_slice(format!("* {seq} FETCH (").as_bytes());
            let mut first = true;
            let mut sep = |out: &mut Vec<u8>| {
                if !first {
                    out.push(b' ');
                }
                first = false;
            };
            let mut entity: Option<Entity> = None;
            for it in &items {
                sep(&mut out);
                match it {
                    FItem::Flags => out.extend_from_slice(format!("FLAGS {}", flag_list(&m.flags)).as_bytes()),
                    FItem::Uid => out.extend_from_slice(format!("UID {}", m.uid).as_bytes()),
                    FItem::IDate => out.extend_from_slice(format!("INTERNALDATE \"{}\"", imap_date(m.internal_date)).as_bytes()),
                    FItem::Size => out.extend_from_slice(format!("RFC822.SIZE {}", raw.len()).as_bytes()),
                    FItem::ModSeq => out.extend_from_slice(format!("MODSEQ ({})", m.modseq).as_bytes()),
                    FItem::Env => {
                        out.extend_from_slice(b"ENVELOPE ");
                        put_envelope(&mut out, &raw[..hdr_end]);
                    }
                    FItem::Bs(ext) => {
                        out.extend_from_slice(if *ext { b"BODYSTRUCTURE " } else { b"BODY " });
                        let e = entity.get_or_insert_with(|| parse_entity(raw, 0, raw.len(), "text/plain", 0));
                        put_bodystructure(&mut out, raw, e, *ext);
                    }
                    FItem::Sec { sec, partial, label, .. } => {
                        out.extend_from_slice(label.as_bytes());
                        out.push(b' ');
                        match section_bytes(raw, sec) {
                            Some(b) => {
                                let b = match partial {
                                    Some((o, len)) => {
                                        let s = (*o).min(b.len());
                                        let e = s.saturating_add(*len).min(b.len());
                                        b[s..e].to_vec()
                                    }
                                    None => b,
                                };
                                put_lit(&mut out, &b);
                            }
                            None => out.extend_from_slice(b"NIL"),
                        }
                    }
                }
            }
            if seen_now && !items.contains(&FItem::Flags) {
                sep(&mut out);
                out.extend_from_slice(format!("FLAGS {}", flag_list(&m.flags)).as_bytes());
            }
            out.extend_from_slice(b")\r\n");
        }
        self.out.extend_from_slice(&out);
        Done::Ok("FETCH completed".into())
    }

    fn cmd_store(&mut self, st: &mut State, uid_mode: bool, args: &[Tok]) -> Done {
        let Some(set) = args.first().and_then(Tok::atom).and_then(parse_set) else { return bad("Invalid sequence set") };
        let mut i = 1;
        let mut unchanged = None;
        if let Some(Tok::List(l)) = args.get(1) {
            if l.first().and_then(Tok::upper).as_deref() != Some("UNCHANGEDSINCE") || !self.sh.opts.condstore {
                return bad("Unknown STORE modifier");
            }
            match l.get(1).and_then(Tok::num::<u64>) {
                Some(n) => unchanged = Some(n),
                None => return bad("Bad UNCHANGEDSINCE value"),
            }
            self.condstore = true;
            i = 2;
        }
        let Some(op) = args.get(i).and_then(Tok::upper) else { return bad("Missing STORE operation") };
        let (base, silent) = match op.strip_suffix(".SILENT") {
            Some(b) => (b.to_string(), true),
            None => (op.clone(), false),
        };
        if !matches!(base.as_str(), "FLAGS" | "+FLAGS" | "-FLAGS") {
            return bad("Bad STORE operation");
        }
        let mut flags = Vec::new();
        for t in &args[i + 1..] {
            match t {
                Tok::List(l) => {
                    for f in l {
                        match f.atom() {
                            Some(a) => flags.push(a.to_string()),
                            None => return bad("Bad flag"),
                        }
                    }
                }
                Tok::Atom(a) => flags.push(a.clone()),
                Tok::Str(_) => return bad("Bad flag"),
            }
        }
        if base != "FLAGS" && flags.is_empty() && args.len() <= i + 1 {
            return bad("Missing flags");
        }
        let targets = self.targets(st, uid_mode, &set);
        let cs_on = self.condstore;
        let user = self.user.clone().unwrap_or_default();
        let Some(sel) = self.sel.as_mut() else { return bad("No mailbox selected") };
        if sel.read_only {
            return Done::No("Mailbox is read-only".into());
        }
        let Some(mb) = st.mbox_id_mut(&user, sel.id) else { return Done::No("Mailbox is gone".into()) };
        let mut modified = Vec::new();
        let mut out = String::new();
        for (seq, uid) in targets {
            let Some(idx) = mb.find(uid) else { continue };
            if let Some(u) = unchanged {
                if mb.msgs[idx].modseq > u {
                    modified.push(if uid_mode { uid } else { seq });
                    continue;
                }
            }
            let cur = mb.msgs[idx].flags.clone();
            let new: Vec<String> = match base.as_str() {
                "FLAGS" => flags.clone(),
                "+FLAGS" => cur.into_iter().chain(flags.iter().cloned()).collect(),
                _ => cur.into_iter().filter(|f| !has_flag(&flags, f)).collect(),
            };
            let changed = mb.set_flags(idx, new);
            let m = &mb.msgs[idx];
            sel.known.insert(uid, m.modseq);
            let uidpart = if uid_mode { format!(" UID {uid}") } else { String::new() };
            let ms = if cs_on { format!(" MODSEQ ({})", m.modseq) } else { String::new() };
            if !silent {
                out.push_str(&format!("* {seq} FETCH (FLAGS {}{uidpart}{ms})\r\n", flag_list(&m.flags)));
            } else if cs_on && changed {
                let u = if uid_mode { format!("UID {uid} ") } else { String::new() };
                out.push_str(&format!("* {seq} FETCH ({u}MODSEQ ({}))\r\n", m.modseq));
            }
        }
        self.out.extend_from_slice(out.as_bytes());
        if modified.is_empty() {
            Done::Ok("STORE completed".into())
        } else {
            Done::Ok(format!("[MODIFIED {}] Conditional STORE failed", fmt_set(&modified)))
        }
    }

    fn cmd_copy(&mut self, st: &mut State, uid_mode: bool, is_move: bool, args: &[Tok]) -> Done {
        let (Some(set), Some(dest)) =
            (args.first().and_then(Tok::atom).and_then(parse_set), args.get(1).and_then(Tok::astr))
        else {
            return bad("Needs a sequence set and a mailbox");
        };
        let targets = self.targets(st, uid_mode, &set);
        let user = self.user.clone().unwrap_or_default();
        let Some(sel) = &self.sel else { return bad("No mailbox selected") };
        if is_move && sel.read_only {
            return Done::No("Mailbox is read-only".into());
        }
        let src_id = sel.id;
        let Some(src) = st.mbox_id(&user, src_id) else { return Done::No("Mailbox is gone".into()) };
        let msgs: Vec<Msg> = targets.iter().filter_map(|&(_, u)| src.find(u).map(|i| src.msgs[i].clone())).collect();
        let Some(dst) = st.mbox_mut(&user, &dest) else { return Done::No("[TRYCREATE] No such mailbox".into()) };
        let dv = dst.uidvalidity;
        let src_uids: Vec<u32> = msgs.iter().map(|m| m.uid).collect();
        let dst_uids: Vec<u32> = msgs.iter().map(|m| dst.add(m.raw.clone(), m.flags.clone(), m.internal_date)).collect();
        if is_move {
            if let Some(src) = st.mbox_id_mut(&user, src_id) {
                src.expunge(&src_uids);
            }
        }
        let code = if self.sh.opts.uidplus && !msgs.is_empty() {
            format!("[COPYUID {dv} {} {}] ", fmt_list(&src_uids), fmt_list(&dst_uids))
        } else {
            String::new()
        };
        if is_move {
            if !code.is_empty() {
                self.put(&format!("* OK {code}Moved"));
            }
            Done::Ok("MOVE completed".into())
        } else {
            Done::Ok(format!("{code}COPY completed"))
        }
    }

    fn cmd_idle(&mut self, _tag: &str) -> Done {
        if !self.sh.opts.idle {
            return bad("IDLE is not supported");
        }
        self.put("+ idling");
        if !self.flush() {
            return Done::Close;
        }
        let _ = self.conn.s.set_read_timeout(Some(IDLE_POLL));
        let sh = self.sh.clone();
        let mut seen_gen = u64::MAX;
        let result = loop {
            if sh.stop.load(Ordering::SeqCst) {
                self.put("* BYE Server shutting down");
                break Done::Close;
            }
            {
                let st = sh.lock();
                if st.generation != seen_gen {
                    seen_gen = st.generation;
                    if !self.sync(&st, true) {
                        break Done::Close;
                    }
                } else {
                    let _ = sh.cond.wait_timeout(st, IDLE_POLL);
                }
            }
            if !self.flush() {
                break Done::Close;
            }
            match self.conn.read_line() {
                Line::Got(l) => {
                    if String::from_utf8_lossy(&l).trim().eq_ignore_ascii_case("DONE") {
                        break Done::Ok("IDLE terminated".into());
                    }
                    break bad("Expected DONE");
                }
                Line::Timeout => {}
                Line::Closed => break Done::Close,
            }
        };
        let _ = self.conn.s.set_read_timeout(Some(SESSION_TIMEOUT));
        result
    }
}

// ---------------------------------------------------------------------------
// SMTP session
// ---------------------------------------------------------------------------

struct Smtp {
    conn: Conn,
    sh: Arc<Shared>,
    authed: Option<String>,
    from: Option<String>,
    to: Vec<String>,
}

/// The address inside `<...>` (or the first word) after `FROM:` / `TO:`.
fn smtp_path(rest: &str) -> Option<String> {
    let rest = rest.trim_start();
    if let Some(r) = rest.strip_prefix('<') {
        let end = r.find('>')?;
        return Some(r[..end].trim().to_string());
    }
    let w = rest.split_whitespace().next()?;
    Some(w.to_string())
}

impl Smtp {
    fn new(conn: Conn, sh: Arc<Shared>) -> Smtp {
        Smtp { conn, sh, authed: None, from: None, to: Vec::new() }
    }

    fn say(&mut self, s: &str) -> bool {
        self.conn.send(format!("{s}\r\n").as_bytes())
    }

    fn run(mut self) {
        if !self.say("220 fake.example.test ESMTP MailForge fake server ready") {
            return;
        }
        loop {
            let Some(line) = self.conn.line() else { return };
            let line = String::from_utf8_lossy(&line).into_owned();
            let (verb, rest) = match line.split_once(' ') {
                Some((v, r)) => (v.to_ascii_uppercase(), r.trim().to_string()),
                None => (line.trim().to_ascii_uppercase(), String::new()),
            };
            let ok = match verb.as_str() {
                "EHLO" => self.say(
                    "250-fake.example.test greets you\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250-AUTH PLAIN LOGIN XOAUTH2\r\n250 SIZE 35882577",
                ),
                "HELO" => self.say("250 fake.example.test"),
                "AUTH" => self.auth(&rest),
                "MAIL" => self.mail(&rest),
                "RCPT" => self.rcpt(&rest),
                "DATA" => self.data(),
                "RSET" => {
                    self.from = None;
                    self.to.clear();
                    self.say("250 2.0.0 OK")
                }
                "NOOP" => self.say("250 2.0.0 OK"),
                "VRFY" => self.say("252 2.1.5 Cannot verify"),
                "STARTTLS" => self.say("454 4.7.0 TLS not available"),
                "QUIT" => {
                    let _ = self.say("221 2.0.0 Bye");
                    return;
                }
                _ => self.say("500 5.5.2 Command not recognized"),
            };
            if !ok || self.sh.stop.load(Ordering::SeqCst) {
                return;
            }
        }
    }

    /// Reads one base64 SASL line after a 334 prompt. None: connection gone.
    fn sasl_line(&mut self, prompt: &str) -> Option<Option<Vec<u8>>> {
        if !self.say(&format!("334 {prompt}")) {
            return None;
        }
        let l = self.conn.line()?;
        if l == b"*" {
            return Some(None);
        }
        Some(b64_decode(&l))
    }

    fn auth(&mut self, rest: &str) -> bool {
        if self.authed.is_some() {
            return self.say("503 5.5.1 Already authenticated");
        }
        let mut words = rest.split_whitespace();
        let mech = words.next().unwrap_or("").to_ascii_uppercase();
        let ir = words.next().map(|w| b64_decode(w.as_bytes()));
        let fail = "535 5.7.8 Authentication credentials invalid";
        match mech.as_str() {
            "PLAIN" => {
                let resp = match ir {
                    Some(r) => r,
                    None => match self.sasl_line("") {
                        Some(r) => r,
                        None => return false,
                    },
                };
                let Some((u, p)) = resp.as_deref().and_then(parse_plain) else {
                    return self.say("501 5.5.2 Malformed authentication data");
                };
                if self.sh.lock().check_password(&u, &p) {
                    self.authed = Some(u);
                    self.say("235 2.7.0 Authentication successful")
                } else {
                    self.say(fail)
                }
            }
            "LOGIN" => {
                let user = match ir {
                    Some(r) => r,
                    None => match self.sasl_line("VXNlcm5hbWU6") {
                        Some(r) => r,
                        None => return false,
                    },
                };
                let pass = match self.sasl_line("UGFzc3dvcmQ6") {
                    Some(r) => r,
                    None => return false,
                };
                let (Some(u), Some(p)) = (user, pass) else {
                    return self.say("501 5.5.2 Malformed authentication data");
                };
                let (u, p) = (String::from_utf8_lossy(&u).into_owned(), String::from_utf8_lossy(&p).into_owned());
                if self.sh.lock().check_password(&u, &p) {
                    self.authed = Some(u);
                    self.say("235 2.7.0 Authentication successful")
                } else {
                    self.say(fail)
                }
            }
            "XOAUTH2" if self.sh.opts.oauth_token.is_some() => {
                let resp = match ir {
                    Some(r) => r,
                    None => match self.sasl_line("") {
                        Some(r) => r,
                        None => return false,
                    },
                };
                let ok = resp.as_deref().and_then(parse_xoauth2).filter(|(u, t)| {
                    let st = self.sh.lock();
                    self.sh.check_token(&st, u, t)
                });
                match ok {
                    Some((u, _)) => {
                        self.authed = Some(u);
                        self.say("235 2.7.0 Authentication successful")
                    }
                    None => {
                        if !self.say(&format!("334 {}", B64.encode(XOAUTH2_ERROR))) {
                            return false;
                        }
                        if self.conn.line().is_none() {
                            return false;
                        }
                        self.say(fail)
                    }
                }
            }
            _ => self.say("504 5.5.4 Unrecognized authentication type"),
        }
    }

    fn mail(&mut self, rest: &str) -> bool {
        let Some(arg) = rest.get(..5).filter(|p| p.eq_ignore_ascii_case("FROM:")).map(|_| &rest[5..]) else {
            return self.say("501 5.5.4 Syntax: MAIL FROM:<address>");
        };
        let needs_auth = !self.sh.lock().users.is_empty();
        if needs_auth && self.authed.is_none() {
            return self.say("530 5.7.0 Authentication required");
        }
        if self.from.is_some() {
            return self.say("503 5.5.1 Sender already given");
        }
        match smtp_path(arg) {
            Some(a) => {
                self.from = Some(a);
                self.to.clear();
                self.say("250 2.1.0 OK")
            }
            None => self.say("501 5.1.7 Bad sender address"),
        }
    }

    fn rcpt(&mut self, rest: &str) -> bool {
        let Some(arg) = rest.get(..3).filter(|p| p.eq_ignore_ascii_case("TO:")).map(|_| &rest[3..]) else {
            return self.say("501 5.5.4 Syntax: RCPT TO:<address>");
        };
        if self.from.is_none() {
            return self.say("503 5.5.1 Need MAIL first");
        }
        match smtp_path(arg).filter(|a| !a.is_empty()) {
            Some(a) => {
                self.to.push(a);
                self.say("250 2.1.5 OK")
            }
            None => self.say("501 5.1.3 Bad recipient address"),
        }
    }

    fn data(&mut self) -> bool {
        if self.from.is_none() || self.to.is_empty() {
            return self.say("503 5.5.1 Need MAIL and RCPT first");
        }
        if !self.say("354 End data with <CR><LF>.<CR><LF>") {
            return false;
        }
        let mut data = Vec::new();
        let mut too_big = false;
        loop {
            let Some(l) = self.conn.line() else { return false };
            if l == b"." {
                break;
            }
            let l = if l.first() == Some(&b'.') { &l[1..] } else { &l[..] };
            if data.len() + l.len() > SMTP_SIZE {
                too_big = true;
                continue;
            }
            data.extend_from_slice(l);
            data.extend_from_slice(b"\r\n");
        }
        let from = self.from.take().unwrap_or_default();
        let to = std::mem::take(&mut self.to);
        if too_big {
            return self.say("552 5.3.4 Message too big");
        }
        {
            let mut st = self.sh.lock();
            if self.sh.opts.smtp_deliver_locally {
                let mut users: Vec<String> = Vec::new();
                for r in &to {
                    if let Some(u) = st.users.keys().find(|u| u.eq_ignore_ascii_case(r)).cloned() {
                        if !users.contains(&u) {
                            users.push(u);
                        }
                    }
                }
                for u in users {
                    st.deliver(&u, "INBOX", &data, &[], util::now());
                }
            }
            st.sent.push(SmtpEnvelope { from, to, data, auth_user: self.authed.clone() });
            self.sh.changed(&mut st);
        }
        self.say("250 2.0.0 OK queued")
    }
}

// ---------------------------------------------------------------------------
// POP3 session
// ---------------------------------------------------------------------------

struct Pop3 {
    conn: Conn,
    sh: Arc<Shared>,
    user_arg: Option<String>,
    user: Option<String>,
    uidvalidity: u32,
    /// (IMAP UID, raw) of the INBOX at login.
    msgs: Vec<(u32, Arc<Vec<u8>>)>,
    dele: Vec<bool>,
}

/// Message lines with CRLF ends and dot-stuffing; `body_lines` limits the
/// body (for TOP).
fn pop_lines(raw: &[u8], body_lines: Option<usize>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut lines: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
    if raw.ends_with(b"\n") {
        lines.pop();
    }
    let mut in_body = false;
    let mut body_count = 0;
    for l in lines {
        let l = l.strip_suffix(b"\r").unwrap_or(l);
        if in_body {
            if let Some(max) = body_lines {
                if body_count >= max {
                    break;
                }
            }
            body_count += 1;
        }
        if l.first() == Some(&b'.') {
            out.push(b'.');
        }
        out.extend_from_slice(l);
        out.extend_from_slice(b"\r\n");
        if !in_body && l.is_empty() {
            in_body = true;
        }
    }
    out
}

impl Pop3 {
    fn new(conn: Conn, sh: Arc<Shared>) -> Pop3 {
        Pop3 { conn, sh, user_arg: None, user: None, uidvalidity: 0, msgs: Vec::new(), dele: Vec::new() }
    }

    fn say(&mut self, s: &str) -> bool {
        self.conn.send(format!("{s}\r\n").as_bytes())
    }

    /// Index of a live message from a 1-based number argument.
    fn msg_arg(&self, a: Option<&str>) -> Option<usize> {
        let n: usize = a?.parse().ok()?;
        (n >= 1 && n <= self.msgs.len() && !self.dele[n - 1]).then(|| n - 1)
    }

    fn run(mut self) {
        if !self.say("+OK MailForge fake POP3 ready") {
            return;
        }
        loop {
            let Some(line) = self.conn.line() else { return };
            let line = String::from_utf8_lossy(&line).into_owned();
            let mut words = line.split_whitespace();
            let verb = words.next().unwrap_or("").to_ascii_uppercase();
            let a1 = words.next().map(str::to_string);
            let a2 = words.next().map(str::to_string);
            let ok = if self.user.is_none() {
                match verb.as_str() {
                    "CAPA" => self.say("+OK Capability list follows\r\nUSER\r\nUIDL\r\nTOP\r\nPIPELINING\r\n."),
                    "USER" => match a1 {
                        Some(u) => {
                            self.user_arg = Some(u);
                            self.say("+OK send PASS")
                        }
                        None => self.say("-ERR missing user name"),
                    },
                    "PASS" => {
                        // The password may contain spaces.
                        let pass = line.split_once(' ').map(|x| x.1).unwrap_or("").to_string();
                        self.pass(&pass)
                    }
                    "QUIT" => {
                        let _ = self.say("+OK bye");
                        return;
                    }
                    "NOOP" => self.say("+OK"),
                    _ => self.say("-ERR not authenticated"),
                }
            } else {
                match verb.as_str() {
                    "CAPA" => self.say("+OK Capability list follows\r\nUSER\r\nUIDL\r\nTOP\r\nPIPELINING\r\n."),
                    "STAT" => {
                        let (n, size) = self.live().fold((0, 0), |(n, s), (_, _, r)| (n + 1, s + r.len()));
                        self.say(&format!("+OK {n} {size}"))
                    }
                    "LIST" | "UIDL" => self.list(&verb, a1.as_deref()),
                    "RETR" => match self.msg_arg(a1.as_deref()) {
                        Some(i) => {
                            let raw = self.msgs[i].1.clone();
                            let mut out = format!("+OK {} octets\r\n", raw.len()).into_bytes();
                            out.extend_from_slice(&pop_lines(&raw, None));
                            out.extend_from_slice(b".\r\n");
                            self.conn.send(&out)
                        }
                        None => self.say("-ERR no such message"),
                    },
                    "TOP" => match (self.msg_arg(a1.as_deref()), a2.and_then(|n| n.parse::<usize>().ok())) {
                        (Some(i), Some(n)) => {
                            let raw = self.msgs[i].1.clone();
                            let mut out = b"+OK top of message follows\r\n".to_vec();
                            out.extend_from_slice(&pop_lines(&raw, Some(n)));
                            out.extend_from_slice(b".\r\n");
                            self.conn.send(&out)
                        }
                        _ => self.say("-ERR usage: TOP msg lines"),
                    },
                    "DELE" => match self.msg_arg(a1.as_deref()) {
                        Some(i) => {
                            self.dele[i] = true;
                            self.say(&format!("+OK message {} deleted", i + 1))
                        }
                        None => self.say("-ERR no such message"),
                    },
                    "RSET" => {
                        self.dele.iter_mut().for_each(|d| *d = false);
                        self.say("+OK")
                    }
                    "NOOP" => self.say("+OK"),
                    "QUIT" => {
                        self.commit();
                        let _ = self.say("+OK bye");
                        return;
                    }
                    _ => self.say("-ERR unknown command"),
                }
            };
            if !ok || self.sh.stop.load(Ordering::SeqCst) {
                return;
            }
        }
    }

    fn live(&self) -> impl Iterator<Item = (usize, u32, &Arc<Vec<u8>>)> {
        self.msgs.iter().enumerate().filter(|(i, _)| !self.dele[*i]).map(|(i, (u, r))| (i, *u, r))
    }

    fn pass(&mut self, pass: &str) -> bool {
        let Some(u) = self.user_arg.clone() else { return self.say("-ERR send USER first") };
        let st = self.sh.lock();
        if !st.check_password(&u, pass) {
            drop(st);
            return self.say("-ERR invalid credentials");
        }
        if let Some(mb) = st.mbox(&u, "INBOX") {
            self.uidvalidity = mb.uidvalidity;
            self.msgs = mb.msgs.iter().map(|m| (m.uid, m.raw.clone())).collect();
        }
        drop(st);
        self.dele = vec![false; self.msgs.len()];
        self.user = Some(u);
        let n = self.msgs.len();
        self.say(&format!("+OK {n} messages"))
    }

    fn list(&mut self, verb: &str, arg: Option<&str>) -> bool {
        let uv = self.uidvalidity;
        let item = |i: usize, uid: u32, raw: &Arc<Vec<u8>>| {
            if verb == "UIDL" {
                format!("{} {uv}.{uid}", i + 1)
            } else {
                format!("{} {}", i + 1, raw.len())
            }
        };
        if let Some(a) = arg {
            return match self.msg_arg(Some(a)) {
                Some(i) => {
                    let (uid, raw) = self.msgs[i].clone();
                    let s = format!("+OK {}", item(i, uid, &raw));
                    self.say(&s)
                }
                None => self.say("-ERR no such message"),
            };
        }
        let mut out = String::from("+OK\r\n");
        for (i, uid, raw) in self.live() {
            out.push_str(&item(i, uid, raw));
            out.push_str("\r\n");
        }
        out.push_str(".\r\n");
        self.conn.send(out.as_bytes())
    }

    /// Applies DELE marks (on QUIT).
    fn commit(&mut self) {
        let uids: Vec<u32> = self.msgs.iter().zip(&self.dele).filter(|(_, d)| **d).map(|((u, _), _)| *u).collect();
        if uids.is_empty() {
            return;
        }
        let user = self.user.clone().unwrap_or_default();
        let mut st = self.sh.lock();
        if let Some(mb) = st.mbox_mut(&user, "INBOX") {
            if mb.uidvalidity == self.uidvalidity {
                mb.expunge(&uids);
            }
        }
        self.sh.changed(&mut st);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const ALICE: &str = "alice@example.test";
    const BOB: &str = "bob@example.test";
    const TIMEOUT: Duration = Duration::from_secs(20);

    fn server() -> FakeServer {
        let s = FakeServer::start(FakeOptions { oauth_token: Some("tok-123".into()), ..FakeOptions::default() });
        s.add_user(ALICE, "pw-alice");
        s.add_user(BOB, "pw-bob");
        s
    }

    fn sample(subject: &str, id: &str) -> Vec<u8> {
        format!(
            "From: Bob <{BOB}>\r\nTo: Alice <{ALICE}>\r\nSubject: {subject}\r\nMessage-ID: <{id}>\r\nDate: Sat, 05 Dec 2026 10:00:00 +0000\r\n\r\nHello Alice.\r\n.dot line\r\n"
        )
        .into_bytes()
    }

    struct Resp {
        lines: Vec<String>,
        lits: Vec<Vec<u8>>,
        tagged: String,
    }

    impl Resp {
        fn ok(&self) -> bool {
            self.tagged.split(' ').nth(1) == Some("OK")
        }
        fn has(&self, s: &str) -> bool {
            self.lines.iter().any(|l| l.contains(s))
        }
    }

    struct Cl {
        c: Conn,
        n: u32,
    }

    impl Cl {
        fn connect(port: u16) -> (Cl, String) {
            let s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
            s.set_read_timeout(Some(TIMEOUT)).unwrap();
            let mut cl = Cl { c: Conn::new(s), n: 0 };
            let g = cl.line();
            (cl, g)
        }

        fn imap(port: u16, user: &str, pass: &str) -> Cl {
            let (mut c, _) = Cl::connect(port);
            let r = c.cmd(&format!("LOGIN {user} {pass}"));
            assert!(r.ok(), "{}", r.tagged);
            c
        }

        fn line(&mut self) -> String {
            match self.c.read_line() {
                Line::Got(l) => String::from_utf8_lossy(&l).into_owned(),
                Line::Timeout => panic!("timed out waiting for the server"),
                Line::Closed => panic!("server closed the connection"),
            }
        }

        fn send(&mut self, s: &str) {
            assert!(self.c.send(s.as_bytes()));
        }

        /// One response line with literals inlined.
        fn resp_line(&mut self, lits: &mut Vec<Vec<u8>>) -> String {
            let mut l = self.line();
            while let Some((n, _)) = trailing_literal(l.as_bytes()) {
                let b = self.c.read_n(n).expect("literal");
                l.push_str(&String::from_utf8_lossy(&b));
                lits.push(b);
                l.push_str(&self.line());
            }
            l
        }

        fn read_tagged(&mut self, tag: &str) -> Resp {
            let mut lines = Vec::new();
            let mut lits = Vec::new();
            loop {
                let l = self.resp_line(&mut lits);
                if l.starts_with(&format!("{tag} ")) {
                    return Resp { lines, lits, tagged: l };
                }
                lines.push(l);
            }
        }

        fn next_tag(&mut self) -> String {
            self.n += 1;
            format!("T{}", self.n)
        }

        fn cmd(&mut self, cmd: &str) -> Resp {
            let tag = self.next_tag();
            self.send(&format!("{tag} {cmd}\r\n"));
            self.read_tagged(&tag)
        }
    }

    fn uidvalidity_of(r: &Resp) -> u32 {
        let l = r.lines.iter().find(|l| l.contains("[UIDVALIDITY ")).expect("UIDVALIDITY");
        let s = l.split("[UIDVALIDITY ").nth(1).unwrap();
        s.split(']').next().unwrap().parse().unwrap()
    }

    fn highestmodseq_of(r: &Resp) -> u64 {
        let l = r.lines.iter().find(|l| l.contains("[HIGHESTMODSEQ ")).expect("HIGHESTMODSEQ");
        l.split("[HIGHESTMODSEQ ").nth(1).unwrap().split(']').next().unwrap().parse().unwrap()
    }

    #[test]
    fn login_ok_and_bad() {
        let s = server();
        let (mut c, greeting) = Cl::connect(s.imap_port);
        assert!(greeting.starts_with("* OK [CAPABILITY IMAP4rev1"));
        assert!(greeting.contains("AUTH=XOAUTH2") && greeting.contains("QRESYNC"));
        let r = c.cmd(&format!("LOGIN {ALICE} wrong"));
        assert!(r.tagged.contains("NO [AUTHENTICATIONFAILED]"));
        let r = c.cmd("SELECT INBOX");
        assert!(r.tagged.contains("BAD"));
        let r = c.cmd(&format!("LOGIN \"{ALICE}\" \"pw-alice\""));
        assert!(r.ok() && r.tagged.contains("[CAPABILITY "));
        let r = c.cmd("LOGOUT");
        assert!(r.has("* BYE") && r.ok());
    }

    #[test]
    fn authenticate_plain_and_xoauth2() {
        let s = server();
        let good = B64.encode(format!("user={ALICE}\x01auth=Bearer tok-123\x01\x01"));
        let badtok = B64.encode(format!("user={ALICE}\x01auth=Bearer nope\x01\x01"));

        // SASL-IR, good token.
        let (mut c, _) = Cl::connect(s.imap_port);
        assert!(c.cmd(&format!("AUTHENTICATE XOAUTH2 {good}")).ok());

        // Continuation, good token.
        let (mut c, _) = Cl::connect(s.imap_port);
        c.send("A1 AUTHENTICATE XOAUTH2\r\n");
        assert!(c.line().starts_with('+'));
        c.send(&format!("{good}\r\n"));
        assert!(c.read_tagged("A1").ok());

        // Bad token: + <base64 json>, empty line, NO.
        let (mut c, _) = Cl::connect(s.imap_port);
        c.send(&format!("A1 AUTHENTICATE XOAUTH2 {badtok}\r\n"));
        let l = c.line();
        let json = B64.decode(l.trim_start_matches("+ ").trim()).unwrap();
        assert!(String::from_utf8(json).unwrap().contains("401"));
        c.send("\r\n");
        assert!(c.read_tagged("A1").tagged.starts_with("A1 NO"));
        // The session still works.
        assert!(c.cmd("NOOP").ok());

        // PLAIN via continuation.
        let (mut c, _) = Cl::connect(s.imap_port);
        c.send("A1 AUTHENTICATE PLAIN\r\n");
        assert!(c.line().starts_with('+'));
        c.send(&format!("{}\r\n", B64.encode(format!("\0{BOB}\0pw-bob"))));
        assert!(c.read_tagged("A1").ok());
    }

    #[test]
    fn list_with_special_use() {
        let s = server();
        s.add_folder(ALICE, "Archive/2026", None);
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        let r = c.cmd("LIST \"\" \"*\"");
        assert!(r.ok());
        assert!(r.has("* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\""), "{:?}", r.lines);
        assert!(r.has("* LIST (\\HasChildren \\Archive) \"/\" \"Archive\""));
        assert!(r.has("\"Archive/2026\""));
        assert!(r.lines[0].ends_with("\"INBOX\""));

        let r = c.cmd("LIST (SPECIAL-USE) \"\" \"*\"");
        assert_eq!(r.lines.len(), 5, "{:?}", r.lines);
        assert!(!r.has("INBOX"));

        let r = c.cmd("LIST \"\" \"*\" RETURN (SPECIAL-USE)");
        assert!(r.has("\\Junk") && r.has("INBOX"));

        let r = c.cmd("LIST \"\" \"%\"");
        assert!(!r.has("Archive/2026") && r.has("\"Archive\""));

        let r = c.cmd("LIST \"Archive/\" \"%\"");
        assert_eq!(r.lines.len(), 1);
        assert!(c.cmd("LSUB \"\" \"*\"").has("* LSUB"));
    }

    #[test]
    fn select_condstore_and_status() {
        let s = server();
        s.deliver(ALICE, "INBOX", &sample("one", "1@x"), &[]);
        s.deliver(ALICE, "INBOX", &sample("two", "2@x"), &["\\Seen"]);
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        let r = c.cmd("SELECT INBOX (CONDSTORE)");
        assert!(r.tagged.contains("OK [READ-WRITE]"));
        assert!(r.has("* 2 EXISTS"));
        assert!(r.has("[HIGHESTMODSEQ "));
        assert!(r.has("[PERMANENTFLAGS (") && r.has("\\*)]"));
        assert!(r.has("[UIDNEXT 3]"));
        let r = c.cmd("STATUS INBOX (MESSAGES UIDNEXT UIDVALIDITY UNSEEN HIGHESTMODSEQ)");
        assert!(r.has("* STATUS \"INBOX\" (MESSAGES 2 UIDNEXT 3 UIDVALIDITY "), "{:?}", r.lines);
        assert!(r.has("UNSEEN 1 HIGHESTMODSEQ "));
        // Case-insensitive INBOX.
        assert!(c.cmd("EXAMINE inbox").tagged.contains("[READ-ONLY]"));
    }

    #[test]
    fn append_with_literal_and_appenduid() {
        let s = server();
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        let msg = sample("appended", "a@x");
        // Synchronising literal: wait for "+".
        c.send(&format!("A1 APPEND Drafts (\\Draft \\Seen) \"05-Dec-2026 10:00:00 +0100\" {{{}}}\r\n", msg.len()));
        assert!(c.line().starts_with('+'));
        assert!(c.c.send(&msg));
        c.send("\r\n");
        let r = c.read_tagged("A1");
        let uv = s.uidvalidity(ALICE, "Drafts").unwrap();
        assert_eq!(r.tagged, format!("A1 OK [APPENDUID {uv} 1] APPEND completed"));
        let m = &s.messages(ALICE, "Drafts")[0];
        assert_eq!(m.raw, msg);
        assert_eq!(m.flags, vec!["\\Draft".to_string(), "\\Seen".to_string()]);
        assert_eq!(m.internal_date, util::timestamp(2026, 12, 5, 9, 0, 0));

        // LITERAL+: no continuation.
        c.send(&format!("A2 APPEND Drafts {{{}+}}\r\n", msg.len()));
        assert!(c.c.send(&msg));
        c.send("\r\n");
        assert!(c.read_tagged("A2").tagged.contains("[APPENDUID ") );
        assert_eq!(s.messages(ALICE, "Drafts").len(), 2);

        assert!(c.cmd("APPEND Nowhere {3+}\r\nabc").tagged.contains("NO [TRYCREATE]"));
        assert!(s.imap_log().iter().any(|l| l.contains("APPEND Drafts")));
    }

    #[test]
    fn uid_fetch_body_peek_exact_bytes() {
        let s = server();
        let raw = b"Subject: bytes\r\nFrom: x@example.test\r\n\r\nline1\r\n\xC3\xA9 caf\xC3\xA9\r\n".to_vec();
        let uid = s.deliver(ALICE, "INBOX", &raw, &[]);
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        c.cmd("SELECT INBOX");
        let r = c.cmd(&format!("UID FETCH {uid} (BODY.PEEK[] RFC822.SIZE)"));
        assert!(r.ok());
        assert_eq!(r.lits[0], raw);
        assert!(r.has(&format!("UID {uid}")) && r.has(&format!("RFC822.SIZE {}", raw.len())));
        assert!(!has_flag(&s.messages(ALICE, "INBOX")[0].flags, "\\Seen"));

        let r = c.cmd("FETCH 1 (BODY.PEEK[HEADER.FIELDS (SUBJECT)] BODY[TEXT]<0.5>)");
        assert_eq!(r.lits[0], b"Subject: bytes\r\n\r\n".to_vec());
        assert_eq!(r.lits[1], b"line1".to_vec());
        assert!(r.has("BODY[TEXT]<0> "));
        // Non-PEEK sets \Seen and reports FLAGS.
        assert!(r.has("FLAGS (\\Seen)"));
        assert!(has_flag(&s.messages(ALICE, "INBOX")[0].flags, "\\Seen"));

        let r = c.cmd("FETCH 1:* (ENVELOPE BODYSTRUCTURE INTERNALDATE)");
        assert!(r.ok(), "{}", r.tagged);
        assert!(r.has("ENVELOPE (NIL \"bytes\" ((NIL NIL \"x\" \"example.test\"))"), "{:?}", r.lines);
        assert!(r.has("BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"us-ascii\") NIL NIL \"7BIT\""));
        let r = c.cmd("FETCH 1 FULL");
        assert!(r.has("BODY (\"TEXT\""));
    }

    #[test]
    fn multipart_bodystructure_and_parts() {
        let s = server();
        let raw = b"From: a@example.test\r\nSubject: mp\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\npreamble\r\n--XX\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n--XX\r\nContent-Type: application/pdf; name=\"a.pdf\"\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nQUJD\r\n--XX--\r\n";
        s.deliver(ALICE, "INBOX", raw, &[]);
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        c.cmd("SELECT INBOX");
        let r = c.cmd("FETCH 1 (BODYSTRUCTURE BODY.PEEK[1] BODY.PEEK[2] BODY.PEEK[2.MIME])");
        assert!(r.ok());
        assert!(r.has("\"MIXED\" (\"BOUNDARY\" \"XX\")"), "{:?}", r.lines);
        assert!(r.has("(\"ATTACHMENT\" (\"FILENAME\" \"a.pdf\"))"));
        assert_eq!(r.lits[0], b"hello".to_vec());
        assert_eq!(r.lits[1], b"QUJD".to_vec());
        assert!(String::from_utf8_lossy(&r.lits[2]).starts_with("Content-Type: application/pdf"));
    }

    #[test]
    fn store_bumps_modseq_and_changedsince() {
        let s = server();
        for i in 0..3 {
            s.deliver(ALICE, "INBOX", &sample(&format!("m{i}"), &format!("{i}@x")), &[]);
        }
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        let r = c.cmd("SELECT INBOX (CONDSTORE)");
        let hms = highestmodseq_of(&r);
        let r = c.cmd("UID STORE 2 +FLAGS (\\Flagged $label1)");
        assert!(r.has("* 2 FETCH (FLAGS (\\Flagged $label1) UID 2 MODSEQ ("), "{:?}", r.lines);
        let m = s.messages(ALICE, "INBOX");
        assert!(m[1].modseq > hms);
        let r = c.cmd(&format!("UID FETCH 1:* (FLAGS) (CHANGEDSINCE {hms})"));
        assert_eq!(r.lines.len(), 1, "{:?}", r.lines);
        assert!(r.has("UID 2") && r.has("MODSEQ ("));

        // UNCHANGEDSINCE conflict.
        let r = c.cmd(&format!("UID STORE 1:3 (UNCHANGEDSINCE {hms}) +FLAGS.SILENT (\\Seen)"));
        assert!(r.tagged.contains("OK [MODIFIED 2]"), "{}", r.tagged);
        let r = c.cmd("SEARCH SEEN");
        assert!(r.has("* SEARCH 1 3"));
        let r = c.cmd(&format!("SEARCH MODSEQ {}", hms + 1));
        assert!(r.has("(MODSEQ "), "{:?}", r.lines);

        // A change by "another client" shows up on NOOP.
        s.set_flags(ALICE, "INBOX", 3, &["\\Answered"]);
        let r = c.cmd("NOOP");
        assert!(r.has("* 3 FETCH (FLAGS (\\Answered) UID 3 MODSEQ ("), "{:?}", r.lines);
    }

    #[test]
    fn uid_move_reports_copyuid() {
        let s = server();
        let u1 = s.deliver(ALICE, "INBOX", &sample("a", "a@x"), &[]);
        let u2 = s.deliver(ALICE, "INBOX", &sample("b", "b@x"), &[]);
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        c.cmd("SELECT INBOX");
        let r = c.cmd(&format!("UID MOVE {u2} Archive"));
        let av = s.uidvalidity(ALICE, "Archive").unwrap();
        assert!(r.has(&format!("* OK [COPYUID {av} {u2} 1]")), "{:?}", r.lines);
        assert!(r.has("* 2 EXPUNGE"));
        assert!(r.ok());
        assert_eq!(s.messages(ALICE, "INBOX").len(), 1);
        assert_eq!(s.messages(ALICE, "Archive")[0].raw, sample("b", "b@x"));

        let r = c.cmd(&format!("UID COPY {u1} Trash"));
        let tv = s.uidvalidity(ALICE, "Trash").unwrap();
        assert!(r.tagged.contains(&format!("[COPYUID {tv} {u1} 1]")));
        assert!(s.imap_log().iter().any(|l| l.contains("UID MOVE")));

        // With QRESYNC enabled, MOVE reports VANISHED.
        c.cmd("ENABLE QRESYNC");
        let r = c.cmd(&format!("UID MOVE {u1} Junk"));
        assert!(r.has(&format!("* VANISHED {u1}")), "{:?}", r.lines);
    }

    #[test]
    fn qresync_select_reports_vanished_earlier() {
        let s = server();
        for i in 0..4 {
            s.deliver(ALICE, "INBOX", &sample(&format!("m{i}"), &format!("{i}@x")), &[]);
        }
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        let r = c.cmd("SELECT INBOX");
        let uv = uidvalidity_of(&r);
        let hms = highestmodseq_of(&r);
        c.cmd("LOGOUT");

        s.expunge_uid(ALICE, "INBOX", 2);
        s.expunge_uid(ALICE, "INBOX", 3);
        s.set_flags(ALICE, "INBOX", 4, &["\\Seen"]);

        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        let r = c.cmd("ENABLE QRESYNC");
        assert!(r.has("* ENABLED QRESYNC"));
        let r = c.cmd(&format!("SELECT INBOX (QRESYNC ({uv} {hms} 1:4))"));
        assert!(r.has("* VANISHED (EARLIER) 2:3"), "{:?}", r.lines);
        assert!(r.has("* 2 FETCH (UID 4 FLAGS (\\Seen) MODSEQ ("));
        assert!(!r.has("UID 1 "));

        let r = c.cmd(&format!("UID FETCH 1:* (FLAGS) (CHANGEDSINCE {hms} VANISHED)"));
        assert!(r.has("* VANISHED (EARLIER) 2:3"), "{:?}", r.lines);
    }

    #[test]
    fn idle_receives_exists_from_deliver() {
        let s = Arc::new(server());
        s.deliver(ALICE, "INBOX", &sample("first", "1@x"), &[]);
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        c.cmd("SELECT INBOX");
        c.send("I1 IDLE\r\n");
        assert!(c.line().starts_with("+ idling"));
        let s2 = s.clone();
        let t = thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            s2.deliver(ALICE, "INBOX", &sample("second", "2@x"), &[]);
            thread::sleep(Duration::from_millis(150));
            s2.expunge_uid(ALICE, "INBOX", 1);
        });
        let start = Instant::now();
        let mut got_exists = false;
        let mut got_expunge = false;
        while !(got_exists && got_expunge) {
            assert!(start.elapsed() < TIMEOUT, "IDLE never reported changes");
            let l = c.line();
            got_exists |= l == "* 2 EXISTS";
            got_expunge |= l == "* 1 EXPUNGE";
        }
        t.join().unwrap();
        c.send("DONE\r\n");
        let r = c.read_tagged("I1");
        assert!(r.ok(), "{}", r.tagged);
    }

    #[test]
    fn search_header_and_text() {
        let s = server();
        s.deliver(ALICE, "INBOX", &sample("alpha", "first@example.test"), &[]);
        s.deliver(ALICE, "INBOX", &sample("=?utf-8?B?Q2Fmw6k=?=", "second@example.test"), &["\\Flagged"]);
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        c.cmd("SELECT INBOX");
        let r = c.cmd("UID SEARCH HEADER Message-ID \"<second@example.test>\"");
        assert!(r.has("* SEARCH 2") && !r.has("* SEARCH 1"), "{:?}", r.lines);
        assert!(c.cmd("SEARCH SUBJECT café").has("* SEARCH 2"));
        assert!(c.cmd("SEARCH OR SUBJECT alpha FLAGGED").has("* SEARCH 1 2"));
        assert!(c.cmd("SEARCH NOT FLAGGED FROM bob").has("* SEARCH 1"));
        assert!(c.cmd("SEARCH UNFLAGGED (BODY \"hello alice\")").has("* SEARCH 1"));
        assert!(c.cmd("SEARCH SINCE 1-Jan-2000 BEFORE 1-Jan-2100 UID 2:*").has("* SEARCH 2"));
        assert!(c.cmd("SEARCH SENTON 5-Dec-2026").has("* SEARCH 1 2"));
        assert!(c.cmd("SEARCH CHARSET UTF-8 TEXT ALPHA").has("* SEARCH 1"));
        assert_eq!(c.cmd("SEARCH KEYWORD $nothing").lines, vec!["* SEARCH".to_string()]);
        assert!(c.cmd("SEARCH BOGUS").tagged.contains("BAD"));
    }

    #[test]
    fn set_uidvalidity_changes_and_renumbers() {
        let s = server();
        s.deliver(ALICE, "INBOX", &sample("a", "a@x"), &[]);
        s.deliver(ALICE, "INBOX", &sample("b", "b@x"), &[]);
        s.expunge_uid(ALICE, "INBOX", 1);
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        let old = uidvalidity_of(&c.cmd("SELECT INBOX"));
        s.set_uidvalidity(ALICE, "INBOX", old + 1000);
        // The selected session is told to go away.
        c.send("N1 NOOP\r\n");
        assert!(c.line().starts_with("* BYE"));
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        let r = c.cmd("SELECT INBOX");
        assert_eq!(uidvalidity_of(&r), old + 1000);
        assert!(r.has("[UIDNEXT 2]"));
        assert_eq!(s.messages(ALICE, "INBOX")[0].uid, 1);
    }

    #[test]
    fn smtp_auth_plain_delivers_with_dot_unstuffing() {
        let s = server();
        let (mut c, g) = Cl::connect(s.smtp_port);
        assert!(g.starts_with("220 "));
        c.send("EHLO client.example.test\r\n");
        let mut ehlo = Vec::new();
        loop {
            let l = c.line();
            let last = l.starts_with("250 ");
            ehlo.push(l);
            if last {
                break;
            }
        }
        assert!(ehlo.iter().any(|l| l == "250-AUTH PLAIN LOGIN XOAUTH2"));
        assert_eq!(ehlo.last().unwrap(), "250 SIZE 35882577");
        c.send(&format!("MAIL FROM:<{ALICE}>\r\n"));
        assert!(c.line().starts_with("530"));
        c.send(&format!("AUTH PLAIN {}\r\n", B64.encode(format!("\0{ALICE}\0wrong"))));
        assert!(c.line().starts_with("535"));
        c.send(&format!("AUTH PLAIN {}\r\n", B64.encode(format!("\0{ALICE}\0pw-alice"))));
        assert!(c.line().starts_with("235"));
        c.send(&format!("MAIL FROM:<{ALICE}> SIZE=100 BODY=8BITMIME\r\nRCPT TO:<{BOB}>\r\nRCPT TO:<carol@elsewhere.test>\r\nDATA\r\n"));
        assert!(c.line().starts_with("250"));
        assert!(c.line().starts_with("250"));
        assert!(c.line().starts_with("250"));
        assert!(c.line().starts_with("354"));
        c.send("Subject: hi\r\n\r\n..leading dot\r\nplain\r\n.\r\n");
        assert!(c.line().starts_with("250"));
        c.send("QUIT\r\n");
        assert!(c.line().starts_with("221"));

        let sent = s.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].from, ALICE);
        assert_eq!(sent[0].to, vec![BOB.to_string(), "carol@elsewhere.test".to_string()]);
        assert_eq!(sent[0].auth_user.as_deref(), Some(ALICE));
        let expect = b"Subject: hi\r\n\r\n.leading dot\r\nplain\r\n".to_vec();
        assert_eq!(sent[0].data, expect);
        let inbox = s.messages(BOB, "INBOX");
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].raw, expect);
        assert!(s.messages(ALICE, "INBOX").is_empty());
    }

    #[test]
    fn smtp_auth_login_and_xoauth2() {
        let s = server();
        let (mut c, _) = Cl::connect(s.smtp_port);
        c.send("EHLO x\r\n");
        while !c.line().starts_with("250 ") {}
        c.send("AUTH LOGIN\r\n");
        assert_eq!(c.line(), "334 VXNlcm5hbWU6");
        c.send(&format!("{}\r\n", B64.encode(BOB)));
        assert_eq!(c.line(), "334 UGFzc3dvcmQ6");
        c.send(&format!("{}\r\n", B64.encode("pw-bob")));
        assert!(c.line().starts_with("235"));

        let (mut c, _) = Cl::connect(s.smtp_port);
        c.send(&format!("AUTH XOAUTH2 {}\r\n", B64.encode(format!("user={BOB}\x01auth=Bearer bad\x01\x01"))));
        assert!(c.line().starts_with("334 "));
        c.send("\r\n");
        assert!(c.line().starts_with("535"));
        c.send(&format!("AUTH XOAUTH2 {}\r\n", B64.encode(format!("user={BOB}\x01auth=Bearer tok-123\x01\x01"))));
        assert!(c.line().starts_with("235"));
    }

    #[test]
    fn pop3_retr_uidl_dele() {
        let s = server();
        s.deliver(ALICE, "INBOX", &sample("p1", "p1@x"), &[]);
        s.deliver(ALICE, "INBOX", &sample("p2", "p2@x"), &[]);
        let uv = s.uidvalidity(ALICE, "INBOX").unwrap();
        let (mut c, g) = Cl::connect(s.pop3_port);
        assert!(g.starts_with("+OK"));
        c.send("STAT\r\n");
        assert!(c.line().starts_with("-ERR"));
        c.send(&format!("USER {ALICE}\r\nPASS pw-alice\r\n"));
        assert!(c.line().starts_with("+OK"));
        assert_eq!(c.line(), "+OK 2 messages");
        c.send("UIDL\r\n");
        assert_eq!(c.line(), "+OK");
        assert_eq!(c.line(), format!("1 {uv}.1"));
        assert_eq!(c.line(), format!("2 {uv}.2"));
        assert_eq!(c.line(), ".");
        c.send("RETR 1\r\n");
        assert!(c.line().starts_with("+OK"));
        let mut body = Vec::new();
        loop {
            let l = c.line();
            if l == "." {
                break;
            }
            body.push(l);
        }
        assert!(body.contains(&"Subject: p1".to_string()));
        assert!(body.contains(&"..dot line".to_string()), "{body:?}");
        c.send("TOP 2 0\r\n");
        assert!(c.line().starts_with("+OK"));
        let mut top = Vec::new();
        loop {
            let l = c.line();
            if l == "." {
                break;
            }
            top.push(l);
        }
        assert_eq!(top.last().map(String::as_str), Some(""));
        c.send("DELE 1\r\nRETR 1\r\nLIST\r\n");
        assert!(c.line().starts_with("+OK"));
        assert!(c.line().starts_with("-ERR"));
        assert_eq!(c.line(), "+OK");
        assert!(c.line().starts_with("2 "));
        assert_eq!(c.line(), ".");
        // Not applied before QUIT.
        assert_eq!(s.messages(ALICE, "INBOX").len(), 2);
        c.send("QUIT\r\n");
        assert!(c.line().starts_with("+OK"));
        let left = s.messages(ALICE, "INBOX");
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].uid, 2);

        // UIDL is stable across sessions.
        let (mut c, _) = Cl::connect(s.pop3_port);
        c.send(&format!("USER {ALICE}\r\nPASS pw-alice\r\nUIDL 1\r\n"));
        c.line();
        c.line();
        assert_eq!(c.line(), format!("+OK 1 {uv}.2"));
    }

    #[test]
    fn garbage_does_not_kill_server() {
        let s = server();
        {
            let (mut c, _) = Cl::connect(s.imap_port);
            for junk in [
                "\r\n",
                "*\r\n",
                "A1\r\n",
                "A2 FOO\r\n",
                "A3 LOGIN\r\n",
                "A4 SELECT INBOX\r\n",
                "A5 FETCH 1 (BODY[\r\n",
                "A6 LOGIN \"unterminated\r\n",
                "A7 (((((((\r\n",
                "A8 UID\r\n",
                "\u{0}\u{1}\u{2}\u{ff}\r\n",
            ] {
                c.send(junk);
            }
            c.send("Z1 NOOP\r\n");
            let r = c.read_tagged("Z1");
            assert!(r.ok());
            assert!(r.lines.iter().all(|l| l.contains("BAD")), "{:?}", r.lines);
            assert!(c.cmd(&format!("LOGIN {ALICE} pw-alice")).ok());
            for junk in [
                "FETCH 0 FLAGS",
                "FETCH x:y FLAGS",
                "SELECT",
                "UID FETCH 1:* (BODY[999.HEADER] BODY[1.2.3])",
                "STORE 1 FROB (\\Seen)",
                "SEARCH OR",
                "APPEND INBOX (\\Seen) \"bad date\" {1+}\r\nx",
                "LIST",
                "STATUS INBOX (BOGUS)",
                "UID EXPUNGE",
                "CREATE \"\"",
            ] {
                let r = c.cmd(junk);
                assert!(!r.ok() || junk.starts_with("UID FETCH"), "{junk}: {}", r.tagged);
            }
            // A huge line without newline closes only this connection.
            let big = vec![b'A'; MAX_LINE + 10];
            let _ = c.c.send(&big);
        }
        {
            let (mut c, _) = Cl::connect(s.smtp_port);
            c.send("\u{0}garbage\r\nMAIL\r\nRCPT TO:<x>\r\nDATA\r\nAUTH PLAIN !!!\r\n");
            for _ in 0..5 {
                let l = c.line();
                assert!(l.starts_with('5'), "{l}");
            }
        }
        {
            let (mut c, _) = Cl::connect(s.pop3_port);
            c.send("RETR -1\r\nPASS x\r\nUSER\r\n");
            for _ in 0..3 {
                assert!(c.line().starts_with("-ERR"));
            }
        }
        // The server still answers new connections.
        let mut c = Cl::imap(s.imap_port, BOB, "pw-bob");
        assert!(c.cmd("SELECT INBOX").ok());
    }

    #[test]
    fn create_rename_delete_folders() {
        let s = server();
        let mut c = Cl::imap(s.imap_port, ALICE, "pw-alice");
        assert!(c.cmd("CREATE Projects/2026").ok());
        assert!(c.cmd("CREATE Projects").ok());
        assert!(c.cmd("CREATE Projects").tagged.contains("ALREADYEXISTS"));
        assert!(c.cmd("RENAME Projects Work").ok());
        let f = s.folders(ALICE);
        assert!(f.contains(&"Work".to_string()) && f.contains(&"Work/2026".to_string()));
        assert!(c.cmd("DELETE Work/2026").ok());
        assert!(c.cmd("DELETE INBOX").tagged.contains("NO"));
        assert!(c.cmd("UNSUBSCRIBE Work").ok());
        assert!(!c.cmd("LSUB \"\" \"*\"").has("Work"));
        assert_eq!(s.folders(ALICE)[0], "INBOX");
    }

    #[test]
    fn drop_stops_listening() {
        let s = server();
        let port = s.imap_port;
        drop(s);
        thread::sleep(Duration::from_millis(100));
        let r = TcpStream::connect(("127.0.0.1", port)).and_then(|mut st| {
            st.set_read_timeout(Some(Duration::from_millis(500)))?;
            let mut b = [0u8; 16];
            st.read(&mut b)
        });
        assert!(matches!(r, Err(_) | Ok(0)));
    }
}
