//! The local store: one SQLite database (WAL mode) for everything the
//! program knows about mail, and immutable .eml files on disk for the
//! messages themselves.
//!
//! Lessons from older clients are built in: there is one database for all
//! folders (not one per folder), message files are never rewritten in place
//! (so no "compaction" can lose mail), deleting only removes rows and
//! unreferenced files, and search is a multilingual FTS5 index.

use crate::account::Account;
use crate::mime::Parsed;
use crate::search::{self, Query};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};

pub const SEEN: i64 = 1;
pub const ANSWERED: i64 = 2;
pub const FLAGGED: i64 = 4;
pub const DELETED: i64 = 8;
pub const DRAFT: i64 = 16;
pub const FORWARDED: i64 = 32;
pub const JUNK: i64 = 64;
pub const NOTJUNK: i64 = 128;

/// IMAP system flags and the bits they map to.
pub fn flags_from_imap(flags: &[String]) -> (i64, Vec<String>) {
    let mut bits = 0;
    let mut keywords = Vec::new();
    for f in flags {
        match f.to_ascii_lowercase().as_str() {
            "\\seen" => bits |= SEEN,
            "\\answered" => bits |= ANSWERED,
            "\\flagged" => bits |= FLAGGED,
            "\\deleted" => bits |= DELETED,
            "\\draft" => bits |= DRAFT,
            "$forwarded" => bits |= FORWARDED,
            "$junk" | "junk" => bits |= JUNK,
            "$notjunk" | "notjunk" | "nonjunk" => bits |= NOTJUNK,
            "\\recent" | "\\*" => {}
            _ if !f.starts_with('\\') => keywords.push(f.clone()),
            _ => {}
        }
    }
    keywords.sort();
    keywords.dedup();
    (bits, keywords)
}

pub fn imap_flag_names(bits: i64) -> Vec<&'static str> {
    let mut v = Vec::new();
    for (b, n) in [
        (SEEN, "\\Seen"),
        (ANSWERED, "\\Answered"),
        (FLAGGED, "\\Flagged"),
        (DELETED, "\\Deleted"),
        (DRAFT, "\\Draft"),
        (FORWARDED, "$Forwarded"),
        (JUNK, "$Junk"),
        (NOTJUNK, "$NotJunk"),
    ] {
        if bits & b != 0 {
            v.push(n);
        }
    }
    v
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Inbox,
    Sent,
    Drafts,
    Trash,
    Junk,
    Archive,
    All,
    Flagged,
    Outbox,
    Templates,
    Other,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Inbox => "inbox",
            Role::Sent => "sent",
            Role::Drafts => "drafts",
            Role::Trash => "trash",
            Role::Junk => "junk",
            Role::Archive => "archive",
            Role::All => "all",
            Role::Flagged => "flagged",
            Role::Outbox => "outbox",
            Role::Templates => "templates",
            Role::Other => "",
        }
    }

    pub fn parse(s: &str) -> Role {
        match s {
            "inbox" => Role::Inbox,
            "sent" => Role::Sent,
            "drafts" => Role::Drafts,
            "trash" => Role::Trash,
            "junk" => Role::Junk,
            "archive" => Role::Archive,
            "all" => Role::All,
            "flagged" => Role::Flagged,
            "outbox" => Role::Outbox,
            "templates" => Role::Templates,
            _ => Role::Other,
        }
    }

    /// Display order in the folder pane.
    pub fn order(self) -> u8 {
        match self {
            Role::Inbox => 0,
            Role::Drafts => 1,
            Role::Sent => 2,
            Role::Outbox => 3,
            Role::Archive => 4,
            Role::Templates => 5,
            Role::Junk => 6,
            Role::Trash => 7,
            Role::All => 8,
            Role::Flagged => 9,
            Role::Other => 10,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Role::Inbox => "Inbox",
            Role::Sent => "Sent",
            Role::Drafts => "Drafts",
            Role::Trash => "Trash",
            Role::Junk => "Junk",
            Role::Archive => "Archive",
            Role::All => "All Mail",
            Role::Flagged => "Starred",
            Role::Outbox => "Outbox",
            Role::Templates => "Templates",
            Role::Other => "",
        }
    }
}

/// Guesses the role of a folder from its name when the server does not say.
pub fn guess_role(path: &str) -> Role {
    let last = path.rsplit(['/', '.']).next().unwrap_or(path).to_lowercase();
    if path.eq_ignore_ascii_case("INBOX") {
        return Role::Inbox;
    }
    match last.as_str() {
        "sent" | "sent items" | "sent mail" | "sent messages" | "gesendet" | "envoyés" | "enviados" | "نێردراو" | "المرسلة" => Role::Sent,
        "drafts" | "draft" | "entwürfe" | "brouillons" | "borradores" | "ڕەشنووس" | "المسودات" => Role::Drafts,
        "trash" | "deleted" | "deleted items" | "deleted messages" | "bin" | "papierkorb" | "corbeille" | "papelera" | "سەبەتە" | "المحذوفات" => Role::Trash,
        "junk" | "spam" | "junk e-mail" | "junk email" | "bulk mail" | "spam mail" => Role::Junk,
        "archive" | "archives" | "archiv" | "ئەرشیف" | "الأرشيف" => Role::Archive,
        "templates" => Role::Templates,
        _ => Role::Other,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Folder {
    pub id: i64,
    pub account_id: i64,
    /// Name on the server (decoded from modified UTF-7), e.g. "Archive/2026".
    pub path: String,
    pub delim: String,
    pub role: Role,
    pub uidvalidity: i64,
    pub uidnext: i64,
    pub highestmodseq: i64,
    pub sync: bool,
    pub unread: i64,
    pub total: i64,
    /// Not selectable on the server (a parent only).
    pub noselect: bool,
    pub last_sync: i64,
}

impl Folder {
    /// The last path component, or the role's label for special folders.
    pub fn name(&self) -> String {
        if (self.role != Role::Other && self.path.matches(self.delim.as_str()).count() == 0 || self.path.eq_ignore_ascii_case("INBOX"))
            && self.role == Role::Inbox
        {
            return "Inbox".into();
        }
        if self.delim.is_empty() {
            return self.path.clone();
        }
        self.path.rsplit(self.delim.as_str()).next().unwrap_or(&self.path).to_string()
    }

    pub fn depth(&self) -> usize {
        if self.delim.is_empty() {
            0
        } else {
            self.path.matches(self.delim.as_str()).count()
        }
    }
}

/// One row of the message list.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Summary {
    pub id: i64,
    pub account_id: i64,
    pub folder_id: i64,
    pub thread_id: i64,
    pub uid: i64,
    pub subject: String,
    pub from_name: String,
    pub from_addr: String,
    pub to_text: String,
    pub date: i64,
    pub flags: i64,
    pub keywords: Vec<String>,
    pub has_attach: bool,
    pub snippet: String,
    pub size: i64,
    pub encrypted: bool,
    pub snooze_until: i64,
    /// Messages in the conversation (1 when not grouped).
    pub count: i64,
    /// Unread messages in the conversation.
    pub unread: i64,
}

impl Summary {
    pub fn seen(&self) -> bool {
        self.flags & SEEN != 0
    }
    pub fn flagged(&self) -> bool {
        self.flags & FLAGGED != 0
    }
    pub fn sender(&self) -> &str {
        if self.from_name.trim().is_empty() {
            &self.from_addr
        } else {
            &self.from_name
        }
    }
}

/// A message as stored, with everything the reader needs to find it.
#[derive(Clone, Debug, Default)]
pub struct MessageRow {
    pub summary: Summary,
    pub message_id: String,
    pub in_reply_to: String,
    pub references: String,
    /// Relative path of the .eml file, when the body is downloaded.
    pub blob: Option<String>,
    pub auth: String,
    pub list_unsubscribe: String,
    pub cc_text: String,
}

/// What to list.
#[derive(Clone, Debug, PartialEq)]
pub enum View {
    Folder(i64),
    /// The same role across every account ("All Inboxes").
    Unified(Role),
    Unread,
    Starred,
    Attachments,
    FromContacts,
    Snoozed,
    Tag(String),
    /// Search across every folder except Trash and Junk.
    Search(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuickFilter {
    pub unread: bool,
    pub starred: bool,
    pub attachments: bool,
    pub contacts: bool,
}

pub struct NewMessage<'a> {
    pub account_id: i64,
    pub folder_id: i64,
    pub uid: i64,
    pub flags: i64,
    pub keywords: &'a [String],
    pub size: i64,
    pub internal_date: i64,
    pub modseq: i64,
    /// Full raw message, or only the headers when `full` is false.
    pub raw: &'a [u8],
    pub full: bool,
}

pub struct Store {
    pub conn: Connection,
    pub dir: PathBuf,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS accounts (id INTEGER PRIMARY KEY, sort INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS secrets (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS folders (
  id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, path TEXT NOT NULL, delim TEXT NOT NULL DEFAULT '/',
  role TEXT NOT NULL DEFAULT '', uidvalidity INTEGER NOT NULL DEFAULT 0, uidnext INTEGER NOT NULL DEFAULT 0,
  highestmodseq INTEGER NOT NULL DEFAULT 0, sync INTEGER NOT NULL DEFAULT 1, noselect INTEGER NOT NULL DEFAULT 0,
  last_sync INTEGER NOT NULL DEFAULT 0, UNIQUE(account_id, path));
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, folder_id INTEGER NOT NULL, uid INTEGER NOT NULL,
  msgid TEXT NOT NULL DEFAULT '', thread_id INTEGER NOT NULL DEFAULT 0, subject TEXT NOT NULL DEFAULT '',
  from_name TEXT NOT NULL DEFAULT '', from_addr TEXT NOT NULL DEFAULT '', to_text TEXT NOT NULL DEFAULT '',
  cc_text TEXT NOT NULL DEFAULT '', date INTEGER NOT NULL DEFAULT 0, internal_date INTEGER NOT NULL DEFAULT 0,
  size INTEGER NOT NULL DEFAULT 0, flags INTEGER NOT NULL DEFAULT 0, keywords TEXT NOT NULL DEFAULT '',
  has_attach INTEGER NOT NULL DEFAULT 0, snippet TEXT NOT NULL DEFAULT '', blob TEXT, in_reply_to TEXT NOT NULL DEFAULT '',
  refs TEXT NOT NULL DEFAULT '', list_unsub TEXT NOT NULL DEFAULT '', auth TEXT NOT NULL DEFAULT '',
  modseq INTEGER NOT NULL DEFAULT 0, encrypted INTEGER NOT NULL DEFAULT 0, snooze_until INTEGER NOT NULL DEFAULT 0,
  hidden INTEGER NOT NULL DEFAULT 0, UNIQUE(folder_id, uid));
CREATE INDEX IF NOT EXISTS msg_folder_date ON messages(folder_id, date DESC);
CREATE INDEX IF NOT EXISTS msg_thread ON messages(thread_id);
CREATE INDEX IF NOT EXISTS msg_msgid ON messages(account_id, msgid);
CREATE INDEX IF NOT EXISTS msg_date ON messages(date DESC);
CREATE INDEX IF NOT EXISTS msg_from ON messages(from_addr);
CREATE TABLE IF NOT EXISTS msg_refs (account_id INTEGER NOT NULL, ref TEXT NOT NULL, message_id INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS msg_refs_ref ON msg_refs(account_id, ref);
CREATE INDEX IF NOT EXISTS msg_refs_msg ON msg_refs(message_id);
CREATE TRIGGER IF NOT EXISTS msg_refs_gone AFTER DELETE ON messages BEGIN DELETE FROM msg_refs WHERE message_id=old.id; END;
CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(subject, people, body, files, content='', contentless_delete=1, tokenize='unicode61 remove_diacritics 2');
CREATE TABLE IF NOT EXISTS ops (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, kind TEXT NOT NULL, data TEXT NOT NULL,
  created INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, identity INTEGER NOT NULL DEFAULT 0,
  raw BLOB NOT NULL, recipients TEXT NOT NULL, send_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'queued',
  error TEXT NOT NULL DEFAULT '', attempts INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, subject TEXT NOT NULL DEFAULT '',
  draft_id INTEGER NOT NULL DEFAULT 0, reply_to_msg INTEGER NOT NULL DEFAULT 0, reply_kind TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS drafts (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL, data TEXT NOT NULL, updated INTEGER NOT NULL,
  server_folder INTEGER NOT NULL DEFAULT 0, server_uid INTEGER NOT NULL DEFAULT 0, uploaded INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS contacts (id INTEGER PRIMARY KEY, data TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'local',
  href TEXT NOT NULL DEFAULT '', etag TEXT NOT NULL DEFAULT '', updated INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS contact_emails (contact_id INTEGER NOT NULL, email TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ce_email ON contact_emails(email);
CREATE TABLE IF NOT EXISTS recipients (email TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', count INTEGER NOT NULL DEFAULT 0, last INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS rules (id INTEGER PRIMARY KEY, sort INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS saved_searches (id INTEGER PRIMARY KEY, name TEXT NOT NULL, query TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tags (keyword TEXT PRIMARY KEY, label TEXT NOT NULL, color INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS remote_allowed (who TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS blocked (who TEXT PRIMARY KEY, created INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS junk_tokens (token TEXT PRIMARY KEY, spam INTEGER NOT NULL DEFAULT 0, ham INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS templates (id INTEGER PRIMARY KEY, name TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '', html INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS pgp_keys (fingerprint TEXT PRIMARY KEY, emails TEXT NOT NULL, info TEXT NOT NULL, public TEXT NOT NULL,
  secret BLOB, created INTEGER NOT NULL DEFAULT 0);
"#;

fn row_to_folder(r: &rusqlite::Row) -> rusqlite::Result<Folder> {
    Ok(Folder {
        id: r.get(0)?,
        account_id: r.get(1)?,
        path: r.get(2)?,
        delim: r.get(3)?,
        role: Role::parse(&r.get::<_, String>(4)?),
        uidvalidity: r.get(5)?,
        uidnext: r.get(6)?,
        highestmodseq: r.get(7)?,
        sync: r.get::<_, i64>(8)? != 0,
        noselect: r.get::<_, i64>(9)? != 0,
        last_sync: r.get(10)?,
        unread: r.get(11)?,
        total: r.get(12)?,
    })
}

const FOLDER_COLS: &str = "f.id, f.account_id, f.path, f.delim, f.role, f.uidvalidity, f.uidnext, f.highestmodseq, f.sync, f.noselect, f.last_sync,
  (SELECT count(*) FROM messages m WHERE m.folder_id=f.id AND m.flags&1=0 AND m.hidden=0 AND m.flags&8=0),
  (SELECT count(*) FROM messages m WHERE m.folder_id=f.id AND m.hidden=0 AND m.flags&8=0)";

const SUMMARY_COLS: &str = "m.id, m.account_id, m.folder_id, m.thread_id, m.uid, m.subject, m.from_name, m.from_addr, m.to_text, m.date, m.flags, m.keywords, m.has_attach, m.snippet, m.size, m.encrypted, m.snooze_until";

fn row_to_summary(r: &rusqlite::Row) -> rusqlite::Result<Summary> {
    let kw: String = r.get(11)?;
    Ok(Summary {
        id: r.get(0)?,
        account_id: r.get(1)?,
        folder_id: r.get(2)?,
        thread_id: r.get(3)?,
        uid: r.get(4)?,
        subject: r.get(5)?,
        from_name: r.get(6)?,
        from_addr: r.get(7)?,
        to_text: r.get(8)?,
        date: r.get(9)?,
        flags: r.get(10)?,
        keywords: kw.split_whitespace().map(|s| s.to_string()).collect(),
        has_attach: r.get::<_, i64>(12)? != 0,
        snippet: r.get(13)?,
        size: r.get(14)?,
        encrypted: r.get::<_, i64>(15)? != 0,
        snooze_until: r.get(16)?,
        count: 1,
        unread: 0,
    })
}

fn people_text(p: &Parsed) -> String {
    let mut s = String::new();
    for m in p.from.iter().chain(p.to.iter()).chain(p.cc.iter()).chain(p.bcc.iter()) {
        s.push_str(&m.name);
        s.push(' ');
        s.push_str(&m.email.replace(['@', '.'], " "));
        s.push(' ');
    }
    s
}

/// `after:` and `before:` mean days here, not in Greenwich.
fn local_midnight(utc_midnight: i64) -> i64 {
    utc_midnight - crate::sys::utc_offset_at(utc_midnight)
}

fn e(err: rusqlite::Error) -> String {
    format!("The mail database reported an error: {err}")
}

impl Store {
    /// Opens (or creates) the store in `dir`.
    pub fn open(dir: &Path) -> Result<Store, String> {
        std::fs::create_dir_all(dir.join("mail")).map_err(|err| format!("Could not create {}: {err}", dir.display()))?;
        let conn = Connection::open(dir.join("mail.db")).map_err(e)?;
        conn.busy_timeout(std::time::Duration::from_secs(10)).map_err(e)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-16000;",
        )
        .map_err(e)?;
        conn.execute_batch(SCHEMA).map_err(e)?;
        // Letters compared as the search index compares them (see search.rs).
        use rusqlite::functions::FunctionFlags;
        conn.create_scalar_function("fold", 1, FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC, |c| Ok(search::normalize(&c.get::<String>(0)?)))
            .map_err(e)?;
        conn.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('schema', '2')", []).map_err(e)?;
        let store = Store { conn, dir: dir.to_path_buf() };
        store.migrate()?;
        Ok(store)
    }

    /// Brings a database made by an older version up to date.
    fn migrate(&self) -> Result<(), String> {
        let version: i64 = self.get_meta("schema").and_then(|v| v.parse().ok()).unwrap_or(1);
        if version < 2 {
            // 1.0.1: the references of every message, for threading without
            // scanning the whole mailbox for each new message.
            self.conn.execute_batch("BEGIN").map_err(e)?;
            let rows: Vec<(i64, i64, String, String)> = {
                let mut st = self.conn.prepare("SELECT id, account_id, in_reply_to, refs FROM messages").map_err(e)?;
                let r = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map_err(e)?;
                r.flatten().collect()
            };
            for (id, account, irt, refs) in rows {
                self.add_refs(id, account, irt.split_whitespace().chain(refs.split_whitespace()))?;
            }
            self.conn.execute("UPDATE meta SET value='2' WHERE key='schema'", []).map_err(e)?;
            self.conn.execute_batch("COMMIT").map_err(e)?;
        }
        Ok(())
    }

    fn add_refs<'a>(&self, id: i64, account_id: i64, refs: impl Iterator<Item = &'a str>) -> Result<(), String> {
        let mut seen = std::collections::HashSet::new();
        for r in refs.map(str::trim).filter(|r| !r.is_empty()) {
            if seen.insert(r) {
                self.conn
                    .execute("INSERT INTO msg_refs(account_id, ref, message_id) VALUES(?1, ?2, ?3)", params![account_id, r, id])
                    .map_err(e)?;
            }
        }
        Ok(())
    }

    /// A store in memory with its files in a temporary folder (tests, demo).
    pub fn open_temp(tag: &str) -> Result<Store, String> {
        let dir = std::env::temp_dir().join(format!("mailforge-{tag}-{}-{}", std::process::id(), crate::util::random_hex(4)));
        Store::open(&dir)
    }

    // ------------------------------------------------------------------ meta / secrets

    pub fn get_meta(&self, key: &str) -> Option<String> {
        self.conn.query_row("SELECT value FROM meta WHERE key=?", [key], |r| r.get(0)).optional().ok().flatten()
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), String> {
        self.conn
            .execute("INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value=?2", params![key, value])
            .map(|_| ())
            .map_err(e)
    }

    /// Stores a secret encrypted for the current Windows user (DPAPI).
    pub fn set_secret(&self, key: &str, value: &str) -> Result<(), String> {
        let sealed = crate::sys::protect(value.as_bytes())?;
        self.conn
            .execute("INSERT INTO secrets(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value=?2", params![key, sealed])
            .map(|_| ())
            .map_err(e)
    }

    pub fn secret(&self, key: &str) -> Option<String> {
        let sealed: Vec<u8> = self.conn.query_row("SELECT value FROM secrets WHERE key=?", [key], |r| r.get(0)).optional().ok()??;
        crate::sys::unprotect(&sealed).ok().map(|v| String::from_utf8_lossy(&v).to_string())
    }

    pub fn delete_secret(&self, key: &str) {
        let _ = self.conn.execute("DELETE FROM secrets WHERE key=?", [key]);
    }

    // ------------------------------------------------------------------ accounts

    pub fn accounts(&self) -> Vec<Account> {
        let mut st = match self.conn.prepare("SELECT id, data FROM accounts ORDER BY sort, id") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)));
        let mut out = Vec::new();
        if let Ok(rows) = rows {
            for (id, data) in rows.flatten() {
                if let Ok(mut a) = serde_json::from_str::<Account>(&data) {
                    a.id = id;
                    out.push(a);
                }
            }
        }
        out
    }

    pub fn account(&self, id: i64) -> Option<Account> {
        self.accounts().into_iter().find(|a| a.id == id)
    }

    /// Saves an account; a new one (id 0) gets an id.
    pub fn save_account(&self, a: &mut Account) -> Result<(), String> {
        let data = serde_json::to_string(a).map_err(|err| err.to_string())?;
        if a.id == 0 {
            let sort: i64 = self.conn.query_row("SELECT coalesce(max(sort),0)+1 FROM accounts", [], |r| r.get(0)).map_err(e)?;
            self.conn.execute("INSERT INTO accounts(sort, data) VALUES(?1, ?2)", params![sort, data]).map_err(e)?;
            a.id = self.conn.last_insert_rowid();
            let data = serde_json::to_string(a).map_err(|err| err.to_string())?;
            self.conn.execute("UPDATE accounts SET data=?1 WHERE id=?2", params![data, a.id]).map_err(e)?;
        } else {
            self.conn.execute("UPDATE accounts SET data=?1 WHERE id=?2", params![data, a.id]).map_err(e)?;
        }
        Ok(())
    }

    /// Removes an account with its folders, messages and secrets. The
    /// message files are removed when no other account uses them.
    pub fn delete_account(&self, id: i64) -> Result<(), String> {
        let ids: Vec<i64> = self.ids("SELECT id FROM messages WHERE account_id=?", id)?;
        for m in ids {
            self.delete_message(m)?;
        }
        self.conn.execute("DELETE FROM folders WHERE account_id=?", [id]).map_err(e)?;
        self.conn.execute("DELETE FROM ops WHERE account_id=?", [id]).map_err(e)?;
        self.conn.execute("DELETE FROM outbox WHERE account_id=?", [id]).map_err(e)?;
        self.conn.execute("DELETE FROM drafts WHERE account_id=?", [id]).map_err(e)?;
        self.conn.execute("DELETE FROM secrets WHERE key LIKE ?", [format!("account:{id}:%")]).map_err(e)?;
        self.conn.execute("DELETE FROM accounts WHERE id=?", [id]).map_err(e)?;
        Ok(())
    }

    fn ids(&self, sql: &str, arg: i64) -> Result<Vec<i64>, String> {
        let mut st = self.conn.prepare(sql).map_err(e)?;
        let rows = st.query_map([arg], |r| r.get(0)).map_err(e)?;
        Ok(rows.flatten().collect())
    }

    // ------------------------------------------------------------------ folders

    pub fn folders(&self, account_id: i64) -> Vec<Folder> {
        let sql = format!("SELECT {FOLDER_COLS} FROM folders f WHERE f.account_id=? ORDER BY f.path");
        let mut v: Vec<Folder> = match self.conn.prepare(&sql) {
            Ok(mut st) => st.query_map([account_id], row_to_folder).map(|r| r.flatten().collect()).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        sort_folders(&mut v);
        v
    }

    pub fn folder(&self, id: i64) -> Option<Folder> {
        let sql = format!("SELECT {FOLDER_COLS} FROM folders f WHERE f.id=?");
        self.conn.query_row(&sql, [id], row_to_folder).optional().ok().flatten()
    }

    pub fn folder_by_role(&self, account_id: i64, role: Role) -> Option<Folder> {
        // Without counting the messages of every other folder.
        let paths = self.folder_names(account_id, |r, _| r == role);
        paths.first().and_then(|id| self.folder(*id))
    }

    pub fn folder_by_path(&self, account_id: i64, path: &str) -> Option<Folder> {
        let found = self.folder_names(account_id, |r, p| p == path || (r == Role::Inbox && path.eq_ignore_ascii_case("INBOX")));
        found.first().and_then(|id| self.folder(*id))
    }

    /// Ids of an account's folders whose role and path pass `want`, by path.
    fn folder_names(&self, account_id: i64, want: impl Fn(Role, &str) -> bool) -> Vec<i64> {
        let Ok(mut st) = self.conn.prepare_cached("SELECT id, role, path FROM folders WHERE account_id=? ORDER BY path") else { return Vec::new() };
        st.query_map([account_id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))
            .map(|rows| rows.flatten().filter(|(_, role, path)| want(Role::parse(role), path)).map(|x| x.0).collect())
            .unwrap_or_default()
    }

    /// Adds a folder or updates its name details; returns its id.
    pub fn upsert_folder(&self, account_id: i64, path: &str, delim: &str, role: Role, noselect: bool) -> Result<i64, String> {
        if let Some(f) = self.folder_by_path(account_id, path) {
            self.conn
                .execute(
                    "UPDATE folders SET delim=?1, role=CASE WHEN ?2='' THEN role ELSE ?2 END, noselect=?3 WHERE id=?4",
                    params![delim, role.as_str(), noselect as i64, f.id],
                )
                .map_err(e)?;
            return Ok(f.id);
        }
        self.conn
            .execute(
                "INSERT INTO folders(account_id, path, delim, role, noselect) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![account_id, path, delim, role.as_str(), noselect as i64],
            )
            .map_err(e)?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn set_folder_role(&self, id: i64, role: Role) -> Result<(), String> {
        self.conn.execute("UPDATE folders SET role=?1 WHERE id=?2", params![role.as_str(), id]).map(|_| ()).map_err(e)
    }

    pub fn set_folder_sync(&self, id: i64, on: bool) -> Result<(), String> {
        self.conn.execute("UPDATE folders SET sync=?1 WHERE id=?2", params![on as i64, id]).map(|_| ()).map_err(e)
    }

    pub fn rename_folder(&self, id: i64, new_path: &str) -> Result<(), String> {
        self.conn.execute("UPDATE folders SET path=?1 WHERE id=?2", params![new_path, id]).map(|_| ()).map_err(e)
    }

    pub fn update_folder_state(&self, id: i64, uidvalidity: i64, uidnext: i64, highestmodseq: i64) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE folders SET uidvalidity=?1, uidnext=?2, highestmodseq=?3, last_sync=?4 WHERE id=?5",
                params![uidvalidity, uidnext, highestmodseq, crate::util::now(), id],
            )
            .map(|_| ())
            .map_err(e)
    }

    /// Deletes a folder and the messages in it.
    pub fn delete_folder(&self, id: i64) -> Result<(), String> {
        for m in self.ids("SELECT id FROM messages WHERE folder_id=?", id)? {
            self.delete_message(m)?;
        }
        self.conn.execute("DELETE FROM folders WHERE id=?", [id]).map(|_| ()).map_err(e)
    }

    /// Forgets every message of a folder (UIDVALIDITY changed: the server renumbered it).
    pub fn reset_folder(&self, id: i64) -> Result<(), String> {
        for m in self.ids("SELECT id FROM messages WHERE folder_id=?", id)? {
            self.delete_message(m)?;
        }
        self.conn
            .execute("UPDATE folders SET uidnext=0, highestmodseq=0 WHERE id=?", [id])
            .map(|_| ())
            .map_err(e)
    }

    // ------------------------------------------------------------------ blobs

    fn blob_path(&self, rel: &str) -> PathBuf {
        self.dir.join("mail").join(rel)
    }

    /// Saves raw message bytes as an immutable file named by its SHA-256.
    pub fn write_blob(&self, raw: &[u8]) -> Result<String, String> {
        use sha2::{Digest, Sha256};
        let hash = crate::util::hex(&Sha256::digest(raw));
        let rel = format!("{}/{}.eml", &hash[..2], &hash[2..]);
        let path = self.blob_path(&rel);
        // A file of another size was cut short by a crash or a full disk.
        if !std::fs::metadata(&path).is_ok_and(|m| m.len() == raw.len() as u64) {
            crate::sys::write_atomic_fast(&path, raw).map_err(|err| format!("Could not save the message file: {err}"))?;
        }
        Ok(rel)
    }

    /// Makes sure a message file is really on the disk.
    pub fn sync_blob(&self, rel: &str) -> std::io::Result<()> {
        std::fs::OpenOptions::new().write(true).open(self.blob_path(rel))?.sync_all()
    }

    pub fn read_blob(&self, rel: &str) -> Option<Vec<u8>> {
        std::fs::read(self.blob_path(rel)).ok()
    }

    pub fn blob_file(&self, rel: &str) -> PathBuf {
        self.blob_path(rel)
    }

    fn release_blob(&self, rel: &str) {
        let used: i64 = self.conn.query_row("SELECT count(*) FROM messages WHERE blob=?", [rel], |r| r.get(0)).unwrap_or(1);
        if used == 0 {
            let _ = std::fs::remove_file(self.blob_path(rel));
        }
    }

    /// Messages of a folder whose body is stored here.
    pub fn ids_with_body(&self, folder_id: i64) -> Vec<i64> {
        self.ids("SELECT id FROM messages WHERE folder_id=? AND blob IS NOT NULL", folder_id).unwrap_or_default()
    }

    /// The .eml file of a downloaded message.
    pub fn raw_path(&self, id: i64) -> Option<PathBuf> {
        let blob: Option<String> = self.conn.query_row("SELECT blob FROM messages WHERE id=?", [id], |r| r.get(0)).optional().ok()??;
        Some(self.blob_path(&blob?))
    }

    /// The raw message, if downloaded.
    pub fn raw(&self, id: i64) -> Option<Vec<u8>> {
        let blob: Option<String> = self.conn.query_row("SELECT blob FROM messages WHERE id=?", [id], |r| r.get(0)).optional().ok()??;
        self.read_blob(&blob?)
    }

    // ------------------------------------------------------------------ messages

    /// Adds a message (or updates flags if this folder/UID is already known).
    /// Returns the message id and whether it is new.
    pub fn insert_message(&self, m: &NewMessage) -> Result<(i64, bool), String> {
        if let Some(id) = self.message_by_uid(m.folder_id, m.uid) {
            self.set_flags(id, m.flags, m.keywords)?;
            if m.full && self.conn.query_row("SELECT blob IS NULL FROM messages WHERE id=?", [id], |r| r.get::<_, bool>(0)).unwrap_or(false) {
                self.attach_body(id, m.raw)?;
            }
            return Ok((id, false));
        }
        let parsed = crate::mime::parse(m.raw).unwrap_or_default();
        let blob = if m.full { Some(self.write_blob(m.raw)?) } else { None };
        let from = parsed.from.clone().unwrap_or_default();
        let to_text = parsed.to.iter().map(|x| x.display().to_string()).collect::<Vec<_>>().join(", ");
        let cc_text = parsed.cc.iter().map(|x| x.display().to_string()).collect::<Vec<_>>().join(", ");
        let date = if parsed.date > 0 { parsed.date } else { m.internal_date };
        let unsub = {
            let u = &parsed.unsubscribe;
            if u.is_some() {
                format!("{}|{}|{}", u.mailto.clone().unwrap_or_default(), u.https.clone().unwrap_or_default(), u.one_click as u8)
            } else {
                String::new()
            }
        };
        let mut flags = m.flags;
        if parsed.spam_flag && flags & NOTJUNK == 0 {
            flags |= JUNK;
        }
        let has_attach = !parsed.listed_attachments().is_empty();
        self.conn
            .execute(
                "INSERT INTO messages(account_id, folder_id, uid, msgid, subject, from_name, from_addr, to_text, cc_text, date, internal_date,
                 size, flags, keywords, has_attach, snippet, blob, in_reply_to, refs, list_unsub, auth, modseq, encrypted)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)",
                params![
                    m.account_id,
                    m.folder_id,
                    m.uid,
                    parsed.message_id,
                    parsed.subject,
                    from.name,
                    from.email.to_lowercase(),
                    to_text,
                    cc_text,
                    date,
                    m.internal_date,
                    if m.size > 0 { m.size } else { m.raw.len() as i64 },
                    flags,
                    m.keywords.join(" "),
                    has_attach as i64,
                    if m.full { parsed.snippet.clone() } else { String::new() },
                    blob,
                    parsed.in_reply_to.join(" "),
                    parsed.references.join(" "),
                    unsub,
                    parsed.auth_unverified.encode(),
                    m.modseq,
                    parsed.encrypted as i64,
                ],
            )
            .map_err(e)?;
        let id = self.conn.last_insert_rowid();
        self.add_refs(id, m.account_id, parsed.in_reply_to.iter().chain(parsed.references.iter()).map(String::as_str))?;
        self.assign_thread(id, m.account_id, &parsed)?;
        self.index(id, &parsed, m.full)?;
        Ok((id, true))
    }

    /// Adds the full body to a message that so far had only its headers.
    pub fn attach_body(&self, id: i64, raw: &[u8]) -> Result<(), String> {
        let parsed = crate::mime::parse(raw).unwrap_or_default();
        let blob = self.write_blob(raw)?;
        let has_attach = !parsed.listed_attachments().is_empty();
        self.conn
            .execute(
                "UPDATE messages SET blob=?1, snippet=?2, has_attach=?3, encrypted=?4, size=max(size, ?5) WHERE id=?6",
                params![blob, parsed.snippet, has_attach as i64, parsed.encrypted as i64, raw.len() as i64, id],
            )
            .map_err(e)?;
        self.unindex(id);
        self.index(id, &parsed, true)
    }

    fn index(&self, id: i64, p: &Parsed, full: bool) -> Result<(), String> {
        let body = if full && !p.encrypted {
            let text = p.text.clone().unwrap_or_else(|| p.html.as_deref().map(crate::html::to_text).unwrap_or_default());
            crate::util::ellipsize(&text, 200_000)
        } else {
            String::new()
        };
        let files: Vec<String> = p.attachments.iter().map(|a| a.name.replace('.', " ")).collect();
        self.conn
            .execute(
                "INSERT INTO fts(rowid, subject, people, body, files) VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    id,
                    search::index_text(&p.subject),
                    search::normalize(&people_text(p)),
                    search::index_text(&body),
                    search::normalize(&files.join(" "))
                ],
            )
            .map(|_| ())
            .map_err(e)
    }

    fn unindex(&self, id: i64) {
        let _ = self.conn.execute("DELETE FROM fts WHERE rowid=?", [id]);
    }

    /// Joins the message to a conversation using Message-ID, In-Reply-To and
    /// References, across all folders of the account.
    fn assign_thread(&self, id: i64, account_id: i64, p: &Parsed) -> Result<(), String> {
        let mut related: Vec<String> = p.references.clone();
        related.extend(p.in_reply_to.iter().cloned());
        let mut thread: Option<i64> = None;
        for mid in related.iter().rev().filter(|m| !m.is_empty()) {
            if let Ok(Some(t)) = self
                .conn
                .query_row("SELECT thread_id FROM messages WHERE account_id=?1 AND msgid=?2 AND thread_id>0 LIMIT 1", params![account_id, mid], |r| r.get::<_, i64>(0))
                .optional()
            {
                thread = Some(t);
                break;
            }
        }
        // The same message in another folder (a copy in Sent and Inbox…).
        if thread.is_none() && !p.message_id.is_empty() {
            thread = self
                .conn
                .query_row("SELECT thread_id FROM messages WHERE account_id=?1 AND msgid=?2 AND id<>?3 AND thread_id>0 LIMIT 1", params![account_id, p.message_id, id], |r| r.get(0))
                .optional()
                .ok()
                .flatten();
        }
        let thread = thread.unwrap_or(id);
        self.conn.execute("UPDATE messages SET thread_id=?1 WHERE id=?2", params![thread, id]).map_err(e)?;
        // Replies that arrived before this message: bring their threads in.
        if !p.message_id.is_empty() {
            let others: Vec<i64> = {
                let mut st = self
                    .conn
                    .prepare(
                        "SELECT DISTINCT m.thread_id FROM msg_refs r JOIN messages m ON m.id=r.message_id
                         WHERE r.account_id=?1 AND r.ref=?3 AND m.thread_id<>?2",
                    )
                    .map_err(e)?;
                let rows = st.query_map(params![account_id, thread, p.message_id], |r| r.get(0)).map_err(e)?;
                rows.flatten().collect()
            };
            for t in others {
                self.conn.execute("UPDATE messages SET thread_id=?1 WHERE thread_id=?2 AND account_id=?3", params![thread, t, account_id]).map_err(e)?;
            }
        }
        Ok(())
    }

    pub fn message_by_uid(&self, folder_id: i64, uid: i64) -> Option<i64> {
        self.conn.query_row("SELECT id FROM messages WHERE folder_id=?1 AND uid=?2", params![folder_id, uid], |r| r.get(0)).optional().ok().flatten()
    }

    pub fn message(&self, id: i64) -> Option<MessageRow> {
        let sql = format!("SELECT {SUMMARY_COLS}, m.msgid, m.in_reply_to, m.refs, m.blob, m.auth, m.list_unsub, m.cc_text FROM messages m WHERE m.id=?");
        self.conn
            .query_row(&sql, [id], |r| {
                Ok(MessageRow {
                    summary: row_to_summary(r)?,
                    message_id: r.get(17)?,
                    in_reply_to: r.get(18)?,
                    references: r.get(19)?,
                    blob: r.get(20)?,
                    auth: r.get(21)?,
                    list_unsubscribe: r.get(22)?,
                    cc_text: r.get(23)?,
                })
            })
            .optional()
            .ok()
            .flatten()
    }

    pub fn summary(&self, id: i64) -> Option<Summary> {
        self.message(id).map(|m| m.summary)
    }

    /// UID -> (message id, flags) for a folder.
    pub fn uid_map(&self, folder_id: i64) -> Vec<(i64, i64, i64)> {
        let mut st = match self.conn.prepare("SELECT uid, id, flags FROM messages WHERE folder_id=? ORDER BY uid") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        st.query_map([folder_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map(|r| r.flatten().collect()).unwrap_or_default()
    }

    pub fn max_uid(&self, folder_id: i64) -> i64 {
        self.conn.query_row("SELECT coalesce(max(uid),0) FROM messages WHERE folder_id=? AND uid>0", [folder_id], |r| r.get(0)).unwrap_or(0)
    }

    pub fn set_flags(&self, id: i64, flags: i64, keywords: &[String]) -> Result<(), String> {
        self.conn
            .execute("UPDATE messages SET flags=?1, keywords=?2 WHERE id=?3", params![flags, keywords.join(" "), id])
            .map(|_| ())
            .map_err(e)
    }

    /// Sets or clears flag bits, returning the new value.
    pub fn change_flags(&self, id: i64, add: i64, remove: i64) -> Result<i64, String> {
        self.conn
            .execute("UPDATE messages SET flags=(flags|?1)&~?2 WHERE id=?3", params![add, remove, id])
            .map_err(e)?;
        self.conn.query_row("SELECT flags FROM messages WHERE id=?", [id], |r| r.get(0)).map_err(e)
    }

    pub fn set_keyword(&self, id: i64, keyword: &str, on: bool) -> Result<Vec<String>, String> {
        let mut kws = self.summary(id).map(|s| s.keywords).unwrap_or_default();
        kws.retain(|k| !k.eq_ignore_ascii_case(keyword));
        if on {
            kws.push(keyword.to_string());
        }
        self.conn.execute("UPDATE messages SET keywords=?1 WHERE id=?2", params![kws.join(" "), id]).map_err(e)?;
        Ok(kws)
    }

    /// Records that a message now lives in another folder (after MOVE).
    pub fn relocate(&self, id: i64, folder_id: i64, uid: i64) -> Result<(), String> {
        // A stale row with the same UID would violate the unique key.
        if let Some(other) = self.message_by_uid(folder_id, uid) {
            if other != id {
                self.delete_message(other)?;
            }
        }
        self.conn
            .execute("UPDATE messages SET folder_id=?1, uid=?2, hidden=0 WHERE id=?3", params![folder_id, uid, id])
            .map(|_| ())
            .map_err(e)
    }

    /// Hides a message locally until the server confirms a move or delete.
    pub fn set_hidden(&self, id: i64, hidden: bool) -> Result<(), String> {
        self.conn.execute("UPDATE messages SET hidden=?1 WHERE id=?2", params![hidden as i64, id]).map(|_| ()).map_err(e)
    }

    pub fn set_snooze(&self, id: i64, until: i64) -> Result<(), String> {
        self.conn.execute("UPDATE messages SET snooze_until=?1 WHERE id=?2", params![until, id]).map(|_| ()).map_err(e)
    }

    /// Messages whose snooze time has passed; their snooze is cleared.
    pub fn wake_snoozed(&self, now: i64) -> Vec<i64> {
        let ids: Vec<i64> = self.ids("SELECT id FROM messages WHERE snooze_until>0 AND snooze_until<=?", now).unwrap_or_default();
        for id in &ids {
            let _ = self.conn.execute("UPDATE messages SET snooze_until=0, flags=flags&~1 WHERE id=?", [id]);
        }
        ids
    }

    pub fn delete_message(&self, id: i64) -> Result<(), String> {
        let blob: Option<String> = self.conn.query_row("SELECT blob FROM messages WHERE id=?", [id], |r| r.get(0)).optional().map_err(e)?.flatten();
        self.unindex(id);
        self.conn.execute("DELETE FROM messages WHERE id=?", [id]).map_err(e)?;
        if let Some(b) = blob {
            self.release_blob(&b);
        }
        Ok(())
    }

    /// Messages of a folder that need their body downloaded.
    pub fn missing_bodies(&self, folder_id: i64, max_size: i64, limit: i64) -> Vec<(i64, i64)> {
        let mut st = match self.conn.prepare("SELECT id, uid FROM messages WHERE folder_id=?1 AND blob IS NULL AND size<=?2 AND uid>0 ORDER BY date DESC LIMIT ?3") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        st.query_map(params![folder_id, max_size, limit], |r| Ok((r.get(0)?, r.get(1)?))).map(|r| r.flatten().collect()).unwrap_or_default()
    }

    // ------------------------------------------------------------------ listing

    fn view_where(&self, view: &View, quick: QuickFilter, args: &mut Vec<rusqlite::types::Value>) -> String {
        use rusqlite::types::Value;
        let mut w = vec!["m.hidden=0".to_string(), "m.flags&8=0".to_string()];
        let now = crate::util::now();
        let hidden_roles = "(SELECT id FROM folders WHERE role IN ('trash','junk'))";
        match view {
            View::Folder(id) => {
                w.push("m.folder_id=?".into());
                args.push(Value::Integer(*id));
                w.push(format!("m.snooze_until<={now}"));
            }
            View::Unified(role) => {
                w.push("m.folder_id IN (SELECT id FROM folders WHERE role=?)".into());
                args.push(Value::Text(role.as_str().into()));
                w.push(format!("m.snooze_until<={now}"));
            }
            View::Unread => {
                w.push("m.flags&1=0".into());
                w.push(format!("m.folder_id NOT IN {hidden_roles}"));
                w.push("m.folder_id NOT IN (SELECT id FROM folders WHERE role IN ('sent','drafts'))".into());
            }
            View::Starred => {
                w.push("m.flags&4<>0".into());
                w.push(format!("m.folder_id NOT IN {hidden_roles}"));
            }
            View::Attachments => {
                w.push("m.has_attach=1".into());
                w.push(format!("m.folder_id NOT IN {hidden_roles}"));
            }
            View::FromContacts => {
                w.push("m.from_addr IN (SELECT email FROM contact_emails)".into());
                w.push(format!("m.folder_id NOT IN {hidden_roles}"));
            }
            View::Snoozed => w.push(format!("m.snooze_until>{now}")),
            View::Tag(k) => {
                w.push("(' ' || m.keywords || ' ') LIKE ?".into());
                args.push(Value::Text(format!("% {k} %")));
            }
            View::Search(text) => {
                let q = search::parse(text);
                w.push(format!("m.folder_id NOT IN {hidden_roles}"));
                self.query_where(&q, &mut w, args);
            }
        }
        if quick.unread {
            w.push("m.flags&1=0".into());
        }
        if quick.starred {
            w.push("m.flags&4<>0".into());
        }
        if quick.attachments {
            w.push("m.has_attach=1".into());
        }
        if quick.contacts {
            w.push("m.from_addr IN (SELECT email FROM contact_emails)".into());
        }
        w.join(" AND ")
    }

    fn query_where(&self, q: &Query, w: &mut Vec<String>, args: &mut Vec<rusqlite::types::Value>) {
        use rusqlite::types::Value;
        let mut fts = Vec::new();
        if let Some(x) = search::fts_expr(&q.terms, None) {
            fts.push(x);
        }
        if let Some(x) = search::fts_expr(&q.subject, Some("subject")) {
            fts.push(x);
        }
        if let Some(x) = search::fts_expr(&q.filename, Some("files")) {
            fts.push(x);
        }
        for (list, col) in [(&q.from, "m.from_name || ' ' || m.from_addr"), (&q.to, "m.to_text || ' ' || m.cc_text")] {
            for v in list {
                if v.is_ascii() {
                    w.push(format!("{col} LIKE ?"));
                    args.push(Value::Text(format!("%{}%", v.replace('%', ""))));
                } else {
                    // LIKE only ignores the case of A to Z, and knows nothing
                    // of the different forms of Arabic and Kurdish letters.
                    w.push(format!("instr(fold({col}), ?) > 0"));
                    args.push(Value::Text(search::normalize(v)));
                }
            }
        }
        if !fts.is_empty() {
            w.push("m.id IN (SELECT rowid FROM fts WHERE fts MATCH ?)".into());
            args.push(Value::Text(fts.join(" AND ")));
        }
        for x in &q.exclude {
            if let Some(expr) = search::fts_expr(std::slice::from_ref(x), None) {
                w.push("m.id NOT IN (SELECT rowid FROM fts WHERE fts MATCH ?)".into());
                args.push(Value::Text(expr));
            }
        }
        if q.has_attachment {
            w.push("m.has_attach=1".into());
        }
        if q.unread {
            w.push("m.flags&1=0".into());
        }
        if q.starred {
            w.push("m.flags&4<>0".into());
        }
        for t in &q.tag {
            w.push("(' ' || lower(m.keywords) || ' ') LIKE ?".into());
            args.push(Value::Text(format!("% {} %", t.to_lowercase())));
        }
        if let Some(a) = q.after {
            w.push("m.date>=?".into());
            args.push(Value::Integer(local_midnight(a)));
        }
        if let Some(b) = q.before {
            w.push("m.date<?".into());
            args.push(Value::Integer(local_midnight(b)));
        }
    }

    /// The message list for a view, newest first. With `threads`, one row per
    /// conversation (its newest message), with counts.
    pub fn list(&self, view: &View, quick: QuickFilter, threads: bool, limit: usize) -> Vec<Summary> {
        let mut args = Vec::new();
        let w = self.view_where(view, quick, &mut args);
        let sql = if threads {
            format!(
                // (`newest` comes from the row with the highest date: SQLite
                // defines that for a query with one max().)
                // The newest `limit` conversations first, then one row each.
                // (Joining every message against every conversation made this
                // take minutes on a 100 000-message mailbox.)
                "SELECT {SUMMARY_COLS}, t.n, t.u FROM (
                   SELECT m.thread_id AS tid, max(m.date) AS d, count(*) AS n, sum(m.flags&1=0) AS u, m.id AS newest FROM messages m WHERE {w}
                   GROUP BY m.thread_id ORDER BY d DESC LIMIT {limit}
                 ) t CROSS JOIN messages m ON m.id = t.newest
                 ORDER BY t.d DESC"
            )
        } else {
            format!("SELECT {SUMMARY_COLS}, 1, (m.flags&1=0) FROM messages m WHERE {w} ORDER BY m.date DESC, m.id DESC LIMIT {limit}")
        };
        let mut st = match self.conn.prepare(&sql) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("list query failed: {err}");
                return Vec::new();
            }
        };
        let rows = st.query_map(rusqlite::params_from_iter(args.iter()), |r| {
            let mut s = row_to_summary(r)?;
            s.count = r.get(17)?;
            s.unread = r.get::<_, Option<i64>>(18)?.unwrap_or(0);
            Ok(s)
        });
        match rows {
            Ok(r) => r.flatten().collect(),
            Err(err) => {
                eprintln!("list query failed: {err}");
                Vec::new()
            }
        }
    }

    /// The messages of a conversation in those folders where `view` shows
    /// some of it: what an action on the conversation's row applies to.
    pub fn thread_in_view(&self, view: &View, thread_id: i64) -> Vec<i64> {
        let mut args = Vec::new();
        let w = self.view_where(view, QuickFilter::default(), &mut args);
        let sql = format!(
            "SELECT x.id FROM messages x WHERE x.thread_id={thread_id} AND x.hidden=0 AND x.flags&8=0
             AND x.folder_id IN (SELECT m.folder_id FROM messages m WHERE m.thread_id={thread_id} AND {w})"
        );
        let Ok(mut st) = self.conn.prepare(&sql) else { return Vec::new() };
        st.query_map(rusqlite::params_from_iter(args.iter()), |r| r.get(0)).map(|r| r.flatten().collect()).unwrap_or_default()
    }

    /// Every message of a conversation, oldest first, across folders (but
    /// not Trash/Junk unless the conversation lives there).
    pub fn thread(&self, thread_id: i64) -> Vec<Summary> {
        let sql = format!(
            "SELECT {SUMMARY_COLS} FROM messages m WHERE m.thread_id=? AND m.hidden=0 AND m.flags&8=0 ORDER BY m.date, m.id"
        );
        let mut st = match self.conn.prepare(&sql) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        let all: Vec<Summary> = st.query_map([thread_id], row_to_summary).map(|r| r.flatten().collect()).unwrap_or_default();
        let bad: Vec<i64> = self
            .conn
            .prepare("SELECT id FROM folders WHERE role IN ('trash','junk')")
            .and_then(|mut s| s.query_map([], |r| r.get(0)).map(|r| r.flatten().collect()))
            .unwrap_or_default();
        let good: Vec<Summary> = all.iter().filter(|s| !bad.contains(&s.folder_id)).cloned().collect();
        // Copies of one message in two folders (Sent + Inbox) show once.
        let pick = if good.is_empty() { all } else { good };
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for s in pick {
            let mid: String = self.conn.query_row("SELECT msgid FROM messages WHERE id=?", [s.id], |r| r.get(0)).unwrap_or_default();
            if !mid.is_empty() && !seen.insert(mid) {
                continue;
            }
            out.push(s);
        }
        out
    }

    pub fn count(&self, view: &View) -> (i64, i64) {
        let mut args = Vec::new();
        let w = self.view_where(view, QuickFilter::default(), &mut args);
        self.conn
            .query_row(&format!("SELECT count(*), coalesce(sum(m.flags&1=0),0) FROM messages m WHERE {w}"), rusqlite::params_from_iter(args.iter()), |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap_or((0, 0))
    }

    /// Message ids in a folder, for running rules.
    pub fn folder_message_ids(&self, folder_id: i64) -> Vec<i64> {
        self.ids("SELECT id FROM messages WHERE folder_id=? AND hidden=0 ORDER BY date DESC", folder_id).unwrap_or_default()
    }

    // ------------------------------------------------------------------ operations queue

    /// Queues an operation for the server; returns its id.
    pub fn push_op(&self, account_id: i64, kind: &str, data: &serde_json::Value) -> Result<i64, String> {
        self.conn
            .execute("INSERT INTO ops(account_id, kind, data, created) VALUES(?1, ?2, ?3, ?4)", params![account_id, kind, data.to_string(), crate::util::now()])
            .map_err(e)?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn ops(&self, account_id: i64) -> Vec<(i64, String, serde_json::Value, i64)> {
        let mut st = match self.conn.prepare("SELECT id, kind, data, attempts FROM ops WHERE account_id=? ORDER BY id") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        st.query_map([account_id], |r| {
            let data: String = r.get(2)?;
            Ok((r.get(0)?, r.get(1)?, serde_json::from_str(&data).unwrap_or(serde_json::Value::Null), r.get(3)?))
        })
        .map(|r| r.flatten().collect())
        .unwrap_or_default()
    }

    pub fn op_done(&self, id: i64) {
        let _ = self.conn.execute("DELETE FROM ops WHERE id=?", [id]);
    }

    pub fn op_failed(&self, id: i64, error: &str) {
        let _ = self.conn.execute("UPDATE ops SET attempts=attempts+1, error=?1 WHERE id=?2", params![error, id]);
    }

    pub fn pending_ops(&self) -> i64 {
        self.conn.query_row("SELECT count(*) FROM ops", [], |r| r.get(0)).unwrap_or(0)
    }

    // ------------------------------------------------------------------ recipients, contacts, lists

    /// Remembers people mail was sent to, for address completion.
    pub fn note_recipient(&self, email: &str, name: &str) {
        let email = email.trim().to_lowercase();
        if email.is_empty() {
            return;
        }
        let _ = self.conn.execute(
            "INSERT INTO recipients(email, name, count, last) VALUES(?1, ?2, 1, ?3)
             ON CONFLICT(email) DO UPDATE SET count=count+1, last=?3, name=CASE WHEN ?2<>'' THEN ?2 ELSE name END",
            params![email, name.trim(), crate::util::now()],
        );
    }

    /// Address suggestions for what has been typed: contacts first, then
    /// people written to, then senders.
    pub fn suggest(&self, prefix: &str, limit: usize) -> Vec<(String, String)> {
        let p = prefix.trim().to_lowercase();
        if p.is_empty() {
            return Vec::new();
        }
        let like = format!("%{}%", p.replace('%', ""));
        let mut out: Vec<(String, String)> = Vec::new();
        let push = |name: String, email: String, out: &mut Vec<(String, String)>| {
            if !out.iter().any(|(_, e)| e.eq_ignore_ascii_case(&email)) && out.len() < limit {
                out.push((name, email));
            }
        };
        if let Ok(mut st) = self.conn.prepare("SELECT c.data, ce.email FROM contact_emails ce JOIN contacts c ON c.id=ce.contact_id WHERE lower(ce.email) LIKE ?1 OR lower(c.data) LIKE ?1 LIMIT 20") {
            if let Ok(rows) = st.query_map([&like], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                for (data, email) in rows.flatten() {
                    let name = serde_json::from_str::<serde_json::Value>(&data).ok().and_then(|v| v["full_name"].as_str().map(|s| s.to_string())).unwrap_or_default();
                    push(name, email, &mut out);
                }
            }
        }
        if let Ok(mut st) = self.conn.prepare("SELECT name, email FROM recipients WHERE lower(email) LIKE ?1 OR lower(name) LIKE ?1 ORDER BY count DESC, last DESC LIMIT 20") {
            if let Ok(rows) = st.query_map([&like], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                for (n, em) in rows.flatten() {
                    push(n, em, &mut out);
                }
            }
        }
        if let Ok(mut st) = self.conn.prepare("SELECT from_name, from_addr, count(*) c FROM messages WHERE from_addr<>'' AND (lower(from_addr) LIKE ?1 OR lower(from_name) LIKE ?1) GROUP BY from_addr ORDER BY c DESC LIMIT 20") {
            if let Ok(rows) = st.query_map([&like], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                for (n, em) in rows.flatten() {
                    push(n, em, &mut out);
                }
            }
        }
        out
    }

    pub fn is_remote_allowed(&self, email: &str) -> bool {
        let email = email.to_lowercase();
        let domain = crate::util::domain_of(&email);
        self.conn
            .query_row("SELECT count(*) FROM remote_allowed WHERE who=?1 OR who=?2", params![email, format!("@{domain}")], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            > 0
    }

    /// Allows remote images for an address, or for a whole domain ("@example.test").
    pub fn allow_remote(&self, who: &str, on: bool) {
        let who = who.trim().to_lowercase();
        let _ = if on {
            self.conn.execute("INSERT OR IGNORE INTO remote_allowed(who) VALUES(?)", [who])
        } else {
            self.conn.execute("DELETE FROM remote_allowed WHERE who=?", [who])
        };
    }

    pub fn remote_allowed_list(&self) -> Vec<String> {
        self.strings("SELECT who FROM remote_allowed ORDER BY who")
    }

    pub fn is_blocked(&self, email: &str) -> bool {
        let email = email.to_lowercase();
        let domain = crate::util::domain_of(&email);
        self.conn
            .query_row("SELECT count(*) FROM blocked WHERE who=?1 OR who=?2", params![email, format!("@{domain}")], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            > 0
    }

    pub fn block(&self, who: &str, on: bool) {
        let who = who.trim().to_lowercase();
        let _ = if on {
            self.conn.execute("INSERT OR IGNORE INTO blocked(who, created) VALUES(?1, ?2)", params![who, crate::util::now()])
        } else {
            self.conn.execute("DELETE FROM blocked WHERE who=?", [who])
        };
    }

    pub fn blocked_list(&self) -> Vec<String> {
        self.strings("SELECT who FROM blocked ORDER BY who")
    }

    pub fn strings(&self, sql: &str) -> Vec<String> {
        match self.conn.prepare(sql) {
            Ok(mut st) => st.query_map([], |r| r.get(0)).map(|r| r.flatten().collect()).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    // ------------------------------------------------------------------ tags, saved searches, templates

    pub fn tags(&self) -> Vec<(String, String, u32)> {
        match self.conn.prepare("SELECT keyword, label, color FROM tags ORDER BY label") {
            Ok(mut st) => st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u32))).map(|r| r.flatten().collect()).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    pub fn save_tag(&self, keyword: &str, label: &str, color: u32) -> Result<(), String> {
        self.conn
            .execute("INSERT INTO tags(keyword, label, color) VALUES(?1, ?2, ?3) ON CONFLICT(keyword) DO UPDATE SET label=?2, color=?3", params![keyword, label, color as i64])
            .map(|_| ())
            .map_err(e)
    }

    pub fn delete_tag(&self, keyword: &str) {
        let _ = self.conn.execute("DELETE FROM tags WHERE keyword=?", [keyword]);
    }

    pub fn saved_searches(&self) -> Vec<(i64, String, String)> {
        match self.conn.prepare("SELECT id, name, query FROM saved_searches ORDER BY name") {
            Ok(mut st) => st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map(|r| r.flatten().collect()).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    pub fn save_search(&self, name: &str, query: &str) -> Result<i64, String> {
        self.conn.execute("INSERT INTO saved_searches(name, query) VALUES(?1, ?2)", params![name, query]).map_err(e)?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn delete_saved_search(&self, id: i64) {
        let _ = self.conn.execute("DELETE FROM saved_searches WHERE id=?", [id]);
    }

    pub fn templates(&self) -> Vec<(i64, String, String, String)> {
        match self.conn.prepare("SELECT id, name, subject, body FROM templates ORDER BY name") {
            Ok(mut st) => st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map(|r| r.flatten().collect()).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    pub fn save_template(&self, id: i64, name: &str, subject: &str, body: &str) -> Result<i64, String> {
        if id == 0 {
            self.conn.execute("INSERT INTO templates(name, subject, body) VALUES(?1, ?2, ?3)", params![name, subject, body]).map_err(e)?;
            Ok(self.conn.last_insert_rowid())
        } else {
            self.conn.execute("UPDATE templates SET name=?1, subject=?2, body=?3 WHERE id=?4", params![name, subject, body, id]).map_err(e)?;
            Ok(id)
        }
    }

    pub fn delete_template(&self, id: i64) {
        let _ = self.conn.execute("DELETE FROM templates WHERE id=?", [id]);
    }

    /// Writes a consistent copy of the database to `path` (for backups).
    pub fn snapshot(&self, path: &Path) -> Result<(), String> {
        let _ = std::fs::remove_file(path);
        self.conn.execute("VACUUM INTO ?", [path.to_string_lossy().to_string()]).map(|_| ()).map_err(e)
    }

    /// Removes message files no row refers to (left by a crash mid-delete).
    pub fn collect_garbage(&self) -> usize {
        let used: std::collections::HashSet<String> = self.strings("SELECT blob FROM messages WHERE blob IS NOT NULL").into_iter().collect();
        let mut removed = 0;
        let root = self.dir.join("mail");
        if let Ok(dirs) = std::fs::read_dir(&root) {
            for d in dirs.flatten() {
                let Ok(files) = std::fs::read_dir(d.path()) else { continue };
                for f in files.flatten() {
                    let name = format!("{}/{}", d.file_name().to_string_lossy(), f.file_name().to_string_lossy());
                    if name.ends_with(".eml") && !used.contains(&name) {
                        // Only files older than an hour: a sync may be writing.
                        let old = f.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|age| age.as_secs() > 3600);
                        if old && std::fs::remove_file(f.path()).is_ok() {
                            removed += 1;
                        }
                    }
                }
            }
        }
        removed
    }
}

/// Sorts folders: special folders first in a fixed order, then the rest by path.
pub fn sort_folders(v: &mut [Folder]) {
    v.sort_by(|a, b| {
        let top = |f: &Folder| if f.depth() == 0 { f.role.order() } else { 10 };
        top(a).cmp(&top(b)).then_with(|| a.path.to_lowercase().cmp(&b.path.to_lowercase()))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(id: &str, subject: &str, refs: &str, body: &str) -> Vec<u8> {
        format!(
            "From: Alice <alice@example.test>\r\nTo: bob@example.test\r\nSubject: {subject}\r\nDate: Sat, 05 Dec 2026 10:00:00 +0000\r\nMessage-ID: <{id}>\r\n{refs}\r\n{body}\r\n"
        )
        .into_bytes()
    }

    fn add(s: &Store, folder: i64, uid: i64, raw: &[u8]) -> i64 {
        s.insert_message(&NewMessage { account_id: 1, folder_id: folder, uid, flags: 0, keywords: &[], size: 0, internal_date: 0, modseq: 0, raw, full: true })
            .unwrap()
            .0
    }

    #[test]
    fn folders_and_messages() {
        let s = Store::open_temp("store").unwrap();
        let inbox = s.upsert_folder(1, "INBOX", "/", Role::Inbox, false).unwrap();
        let sent = s.upsert_folder(1, "Sent", "/", Role::Sent, false).unwrap();
        assert_eq!(s.upsert_folder(1, "INBOX", "/", Role::Other, false).unwrap(), inbox);
        assert_eq!(s.folder(inbox).unwrap().role, Role::Inbox);
        let a = add(&s, inbox, 1, &msg("a@x", "Hello", "", "first"));
        let (again, new) = s.insert_message(&NewMessage { account_id: 1, folder_id: inbox, uid: 1, flags: SEEN, keywords: &["$label1".into()], size: 0, internal_date: 0, modseq: 0, raw: b"", full: false }).unwrap();
        assert_eq!((again, new), (a, false));
        let sum = s.summary(a).unwrap();
        assert!(sum.seen());
        assert_eq!(sum.keywords, vec!["$label1"]);
        assert_eq!(s.folder(inbox).unwrap().unread, 0);
        assert_eq!(s.change_flags(a, FLAGGED, SEEN).unwrap(), FLAGGED);
        assert_eq!(s.folder(inbox).unwrap().unread, 1);
        // Blob stored once even if the same message is in two folders.
        let b = add(&s, sent, 7, &msg("a@x", "Hello", "", "first"));
        assert_eq!(s.message(a).unwrap().blob, s.message(b).unwrap().blob);
        s.delete_message(a).unwrap();
        assert!(s.raw(b).is_some(), "the shared file stays while used");
        let rel = s.message(b).unwrap().blob.unwrap();
        s.delete_message(b).unwrap();
        assert!(!s.blob_file(&rel).exists());
        let _ = std::fs::remove_dir_all(&s.dir);
    }

    #[test]
    fn threads_across_folders_and_out_of_order() {
        let s = Store::open_temp("threads").unwrap();
        let inbox = s.upsert_folder(1, "INBOX", "/", Role::Inbox, false).unwrap();
        let sent = s.upsert_folder(1, "Sent", "/", Role::Sent, false).unwrap();
        // The reply arrives before the message it answers.
        let reply = add(&s, inbox, 2, &msg("r@x", "Re: Plan", "In-Reply-To: <root@x>\r\nReferences: <root@x>\r\n", "ok"));
        let root = add(&s, sent, 1, &msg("root@x", "Plan", "", "the plan"));
        let third = add(&s, inbox, 3, &msg("t@x", "Re: Plan", "References: <root@x> <r@x>\r\n", "great"));
        let other = add(&s, inbox, 4, &msg("o@x", "Other", "", "x"));
        let t = s.summary(root).unwrap().thread_id;
        assert_eq!(s.summary(reply).unwrap().thread_id, t);
        assert_eq!(s.summary(third).unwrap().thread_id, t);
        assert_ne!(s.summary(other).unwrap().thread_id, t);
        assert_eq!(s.thread(t).len(), 3);
        let grouped = s.list(&View::Unified(Role::Inbox), QuickFilter::default(), true, 100);
        assert_eq!(grouped.len(), 2);
        let conv = grouped.iter().find(|g| g.thread_id == t).unwrap();
        assert_eq!(conv.count, 2, "two of the three are in inboxes");
        let flat = s.list(&View::Folder(inbox), QuickFilter::default(), false, 100);
        assert_eq!(flat.len(), 3);
        let _ = std::fs::remove_dir_all(&s.dir);
    }

    /// A 1.0.0 database (no reference table) is brought up to date on open,
    /// and threading of late-arriving originals still works afterwards.
    #[test]
    fn migrates_a_version_1_database() {
        let s = Store::open_temp("migrate").unwrap();
        let inbox = s.upsert_folder(1, "INBOX", "/", Role::Inbox, false).unwrap();
        let reply = add(&s, inbox, 1, &msg("r@x", "Re: Plan", "In-Reply-To: <root@x>\r\n", "ok"));
        s.conn.execute_batch("DELETE FROM msg_refs; UPDATE meta SET value='1' WHERE key='schema';").unwrap();
        let dir = s.dir.clone();
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.get_meta("schema").as_deref(), Some("2"));
        let n: i64 = s.conn.query_row("SELECT count(*) FROM msg_refs", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
        let root = add(&s, inbox, 2, &msg("root@x", "Plan", "", "the plan"));
        assert_eq!(s.summary(reply).unwrap().thread_id, s.summary(root).unwrap().thread_id);
        // Deleting a message drops its references.
        s.delete_message(reply).unwrap();
        let n: i64 = s.conn.query_row("SELECT count(*) FROM msg_refs", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_in_kurdish_arabic_and_english() {
        let s = Store::open_temp("search").unwrap();
        let inbox = s.upsert_folder(1, "INBOX", "/", Role::Inbox, false).unwrap();
        let trash = s.upsert_folder(1, "Trash", "/", Role::Trash, false).unwrap();
        let ku = add(&s, inbox, 1, &msg("1@x", "ڕاپۆرتی ساڵانە", "", "سڵاو، ڕاپۆرتەکە ئامادەیە بۆ کۆبوونەوەی داهاتوو."));
        let ar = add(&s, inbox, 2, &msg("2@x", "تقرير", "", "مرحبا، هذا هو الكتاب الذي طلبته."));
        let en = add(&s, inbox, 3, &msg("3@x", "Quarterly invoice", "", "Please find the invoice attached."));
        add(&s, trash, 4, &msg("4@x", "invoice spam", "", "invoice"));
        let find = |q: &str| -> Vec<i64> { s.list(&View::Search(q.into()), QuickFilter::default(), false, 50).iter().map(|m| m.id).collect() };
        assert_eq!(find("ڕاپۆرتی"), vec![ku]);
        assert_eq!(find("ڕاپۆرت"), vec![ku], "prefix match");
        assert_eq!(find("کۆبوونەوەی"), vec![ku]);
        // Arabic Kaf typed, Keheh... and the other way round.
        assert_eq!(find("كتاب"), vec![ar]);
        assert_eq!(find("الکتاب"), vec![ar]);
        assert_eq!(find("مرحبا"), vec![ar]);
        assert_eq!(find("invoice"), vec![en], "Trash is not searched");
        assert_eq!(find("INVOICE from:alice"), vec![en]);
        assert_eq!(find("subject:quarterly"), vec![en]);
        assert!(find("invoice -attached").is_empty());
        assert!(find("from:nobody invoice").is_empty());
        assert_eq!(find("alice").len(), 3, "people are searchable");
        let _ = std::fs::remove_dir_all(&s.dir);
    }

    #[test]
    fn flags_mapping_and_role_guessing() {
        let (bits, kws) = flags_from_imap(&["\\Seen".into(), "\\Flagged".into(), "$Junk".into(), "work".into(), "\\Recent".into()]);
        assert_eq!(bits, SEEN | FLAGGED | JUNK);
        assert_eq!(kws, vec!["work"]);
        assert_eq!(imap_flag_names(SEEN | ANSWERED), vec!["\\Seen", "\\Answered"]);
        assert_eq!(guess_role("INBOX"), Role::Inbox);
        assert_eq!(guess_role("INBOX.Sent Items"), Role::Sent);
        assert_eq!(guess_role("[Gmail]/Spam"), Role::Junk);
        assert_eq!(guess_role("Projects"), Role::Other);
    }

    #[test]
    fn secrets_lists_and_snooze() {
        let s = Store::open_temp("misc").unwrap();
        s.set_secret("account:1:password", "app-pass-123").unwrap();
        assert_eq!(s.secret("account:1:password").as_deref(), Some("app-pass-123"));
        let raw: Vec<u8> = s.conn.query_row("SELECT value FROM secrets", [], |r| r.get(0)).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("app-pass"), "stored encrypted");
        s.allow_remote("@news.example.test", true);
        assert!(s.is_remote_allowed("letters@news.example.test"));
        assert!(!s.is_remote_allowed("x@other.test"));
        s.block("spammer@bad.test", true);
        assert!(s.is_blocked("Spammer@bad.test"));
        let inbox = s.upsert_folder(1, "INBOX", "/", Role::Inbox, false).unwrap();
        let id = add(&s, inbox, 1, &msg("s@x", "later", "", "x"));
        s.change_flags(id, SEEN, 0).unwrap();
        s.set_snooze(id, crate::util::now() + 3600).unwrap();
        assert!(s.list(&View::Folder(inbox), QuickFilter::default(), false, 10).is_empty());
        assert_eq!(s.list(&View::Snoozed, QuickFilter::default(), false, 10).len(), 1);
        assert_eq!(s.wake_snoozed(crate::util::now() + 7200), vec![id]);
        assert!(!s.summary(id).unwrap().seen(), "woken mail is unread again");
        s.note_recipient("Bob@Example.test", "Bob Example");
        assert_eq!(s.suggest("bob", 5)[0].1, "bob@example.test");
        assert_eq!(s.suggest("ali", 5)[0].1, "alice@example.test", "senders are suggested too");
        let snap = s.dir.join("snap.db");
        s.snapshot(&snap).unwrap();
        assert!(snap.exists());
        let _ = std::fs::remove_dir_all(&s.dir);
    }

    #[test]
    fn actions_on_a_conversation_stay_in_the_folders_shown() {
        let s = Store::open_temp("thread-view").unwrap();
        let inbox = s.upsert_folder(1, "INBOX", "/", Role::Inbox, false).unwrap();
        let sent = s.upsert_folder(1, "Sent", "/", Role::Sent, false).unwrap();
        let archive = s.upsert_folder(1, "Archive", "/", Role::Archive, false).unwrap();
        let a = add(&s, inbox, 1, &msg("a@x", "Plan", "", "one"));
        let b = add(&s, sent, 1, &msg("b@x", "Re: Plan", "References: <a@x>\r\n", "two"));
        let c = add(&s, archive, 1, &msg("c@x", "Re: Plan", "References: <a@x>\r\n", "three"));
        let d = add(&s, inbox, 2, &msg("d@x", "Re: Plan", "References: <a@x>\r\n", "four"));
        let t = s.summary(a).unwrap().thread_id;
        assert_eq!(s.thread(t).len(), 4);
        let of = |v: View| {
            let mut ids = s.thread_in_view(&v, t);
            ids.sort();
            ids
        };
        assert_eq!(of(View::Folder(inbox)), vec![a, d]);
        assert_eq!(of(View::Unified(Role::Inbox)), vec![a, d]);
        assert_eq!(of(View::Folder(archive)), vec![c]);
        assert_eq!(of(View::Folder(sent)), vec![b]);
    }

    #[test]
    fn a_search_for_a_sender_ignores_case_in_every_script() {
        let s = Store::open_temp("fold").unwrap();
        let inbox = s.upsert_folder(1, "INBOX", "/", Role::Inbox, false).unwrap();
        add(&s, inbox, 1, "From: \u{c9}mile Zola <emile@example.test>\r\nTo: b@example.test\r\nSubject: x\r\nMessage-ID: <e@x>\r\n\r\nx\r\n".as_bytes());
        for q in ["from:\u{e9}mile", "from:EMILE@", "from:zola"] {
            assert_eq!(s.list(&View::Search(q.into()), Default::default(), false, 10).len(), 1, "{q}");
        }
    }
}
