//! Keeping the local store in step with the server.
//!
//! Each account has one worker thread with its own database connection. It
//! replays queued operations (flags, moves, deletes, uploads), refreshes the
//! folder list, synchronises folders (QRESYNC, CONDSTORE or a full flag
//! comparison, whichever the server supports), downloads bodies and then
//! waits in IMAP IDLE on the Inbox until something happens. A separate
//! thread sends the outbox (send later and undo send).

use crate::account::{Account, AuthStyle, Download, Kind, OAuthProvider};
use crate::imap::{self, Client, ErrorKind, Fetch, IdleEnd};
use crate::store::{self, Folder, NewMessage, Role, Store};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What the workers tell the window.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Status { account: i64, text: String },
    Progress { account: i64, folder: String, done: usize, total: usize },
    /// A sync round finished; lists and counts may have changed.
    Synced { account: i64 },
    /// New, unread messages that stayed in the Inbox after rules ran.
    NewMail { account: i64, ids: Vec<i64> },
    Error { account: i64, message: String, auth: bool },
    BodyReady { id: i64 },
    BodyFailed { id: i64, message: String },
    Sent { outbox: i64, subject: String },
    /// A message could not be sent. With `retry`, it stays in the outbox and
    /// is tried again by itself.
    SendFailed { outbox: i64, subject: String, message: String, retry: bool },
    /// Something the server refused and what was done instead.
    Notice { message: String },
    /// A message may or may not have been sent (the connection broke at the
    /// end, or MailForge stopped while sending it) and was not found in Sent:
    /// the user must decide whether to send it again.
    SendUnsure { outbox: i64, subject: String },
    /// A folder was deleted on the server; its downloaded mail was kept locally.
    FolderRemoved { account: i64, folder: String, kept: usize, to: String },
    /// Something changed locally (a draft was uploaded…).
    Changed,
}

pub type Waker = Arc<dyn Fn() + Send + Sync>;

#[derive(Clone)]
pub struct Notifier {
    tx: Sender<Event>,
    wake: Waker,
}

impl Notifier {
    pub fn new(tx: Sender<Event>, wake: Waker) -> Notifier {
        Notifier { tx, wake }
    }
    pub fn send(&self, e: Event) {
        let _ = self.tx.send(e);
        (self.wake)();
    }
}

// ---------------------------------------------------------------------- credentials

pub fn provider_key(p: OAuthProvider) -> &'static str {
    match p {
        OAuthProvider::Google => "google",
        OAuthProvider::Microsoft => "microsoft",
    }
}

/// The OAuth client ID the user entered for a provider (never built in).
pub fn oauth_client(store: &Store, p: OAuthProvider) -> Option<(String, Option<String>)> {
    let id = store.get_meta(&format!("oauth:{}:client_id", provider_key(p))).filter(|s| !s.trim().is_empty())?;
    let secret = store.secret(&format!("oauth:{}:client_secret", provider_key(p))).filter(|s| !s.is_empty());
    Some((id, secret))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncError {
    pub message: String,
    /// The password or token was refused: retrying will not help.
    pub auth: bool,
    /// Network trouble: try again later.
    pub transient: bool,
    /// The server answered "no" to this one request; the connection still works.
    pub refused: bool,
}

impl From<imap::Error> for SyncError {
    fn from(e: imap::Error) -> Self {
        SyncError { auth: e.kind == ErrorKind::Auth, transient: matches!(e.kind, ErrorKind::Io), refused: e.kind == ErrorKind::Refused, message: e.message }
    }
}

impl From<String> for SyncError {
    fn from(message: String) -> Self {
        SyncError { message, auth: false, transient: false, refused: false }
    }
}

fn auth_error(message: impl Into<String>) -> SyncError {
    SyncError { message: message.into(), auth: true, transient: false, refused: false }
}

/// A current access token, refreshed when it is about to expire.
pub fn oauth_access_token(store: &Store, account: &Account) -> Result<String, SyncError> {
    let key = account.secret_key("oauth");
    let saved = store.secret(&key).ok_or_else(|| auth_error("Sign in again: no sign-in is saved for this account."))?;
    let tokens: crate::oauth::Tokens = serde_json::from_str(&saved).map_err(|_| auth_error("Sign in again: the saved sign-in is damaged."))?;
    if tokens.expires_at > crate::util::now() + 120 {
        return Ok(tokens.access_token);
    }
    let provider = account.oauth.ok_or_else(|| auth_error("Choose Google or Microsoft for sign-in in the account settings."))?;
    let refresh_token = tokens.refresh_token.clone().ok_or_else(|| auth_error("Sign in again: the sign-in has expired."))?;
    let (client_id, secret) = oauth_client(store, provider).ok_or_else(|| auth_error(format!("Enter your {} OAuth client ID in Settings, then sign in again.", provider.label())))?;
    let ep = crate::oauth::endpoints(provider);
    match crate::oauth::refresh(&ep.token_url, &client_id, secret.as_deref(), &refresh_token, &ep.scopes) {
        Ok(t) => {
            let _ = store.set_secret(&key, &serde_json::to_string(&t).unwrap_or_default());
            Ok(t.access_token)
        }
        Err(e) => {
            let lower = e.to_lowercase();
            if lower.contains("invalid_grant") || lower.contains("unauthorized") || lower.contains("revoked") {
                Err(auth_error(format!("Sign in again: {e}")))
            } else {
                Err(SyncError { message: e, auth: false, transient: true, refused: false })
            }
        }
    }
}

/// Signs in to the incoming server.
pub fn connect(store: &Store, account: &Account) -> Result<Client, SyncError> {
    let mut c = Client::connect(&account.incoming, Duration::from_secs(20))?;
    let user = if account.incoming.username.is_empty() { account.email() } else { account.incoming.username.clone() };
    match account.incoming.auth {
        AuthStyle::OAuth2 => {
            let token = oauth_access_token(store, account)?;
            c.login_oauth(&user, &token)?;
        }
        AuthStyle::Password => {
            let pw = store.secret(&account.secret_key("password")).ok_or_else(|| auth_error("Enter the password for this account."))?;
            c.login(&user, &pw)?;
        }
    }
    let _ = c.enable_extensions();
    Ok(c)
}

/// Credentials for the outgoing server.
pub fn smtp_credentials(store: &Store, account: &Account) -> Result<crate::smtp::Credentials, SyncError> {
    let out = &account.outgoing;
    let user = if out.username.is_empty() { account.email() } else { out.username.clone() };
    match out.auth {
        AuthStyle::OAuth2 => Ok(crate::smtp::Credentials::OAuth { user, token: oauth_access_token(store, account)? }),
        AuthStyle::Password => {
            let pw = store.secret(&account.secret_key("smtp_password")).or_else(|| store.secret(&account.secret_key("password")));
            match pw {
                Some(password) if !password.is_empty() => Ok(crate::smtp::Credentials::Password { user, password }),
                _ if out.plain_allowed() => Ok(crate::smtp::Credentials::None),
                _ => Err(auth_error("Enter the password for the outgoing server.")),
            }
        }
    }
}

// ---------------------------------------------------------------------- folders

/// The folder's name as the server knows it.
pub fn raw_name(store: &Store, folder: &Folder) -> String {
    store.get_meta(&format!("rawname:{}", folder.id)).unwrap_or_else(|| imap::utf7_encode(&folder.path))
}

/// Where the mail of folders deleted on the server is kept (in "Local folders").
pub const REMOVED_FOLDER: &str = "Removed from server";

/// A folder that disappeared from the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemovedFolder {
    pub name: String,
    /// Downloaded messages kept under [`REMOVED_FOLDER`].
    pub kept: usize,
    /// Where they are (the local folder's path).
    pub to: String,
}

/// Keeps the downloaded mail of a folder that was deleted on the server (by
/// another program, or on the web) in a local folder, instead of deleting
/// the only copy left. Messages whose body was never downloaded are only
/// headers and are dropped.
pub fn keep_removed_folder(store: &Store, account: &Account, folder: &Folder) -> Result<RemovedFolder, String> {
    let ids = store.ids_with_body(folder.id);
    let mut kept = 0;
    let mut to = String::new();
    if !ids.is_empty() {
        let local = crate::local::account(store)?;
        let clean = |s: &str| crate::util::squash_ws(s).replace('/', "-");
        let leaf = format!("{} - {}", clean(&account.name), clean(&folder.path.replace(folder.delim.as_str(), " > ")));
        store.upsert_folder(local.id, REMOVED_FOLDER, "/", Role::Other, false)?;
        to = format!("{REMOVED_FOLDER}/{leaf}");
        let dest = store.upsert_folder(local.id, &to, "/", Role::Other, false)?;
        let _ = store.update_folder_state(dest, 1, 1, 0);
        for f in [store.folder_by_path(local.id, REMOVED_FOLDER).map(|f| f.id)].into_iter().flatten() {
            let _ = store.update_folder_state(f, 1, 1, 0);
        }
        store.conn.execute_batch("BEGIN").map_err(|e| e.to_string())?;
        for (uid, id) in (store.max_uid(dest) + 1..).zip(ids.iter()) {
            let r = store.conn.execute(
                "UPDATE messages SET account_id=?1, folder_id=?2, uid=?3, hidden=0, modseq=0 WHERE id=?4",
                rusqlite::params![local.id, dest, uid, id],
            );
            let r = r.and_then(|_| store.conn.execute("UPDATE msg_refs SET account_id=?1 WHERE message_id=?2", rusqlite::params![local.id, id]));
            if let Err(e) = r {
                let _ = store.conn.execute_batch("ROLLBACK");
                return Err(e.to_string());
            }
        }
        store.conn.execute_batch("COMMIT").map_err(|e| e.to_string())?;
        kept = ids.len();
    }
    // Only headers (and the folder itself) are left.
    store.delete_folder(folder.id)?;
    Ok(RemovedFolder { name: folder.path.clone(), kept, to })
}

/// Whether queued operations still refer to this folder (created or renamed
/// here, not yet on the server).
fn has_pending_ops(store: &Store, account_id: i64, folder: &Folder) -> bool {
    let path = serde_json::to_string(&folder.path).unwrap_or_default();
    store
        .conn
        .query_row(
            "SELECT count(*) FROM ops WHERE account_id=?1 AND (instr(data, ?2) > 0 OR instr(data, ?3) > 0)",
            rusqlite::params![account_id, path, format!("\"folder\":{}", folder.id)],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        > 0
}

/// Refreshes the folder list. The mail of folders gone from the server is
/// kept under "Local folders > Removed from server".
pub fn sync_folder_list(store: &Store, client: &mut Client, account: &Account) -> Result<Vec<RemovedFolder>, SyncError> {
    let boxes = client.list()?;
    let mut seen = Vec::new();
    for b in &boxes {
        let noselect = b.has_flag("\\Noselect") || b.has_flag("\\NonExistent");
        let fresh = store.folder_by_path(account.id, &b.name).is_none();
        let role = b.role();
        let id = store.upsert_folder(account.id, &b.name, &b.delim, role, noselect)?;
        // Some servers send raw UTF-8 names: remember the exact form.
        let key = format!("rawname:{id}");
        if imap::utf7_encode(&b.name) != b.raw {
            store.set_meta(&key, &b.raw)?;
        } else if store.get_meta(&key).is_some() {
            let _ = store.conn.execute("DELETE FROM meta WHERE key=?", [&key]);
        }
        // "All Mail" and "Starred" duplicate every other folder: off by default.
        if fresh && matches!(role, Role::All | Role::Flagged) {
            store.set_folder_sync(id, false)?;
        }
        seen.push(id);
    }
    let mut removed = Vec::new();
    if !boxes.is_empty() {
        for f in store.folders(account.id) {
            if !seen.contains(&f.id) && !has_pending_ops(store, account.id, &f) {
                removed.push(keep_removed_folder(store, account, &f)?);
            }
        }
    }
    Ok(removed)
}

#[derive(Clone, Debug, Default)]
pub struct FolderResult {
    /// Messages that were not known before.
    pub new_ids: Vec<i64>,
    /// Anything changed (flags, expunges, new mail).
    pub changed: bool,
    /// Older mail was still being downloaded: the new messages are not news.
    pub backfill: bool,
}

fn apply_flags(store: &Store, folder_id: i64, by_uid: &HashMap<i64, (i64, i64)>, f: &Fetch) -> bool {
    let (Some(uid), Some(flags)) = (f.uid, f.flags.as_ref()) else { return false };
    let Some((id, old)) = by_uid.get(&(uid as i64)) else { return false };
    let (mut bits, kws) = store::flags_from_imap(flags);
    // Junk and not-junk are kept locally as well.
    bits |= old & (store::JUNK | store::NOTJUNK) & !(bits & (store::JUNK | store::NOTJUNK));
    let old_kws = store.summary(*id).map(|s| s.keywords).unwrap_or_default();
    if bits != *old || kws != old_kws {
        let _ = store.set_flags(*id, bits, &kws);
        let _ = folder_id;
        return true;
    }
    false
}

/// The largest message downloaded whole, in bytes (`None`: no limit).
fn size_limit(account: &Account) -> Option<i64> {
    match account.sync.download {
        // Bigger than the program can read: only the headers.
        Download::All => Some(crate::mime::MAX_PARSE as i64),
        Download::UpTo(kb) => Some(kb as i64 * 1024),
        Download::HeadersOnly => Some(-1),
    }
}

/// Where a folder's completed first download is noted: the value is the
/// "days" setting it was completed with (0: everything).
fn complete_key(folder: i64) -> String {
    format!("complete:{folder}")
}

/// Whether older mail of this folder may still be missing here: the first
/// download was interrupted (it runs newest first), or the user now wants
/// more days than before.
fn needs_backfill(store: &Store, account: &Account, folder: i64) -> bool {
    match store.get_meta(&complete_key(folder)).and_then(|v| v.parse::<u32>().ok()) {
        None => true,
        Some(0) => false,
        Some(done) => account.sync.days == 0 || account.sync.days > done,
    }
}

/// Fetches messages; if the server refuses the whole set, one by one,
/// leaving out those it cannot deliver.
fn fetch_or_skip(client: &mut Client, uids: &[u32], items: &str) -> Result<Vec<Fetch>, SyncError> {
    match client.uid_fetch(&imap::make_set(uids), items) {
        Ok(v) => Ok(v),
        Err(e) if e.kind == ErrorKind::Refused => {
            let mut out = Vec::new();
            for uid in uids {
                match client.uid_fetch(&uid.to_string(), items) {
                    Ok(v) => out.extend(v),
                    Err(e) if e.kind == ErrorKind::Refused => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(out)
        }
        Err(e) => Err(e.into()),
    }
}

/// Synchronises one folder. `report` receives progress.
/// UIDs per FETCH when resynchronising or listing new mail.
const CHUNK: i64 = 2000;

pub fn sync_folder(store: &Store, client: &mut Client, account: &Account, folder: &Folder, report: &dyn Fn(Event)) -> Result<FolderResult, SyncError> {
    let mut result = FolderResult::default();
    sync_folder_into(store, client, account, folder, report, &mut result)?;
    Ok(result)
}

/// Like [`sync_folder`], but what was done before an error is in `result`.
fn sync_folder_into(store: &Store, client: &mut Client, account: &Account, folder: &Folder, report: &dyn Fn(Event), result: &mut FolderResult) -> Result<(), SyncError> {
    if folder.noselect {
        return Ok(());
    }
    let raw = raw_name(store, folder);
    let known = folder.uidvalidity > 0;
    let qr = (known && folder.highestmodseq > 0).then_some((folder.uidvalidity as u32, folder.highestmodseq as u64));
    let sel = client.select(&raw, qr, false)?;
    let mut reset = false;
    if known && sel.uidvalidity as i64 != folder.uidvalidity {
        // The server renumbered the folder: start over.
        store.reset_folder(folder.id)?;
        // Changes still queued for the old numbers would hit other messages.
        let _ = store.conn.execute(
            "DELETE FROM ops WHERE account_id=?1 AND kind IN ('flags','move','expunge') AND json_extract(data, '$.folder')=?2",
            rusqlite::params![account.id, folder.id],
        );
        store.conn.execute("DELETE FROM meta WHERE key=?", [complete_key(folder.id)]).map_err(|e| e.to_string())?;
        reset = true;
        result.changed = true;
    }
    if !known || reset {
        // Noted at once: a download that is interrupted goes on from here.
        store.update_folder_state(folder.id, sel.uidvalidity as i64, 0, 0)?;
    }
    let local = store.uid_map(folder.id);
    let by_uid: HashMap<i64, (i64, i64)> = local.iter().map(|(uid, id, flags)| (*uid, (*id, *flags))).collect();
    let local_max = local.iter().map(|x| x.0).max().unwrap_or(0);

    // 1. Changes to messages we already have.
    if !reset && local_max > 0 {
        if qr.is_some() && client.qresync() {
            for f in &sel.changed {
                result.changed |= apply_flags(store, folder.id, &by_uid, f);
            }
            for uid in &sel.vanished {
                if let Some((id, _)) = by_uid.get(&(*uid as i64)) {
                    store.delete_message(*id)?;
                    result.changed = true;
                }
            }
        } else {
            let on_server: HashSet<i64> = if sel.exists == 0 {
                HashSet::new()
            } else {
                client.uid_search(&format!("UID 1:{local_max}"))?.into_iter().map(|u| u as i64).collect()
            };
            for (uid, (id, _)) in &by_uid {
                if !on_server.contains(uid) {
                    store.delete_message(*id)?;
                    result.changed = true;
                }
            }
            if sel.exists > 0 {
                let unchanged = client.condstore() && folder.highestmodseq > 0 && sel.highestmodseq as i64 == folder.highestmodseq;
                if !unchanged {
                    let items = if client.condstore() && folder.highestmodseq > 0 && sel.highestmodseq > 0 {
                        format!("(UID FLAGS) (CHANGEDSINCE {})", folder.highestmodseq)
                    } else {
                        "(UID FLAGS)".to_string()
                    };
                    // In slices: one answer for 100 000 messages held tens of MB.
                    let mut lo = 1;
                    while lo <= local_max {
                        let hi = (lo + CHUNK - 1).min(local_max);
                        for f in client.uid_fetch(&format!("{lo}:{hi}"), &items)? {
                            result.changed |= apply_flags(store, folder.id, &by_uid, &f);
                        }
                        lo = hi + 1;
                    }
                }
            }
        }
    }

    // 2. New messages.
    let max = store.max_uid(folder.id);
    let backfill = needs_backfill(store, account, folder.id);
    result.backfill = backfill;
    if sel.exists > 0 && (backfill || sel.uidnext == 0 || sel.uidnext as i64 > max + 1) {
        // The new UIDs first (4 bytes each), then their details slice by
        // slice, newest first, so a huge folder never sits in memory at once.
        let mut uids: Vec<u32> = if backfill {
            let here: HashSet<i64> = store.uid_map(folder.id).into_iter().map(|x| x.0).collect();
            client.uid_search("UID 1:*")?.into_iter().filter(|u| !here.contains(&(*u as i64))).collect()
        } else {
            client.uid_search(&format!("UID {}:*", max + 1))?.into_iter().filter(|u| *u as i64 > max).collect()
        };
        let wanted: HashSet<u32> = uids.iter().copied().collect();
        uids.sort_unstable_by(|a, b| b.cmp(a));
        uids.dedup();
        let total = uids.len();
        let mut done = 0;
        let limit = size_limit(account);
        let whole = |f: &Fetch| match limit {
            None => true,
            Some(l) => l >= 0 && f.size.unwrap_or(0) as i64 <= l,
        };
        let cutoff = (account.sync.days > 0).then(|| crate::util::now() - account.sync.days as i64 * 86400);
        for slice in uids.chunks(CHUNK as usize) {
            let mut fresh: Vec<Fetch> = client
                .uid_fetch(&imap::make_set(slice), "(UID FLAGS RFC822.SIZE INTERNALDATE)")?
                .into_iter()
                .filter(|f| f.uid.is_some_and(|u| wanted.contains(&u)))
                .collect();
            if let Some(cutoff) = cutoff {
                fresh.retain(|f| f.internal_date.unwrap_or(i64::MAX) >= cutoff);
            }
            fresh.sort_by_key(|a| std::cmp::Reverse(a.uid));
            // Newest first, in batches, so the newest mail shows quickly.
            let mut i = 0;
            while i < fresh.len() {
                let full_batch = whole(&fresh[i]);
                let batch_max = if full_batch { 40 } else { 200 };
                let mut batch = Vec::new();
                while i < fresh.len() && batch.len() < batch_max && whole(&fresh[i]) == full_batch {
                    batch.push(fresh[i].clone());
                    i += 1;
                }
                let uids: Vec<u32> = batch.iter().filter_map(|f| f.uid).collect();
                let meta: HashMap<u32, &Fetch> = batch.iter().filter_map(|f| f.uid.map(|u| (u, f))).collect();
                let items = if full_batch { "(UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[])" } else { "(UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER])" };
                for f in fetch_or_skip(client, &uids, items)? {
                    let Some(uid) = f.uid else { continue };
                    let m = meta.get(&uid);
                    let flags = f.flags.clone().or_else(|| m.and_then(|m| m.flags.clone())).unwrap_or_default();
                    let (bits, kws) = store::flags_from_imap(&flags);
                    let (data, full) = match (&f.body, &f.header) {
                        (Some(b), _) => (b.clone(), true),
                        (None, Some(h)) => (h.clone(), false),
                        _ => continue,
                    };
                    let (id, inserted) = store.insert_message(&NewMessage {
                        account_id: account.id,
                        folder_id: folder.id,
                        uid: uid as i64,
                        flags: bits,
                        keywords: &kws,
                        size: f.size.or_else(|| m.and_then(|m| m.size)).unwrap_or(0) as i64,
                        internal_date: f.internal_date.or_else(|| m.and_then(|m| m.internal_date)).unwrap_or(0),
                        modseq: f.modseq.unwrap_or(0) as i64,
                        raw: &data,
                        full,
                    })?;
                    if inserted {
                        result.new_ids.push(id);
                        result.changed = true;
                    }
                    done += 1;
                }
                if total > 40 {
                    report(Event::Progress { account: account.id, folder: folder.name(), done, total });
                }
            }
        }
    }
    store.update_folder_state(folder.id, sel.uidvalidity as i64, sel.uidnext as i64, sel.highestmodseq as i64)?;
    if backfill {
        store.set_meta(&complete_key(folder.id), &account.sync.days.to_string())?;
    }
    Ok(())
}

/// Downloads bodies that were skipped (too big at the time, or headers only).
pub fn fetch_missing_bodies(store: &Store, client: &mut Client, account: &Account, folder: &Folder, max: usize) -> Result<usize, SyncError> {
    let limit = match size_limit(account) {
        None => i64::MAX,
        Some(l) if l < 0 => return Ok(0),
        Some(l) => l,
    };
    let missing = store.missing_bodies(folder.id, limit, max as i64);
    if missing.is_empty() {
        return Ok(0);
    }
    let sel = client.select(&raw_name(store, folder), None, false)?;
    if renumbered(store, folder.id, &sel) {
        return Ok(0);
    }
    let by_uid: HashMap<i64, i64> = missing.iter().map(|(id, uid)| (*uid, *id)).collect();
    let uids: Vec<u32> = missing.iter().map(|(_, uid)| *uid as u32).collect();
    let mut n = 0;
    for chunk in uids.chunks(40) {
        for f in fetch_or_skip(client, chunk, "(UID BODY.PEEK[])")? {
            if let (Some(uid), Some(body)) = (f.uid, f.body) {
                if let Some(id) = by_uid.get(&(uid as i64)) {
                    store.attach_body(*id, &body)?;
                    n += 1;
                }
            }
        }
    }
    Ok(n)
}

/// Downloads one message's body now (the reader opened it).
pub fn fetch_body(store: &Store, account: &Account, id: i64) -> Result<(), SyncError> {
    let row = store.message(id).ok_or_else(|| SyncError::from("The message is gone.".to_string()))?;
    if row.blob.is_some() {
        return Ok(());
    }
    if account.kind == Kind::Pop3 {
        return Err("This message was not downloaded from the server.".to_string().into());
    }
    let folder = store.folder(row.summary.folder_id).ok_or_else(|| SyncError::from("The folder is gone.".to_string()))?;
    let mut c = connect(store, account)?;
    let sel = c.select(&raw_name(store, &folder), None, true)?;
    if renumbered(store, folder.id, &sel) {
        c.logout();
        return Err("The server changed this folder. Check mail, then open the message again.".to_string().into());
    }
    let got = c.uid_fetch(&row.summary.uid.to_string(), "(UID BODY.PEEK[])")?;
    c.logout();
    let body = got.into_iter().find_map(|f| f.body).ok_or_else(|| SyncError::from("The server no longer has this message.".to_string()))?;
    store.attach_body(id, &body)?;
    Ok(())
}

/// Whether the server renumbered the folder since it was last synchronised:
/// the UIDs known here then belong to other messages.
fn renumbered(store: &Store, folder: i64, sel: &imap::Selected) -> bool {
    store.folder(folder).is_some_and(|f| f.uidvalidity > 0 && sel.uidvalidity > 0 && f.uidvalidity != sel.uidvalidity as i64)
}

// ---------------------------------------------------------------------- queued operations

fn pending_dir(store: &Store) -> PathBuf {
    store.dir.join("pending")
}

/// Saves bytes for a queued upload; returns the file name.
pub fn save_pending(store: &Store, raw: &[u8]) -> Result<String, String> {
    let name = format!("{}.eml", crate::util::random_hex(12));
    crate::sys::write_atomic(&pending_dir(store).join(&name), raw).map_err(|e| format!("Could not save the message: {e}"))?;
    Ok(name)
}

fn ids_of(v: &serde_json::Value, key: &str) -> Vec<i64> {
    v[key].as_array().map(|a| a.iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_default()
}

fn strs_of(v: &serde_json::Value, key: &str) -> Vec<String> {
    v[key].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default()
}

fn folder_raw(store: &Store, id: i64) -> Option<String> {
    store.folder(id).map(|f| raw_name(store, &f))
}

/// Replays queued operations in order. Network errors stop the replay
/// (the rest waits); a refused operation is retried a few times, then dropped.
pub fn replay_ops(store: &Store, client: &mut Client, account: &Account, n: &dyn Fn(Event)) -> Result<bool, SyncError> {
    let mut changed = false;
    for (op_id, kind, data, attempts) in store.ops(account.id) {
        match replay_one(store, client, account, &kind, &data) {
            Ok(()) => {
                store.op_done(op_id);
                changed = true;
            }
            Err(e) if e.transient || e.auth => return Err(e),
            Err(e) => {
                store.op_failed(op_id, &e.message);
                if attempts + 1 >= 3 {
                    // Give up: show the messages again where they are.
                    for id in ids_of(&data, "ids") {
                        let _ = store.set_hidden(id, false);
                    }
                    if kind == "append" {
                        if let Some(message) = keep_refused_upload(store, &data, &e.message) {
                            n(Event::Notice { message });
                        }
                    }
                    store.op_done(op_id);
                    changed = true;
                }
            }
        }
    }
    Ok(changed)
}

/// Where copies of sent mail go that the server's Sent folder refused.
pub const NOT_UPLOADED: &str = "Sent, not saved on the server";

/// The server refused to store a message. A draft is still here; a copy of
/// a sent message is kept in a local folder. Returns what to tell the user.
fn keep_refused_upload(store: &Store, d: &serde_json::Value, why: &str) -> Option<String> {
    let path = pending_dir(store).join(d["file"].as_str().unwrap_or(""));
    let raw = std::fs::read(&path).ok()?;
    if d["draft"].as_i64().is_some() {
        let _ = std::fs::remove_file(&path);
        return Some(format!("The server did not take a draft: {why} It is kept on this computer."));
    }
    let local = crate::local::account(store).ok()?;
    let dest = store.upsert_folder(local.id, NOT_UPLOADED, "/", Role::Other, false).ok()?;
    let _ = store.update_folder_state(dest, 1, 1, 0);
    let uid = store.max_uid(dest) + 1;
    let kept = store.insert_message(&NewMessage {
        account_id: local.id,
        folder_id: dest,
        uid,
        flags: store::SEEN,
        keywords: &[],
        size: raw.len() as i64,
        internal_date: crate::util::now(),
        modseq: 0,
        raw: &raw,
        full: true,
    });
    if kept.is_err() {
        // The file stays in the pending folder.
        return Some(format!("The message was sent, but its copy could not be saved: {why}"));
    }
    let _ = std::fs::remove_file(&path);
    Some(format!("The message was sent, but the server did not save a copy: {why} The copy is in Local folders > {NOT_UPLOADED}."))
}

/// Shows messages again whose queued move or delete was dropped.
fn unhide(store: &Store, ids: &[i64]) {
    for id in ids {
        let _ = store.set_hidden(*id, false);
    }
}

fn replay_one(store: &Store, c: &mut Client, account: &Account, kind: &str, d: &serde_json::Value) -> Result<(), SyncError> {
    let uids: Vec<u32> = ids_of(d, "uids").into_iter().filter(|u| *u > 0).map(|u| u as u32).collect();
    let folder = d["folder"].as_i64().unwrap_or(0);
    match kind {
        "flags" => {
            let Some(raw) = folder_raw(store, folder) else { return Ok(()) };
            if uids.is_empty() {
                return Ok(());
            }
            let sel = c.select(&raw, None, false)?;
            if renumbered(store, folder, &sel) {
                return Ok(());
            }
            let set = imap::make_set(&uids);
            let add = strs_of(d, "add");
            let remove = strs_of(d, "remove");
            if !add.is_empty() {
                c.uid_store(&set, "+FLAGS.SILENT", &add.iter().map(|s| s.as_str()).collect::<Vec<_>>())?;
            }
            if !remove.is_empty() {
                c.uid_store(&set, "-FLAGS.SILENT", &remove.iter().map(|s| s.as_str()).collect::<Vec<_>>())?;
            }
            Ok(())
        }
        "move" => {
            let ids = ids_of(d, "ids");
            let dest = d["dest"].as_i64().unwrap_or(0);
            let (Some(raw), Some(dest_raw)) = (folder_raw(store, folder), folder_raw(store, dest)) else {
                unhide(store, &ids);
                return Ok(());
            };
            let sel = c.select(&raw, None, false)?;
            if renumbered(store, folder, &sel) {
                unhide(store, &ids);
                return Ok(());
            }
            let pairs = c.uid_move(&imap::make_set(&uids), &dest_raw)?;
            let src_uid: HashMap<i64, i64> = ids.iter().filter_map(|id| store.summary(*id).map(|s| (s.uid, *id))).collect();
            let mut placed = HashSet::new();
            for (from, to) in pairs {
                if let Some(id) = src_uid.get(&(from as i64)) {
                    store.relocate(*id, dest, to as i64)?;
                    placed.insert(*id);
                }
            }
            // Without COPYUID the next sync of the destination brings them back.
            for id in ids {
                if !placed.contains(&id) {
                    store.delete_message(id)?;
                }
            }
            Ok(())
        }
        "expunge" => {
            let ids = ids_of(d, "ids");
            if let Some(raw) = folder_raw(store, folder) {
                if !uids.is_empty() {
                    let sel = c.select(&raw, None, false)?;
                    if renumbered(store, folder, &sel) {
                        unhide(store, &ids);
                        return Ok(());
                    }
                    let set = imap::make_set(&uids);
                    c.uid_store(&set, "+FLAGS.SILENT", &["\\Deleted"])?;
                    c.uid_expunge(&set)?;
                }
            }
            for id in ids {
                store.delete_message(id)?;
            }
            Ok(())
        }
        "append" => {
            let file = d["file"].as_str().unwrap_or("");
            let path = pending_dir(store).join(file);
            let Ok(raw) = std::fs::read(&path) else { return Ok(()) };
            let draft = d["draft"].as_i64();
            let draft_exists = |id: i64| store.conn.query_row("SELECT 1 FROM drafts WHERE id=?", [id], |_| Ok(())).is_ok();
            if draft.is_some_and(|id| !draft_exists(id)) {
                // Discarded or sent before its upload.
                let _ = std::fs::remove_file(&path);
                return Ok(());
            }
            let Some(dest_raw) = folder_raw(store, folder) else {
                keep_refused_upload(store, d, "The folder is gone.");
                return Ok(());
            };
            let flags = strs_of(d, "flags");
            let got = c.append(&dest_raw, &flags.iter().map(|s| s.as_str()).collect::<Vec<_>>(), Some(crate::util::now()), &raw)?;
            // Without UIDPLUS the server does not say where the draft is; it
            // is needed to replace it later.
            if let (None, Some(draft)) = (got, draft) {
                let msgid = crate::mime::parse(&raw).map(|p| p.message_id).unwrap_or_default();
                if !msgid.is_empty() && c.select(&dest_raw, None, false).is_ok() {
                    let found = c.uid_search(&format!("HEADER Message-ID {}", imap::quote(&format!("<{msgid}>"))))?;
                    if let Some(uid) = found.into_iter().max() {
                        let _ = store.conn.execute("UPDATE drafts SET server_folder=?1, server_uid=?2 WHERE id=?3", rusqlite::params![folder, uid, draft]);
                    }
                }
            }
            if let Some((_, uid)) = got {
                let (bits, kws) = store::flags_from_imap(&flags);
                let (id, _) = store.insert_message(&NewMessage {
                    account_id: account.id,
                    folder_id: folder,
                    uid: uid as i64,
                    flags: bits,
                    keywords: &kws,
                    size: raw.len() as i64,
                    internal_date: crate::util::now(),
                    modseq: 0,
                    raw: &raw,
                    full: true,
                })?;
                if let Some(draft) = draft {
                    let n = store.conn.execute("UPDATE drafts SET server_folder=?1, server_uid=?2 WHERE id=?3", rusqlite::params![folder, uid, draft]).unwrap_or(0);
                    if n == 0 {
                        // Discarded while it was being uploaded.
                        store.set_hidden(id, true)?;
                        store.push_op(account.id, "expunge", &json!({"folder": folder, "uids": [uid], "ids": [id]}))?;
                    }
                }
            }
            let _ = std::fs::remove_file(&path);
            Ok(())
        }
        "create_folder" => {
            let path = d["path"].as_str().unwrap_or("");
            match c.create(&imap::utf7_encode(path)) {
                Ok(()) => Ok(()),
                Err(e) if e.kind == ErrorKind::Refused && e.message.to_lowercase().contains("exist") => Ok(()),
                Err(e) => Err(e.into()),
            }
        }
        "delete_folder" => {
            let path = d["path"].as_str().unwrap_or("");
            c.delete(&imap::utf7_encode(path))?;
            Ok(())
        }
        "rename_folder" => {
            let from = d["from"].as_str().unwrap_or("");
            let to = d["to"].as_str().unwrap_or("");
            c.rename(&imap::utf7_encode(from), &imap::utf7_encode(to))?;
            Ok(())
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------- drafts

/// Saves a draft locally; the worker uploads it to the server's Drafts folder.
pub fn save_draft(store: &Store, draft_id: i64, draft: &crate::compose::Draft) -> Result<i64, String> {
    let data = serde_json::to_string(draft).map_err(|e| e.to_string())?;
    let now = crate::util::now();
    if draft_id > 0 && store.conn.execute("UPDATE drafts SET data=?1, updated=?2, uploaded=0, account_id=?3 WHERE id=?4", rusqlite::params![data, now, draft.account_id, draft_id]).map_err(|e| e.to_string())? > 0 {
        return Ok(draft_id);
    }
    store
        .conn
        .execute("INSERT INTO drafts(account_id, data, updated) VALUES(?1, ?2, ?3)", rusqlite::params![draft.account_id, data, now])
        .map_err(|e| e.to_string())?;
    Ok(store.conn.last_insert_rowid())
}

pub fn load_draft(store: &Store, draft_id: i64) -> Option<crate::compose::Draft> {
    let data: String = store.conn.query_row("SELECT data FROM drafts WHERE id=?", [draft_id], |r| r.get(0)).ok()?;
    serde_json::from_str(&data).ok()
}

/// Local drafts: (id, draft, updated).
pub fn drafts(store: &Store) -> Vec<(i64, crate::compose::Draft, i64)> {
    let mut st = match store.conn.prepare("SELECT id, data, updated FROM drafts ORDER BY updated DESC") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))
        .map(|rows| rows.flatten().filter_map(|(id, d, u)| serde_json::from_str(&d).ok().map(|d| (id, d, u))).collect())
        .unwrap_or_default()
}

/// Drops uploads of a draft that have not reached the server yet.
fn drop_queued_uploads(store: &Store, draft_id: i64) {
    let rows: Vec<(i64, String)> = match store.conn.prepare("SELECT id, coalesce(json_extract(data, '$.file'), '') FROM ops WHERE kind='append' AND json_extract(data, '$.draft')=?") {
        Ok(mut st) => st.query_map([draft_id], |r| Ok((r.get(0)?, r.get(1)?))).map(|r| r.flatten().collect()).unwrap_or_default(),
        Err(_) => return,
    };
    for (op, file) in rows {
        store.op_done(op);
        if !file.is_empty() {
            let _ = std::fs::remove_file(pending_dir(store).join(file));
        }
    }
}

/// Forgets a draft and removes its copy from the server.
pub fn discard_draft(store: &Store, draft_id: i64) -> Result<(), String> {
    let row: Option<(i64, i64)> = store
        .conn
        .query_row("SELECT server_folder, server_uid FROM drafts WHERE id=?", [draft_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .ok();
    if let Some((folder, uid)) = row {
        remove_server_draft(store, folder, uid)?;
        drop_queued_uploads(store, draft_id);
        // Attachment copies kept for the draft.
        if let Some(d) = load_draft(store, draft_id) {
            let dir = drafts_dir(store);
            for a in d.attachments {
                if a.path.starts_with(&dir) {
                    let _ = std::fs::remove_file(&a.path);
                }
            }
        }
    }
    store.conn.execute("DELETE FROM drafts WHERE id=?", [draft_id]).map(|_| ()).map_err(|e| e.to_string())
}

fn remove_server_draft(store: &Store, folder: i64, uid: i64) -> Result<(), String> {
    if folder > 0 && uid > 0 {
        // The draft may have moved to another account since: the copy is
        // removed where it is, never by its number somewhere else.
        let Some(account) = store.folder(folder).map(|f| f.account_id) else { return Ok(()) };
        let ids: Vec<i64> = store.message_by_uid(folder, uid).into_iter().collect();
        for id in &ids {
            store.set_hidden(*id, true)?;
        }
        store.push_op(account, "expunge", &json!({"folder": folder, "uids": [uid], "ids": ids}))?;
    }
    Ok(())
}

/// Where attachment copies for drafts are kept.
pub fn drafts_dir(store: &Store) -> PathBuf {
    store.dir.join("drafts")
}

/// Queues uploads for drafts changed since their last upload.
pub fn queue_draft_uploads(store: &Store, account: &Account) -> Result<usize, String> {
    let Some(folder) = store.folder_by_role(account.id, Role::Drafts) else { return Ok(0) };
    let rows: Vec<(i64, String, i64, i64)> = {
        let mut st = store
            .conn
            .prepare("SELECT id, data, server_folder, server_uid FROM drafts WHERE account_id=? AND uploaded=0 AND updated<=?")
            .map_err(|e| e.to_string())?;
        let r = st
            .query_map(rusqlite::params![account.id, crate::util::now()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .map_err(|e| e.to_string())?;
        r.flatten().collect()
    };
    let mut n = 0;
    for (id, data, old_folder, old_uid) in rows {
        let Ok(draft) = serde_json::from_str::<crate::compose::Draft>(&data) else { continue };
        let Ok(built) = crate::compose::build_draft(&draft, account, crate::util::now()) else { continue };
        drop_queued_uploads(store, id);
        let file = save_pending(store, &built.raw)?;
        store.push_op(account.id, "append", &json!({"folder": folder.id, "file": file, "flags": ["\\Draft", "\\Seen"], "draft": id}))?;
        remove_server_draft(store, old_folder, old_uid)?;
        // Edited in the meantime: uploaded again the next time.
        store
            .conn
            .execute("UPDATE drafts SET uploaded=(data=?2), server_folder=0, server_uid=0 WHERE id=?1", rusqlite::params![id, data])
            .map_err(|e| e.to_string())?;
        n += 1;
    }
    Ok(n)
}

// ---------------------------------------------------------------------- outbox
//
// States of an outbox row:
//   queued   waiting (send later, undo send, retry)
//   sending  picked up; the end of the message has not been sent yet, so it
//            cannot have been delivered: after a crash it is queued again
//   data     the end of the message is being sent: from here on the server
//            may have taken it
//   sent     the server took it
//   failed   refused, or too many attempts
//   unsure   it may have been sent ("data" after a crash, or the connection
//            broke at the end): the account's Sent folder is searched for
//            its Message-ID
//   ask      not found in Sent: the user decides (send again, or not)

#[derive(Clone, Debug, PartialEq)]
pub struct OutboxItem {
    pub id: i64,
    pub account_id: i64,
    pub subject: String,
    pub recipients: Vec<String>,
    pub send_at: i64,
    pub status: String,
    pub error: String,
    pub draft_id: i64,
}

/// Queues a built message. `send_at` in the future gives send-later and undo.
pub fn queue_send(store: &Store, account_id: i64, built: &crate::compose::Built, subject: &str, send_at: i64, draft_id: i64, reply_to_msg: i64, reply_kind: &str) -> Result<i64, String> {
    store
        .conn
        .execute(
            "INSERT INTO outbox(account_id, raw, recipients, send_at, created, subject, draft_id, reply_to_msg, reply_kind) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            rusqlite::params![account_id, built.raw, built.recipients.join(","), send_at, crate::util::now(), subject, draft_id, reply_to_msg, reply_kind],
        )
        .map_err(|e| e.to_string())?;
    let id = store.conn.last_insert_rowid();
    // A queued draft is no longer edited: do not upload it again.
    if draft_id > 0 {
        let _ = store.conn.execute("UPDATE drafts SET uploaded=1 WHERE id=?", [draft_id]);
    }
    Ok(id)
}

/// Takes a message back out of the outbox (undo send, cancel send-later).
/// Returns its draft id, so the composer can reopen it.
pub fn cancel_send(store: &Store, outbox_id: i64) -> Option<i64> {
    let draft: i64 = store.conn.query_row("SELECT draft_id FROM outbox WHERE id=? AND status IN ('queued','failed','ask')", [outbox_id], |r| r.get(0)).ok()?;
    // The sender thread may have picked the message up in the meantime: only
    // report success when this call really took it out of the queue.
    let removed = store.conn.execute("DELETE FROM outbox WHERE id=? AND status IN ('queued','failed','ask')", [outbox_id]).ok()?;
    if removed == 0 {
        return None;
    }
    if draft > 0 {
        let _ = store.conn.execute("UPDATE drafts SET uploaded=0 WHERE id=?", [draft]);
    }
    Some(draft)
}

/// Sends a failed message again, or one the user chose to send again
/// although it may already have gone out.
pub fn retry_send(store: &Store, outbox_id: i64) {
    let _ = store.conn.execute(
        "UPDATE outbox SET status='queued', send_at=?1, attempts=0, error='' WHERE id=?2 AND status IN ('failed','ask')",
        rusqlite::params![crate::util::now(), outbox_id],
    );
}

/// The user says a message that may have been sent did go out: it is not
/// sent again, and is handled as sent (a copy in Sent, the draft removed).
pub fn confirm_sent(store: &Store, outbox_id: i64) -> bool {
    let row: Option<(i64, Vec<u8>, String, i64, i64, String)> = store
        .conn
        .query_row("SELECT account_id, raw, recipients, draft_id, reply_to_msg, reply_kind FROM outbox WHERE id=? AND status='ask'", [outbox_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })
        .ok();
    let Some((account_id, raw, recipients, draft_id, reply_to, reply_kind)) = row else { return false };
    if store.conn.execute("UPDATE outbox SET status='sent', raw=x'' WHERE id=? AND status='ask'", [outbox_id]).unwrap_or(0) == 0 {
        return false;
    }
    if let Some(account) = store.account(account_id) {
        let to: Vec<String> = recipients.split(',').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
        after_sent(store, &account, &raw, draft_id, reply_to, &reply_kind, &to, true);
    }
    true
}

/// After a crash: a message that never reached the end of its data is
/// queued again; one that may have been delivered is checked first.
pub fn recover_outbox(store: &Store) {
    let _ = store.conn.execute("UPDATE outbox SET status='queued' WHERE status='sending'", []);
    let _ = store.conn.execute(
        "UPDATE outbox SET status='unsure', error='MailForge stopped while this message was being sent.' WHERE status='data'",
        [],
    );
}

/// Messages that may have been sent from accounts without IMAP (no Sent
/// folder on the server to look in): the user is asked straight away.
pub fn ask_unsure_without_imap(store: &Store) -> Vec<Event> {
    let rows: Vec<(i64, i64, String)> = match store.conn.prepare("SELECT id, account_id, subject FROM outbox WHERE status='unsure'") {
        Ok(mut st) => st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map(|r| r.flatten().collect()).unwrap_or_default(),
        Err(_) => return Vec::new(),
    };
    let mut events = Vec::new();
    for (id, account_id, subject) in rows {
        if store.account(account_id).is_some_and(|a| a.kind == Kind::Imap && a.enabled) {
            continue;
        }
        if store.conn.execute("UPDATE outbox SET status='ask' WHERE id=? AND status='unsure'", [id]).unwrap_or(0) == 1 {
            events.push(Event::SendUnsure { outbox: id, subject });
        }
    }
    events
}

/// Looks for messages that may have been sent in the account's Sent folder
/// (by Message-ID). Found: handled as sent. Not found: the user is asked.
pub fn check_unsure_sends(store: &Store, client: &mut Client, account: &Account) -> Result<Vec<Event>, SyncError> {
    let rows: Vec<(i64, Vec<u8>, String, String, i64, i64, String)> = {
        let Ok(mut st) = store.conn.prepare("SELECT id, raw, subject, recipients, draft_id, reply_to_msg, reply_kind FROM outbox WHERE account_id=? AND status='unsure'") else {
            return Ok(Vec::new());
        };
        st.query_map([account.id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))
            .map(|r| r.flatten().collect())
            .unwrap_or_default()
    };
    let mut events = Vec::new();
    for (id, raw, subject, recipients, draft_id, reply_to, reply_kind) in rows {
        let msgid = crate::mime::parse(&raw).map(|p| p.message_id).unwrap_or_default();
        let sent = store.folder_by_role(account.id, Role::Sent);
        let found = match (&sent, msgid.is_empty()) {
            (Some(folder), false) => {
                client.select(&raw_name(store, folder), None, true)?;
                !client.uid_search(&format!("HEADER Message-ID {}", imap::quote(&format!("<{msgid}>"))))?.is_empty()
            }
            _ => false,
        };
        if found {
            if store.conn.execute("UPDATE outbox SET status='sent', raw=x'' WHERE id=? AND status='unsure'", [id]).unwrap_or(0) == 1 {
                let to: Vec<String> = recipients.split(',').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
                // The copy is in Sent already.
                after_sent(store, account, &raw, draft_id, reply_to, &reply_kind, &to, false);
                events.push(Event::Sent { outbox: id, subject });
            }
        } else if store.conn.execute("UPDATE outbox SET status='ask' WHERE id=? AND status='unsure'", [id]).unwrap_or(0) == 1 {
            events.push(Event::SendUnsure { outbox: id, subject });
        }
    }
    Ok(events)
}

pub fn outbox(store: &Store) -> Vec<OutboxItem> {
    let mut st = match store.conn.prepare("SELECT id, account_id, subject, recipients, send_at, status, error, draft_id FROM outbox WHERE status<>'sent' ORDER BY send_at") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    st.query_map([], |r| {
        let rc: String = r.get(3)?;
        Ok(OutboxItem {
            id: r.get(0)?,
            account_id: r.get(1)?,
            subject: r.get(2)?,
            recipients: rc.split(',').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect(),
            send_at: r.get(4)?,
            status: r.get(5)?,
            error: r.get(6)?,
            draft_id: r.get(7)?,
        })
    })
    .map(|r| r.flatten().collect())
    .unwrap_or_default()
}

/// The envelope sender: the address the user chose in From, or the
/// account's own when the message is someone else's (a redirect).
fn envelope_sender(account: &Account, raw: &[u8]) -> String {
    let from = crate::mime::parse(raw).and_then(|p| p.from.map(|f| f.email)).unwrap_or_default();
    if account.addresses().contains(&from.to_lowercase()) {
        from
    } else {
        account.email()
    }
}

/// Sends every message that is due. Returns the events to report.
pub fn send_due(store: &Store, now: i64) -> Vec<Event> {
    let due: Vec<(i64, i64, Vec<u8>, String, String, i64, i64, i64, String)> = {
        let Ok(mut st) = store
            .conn
            .prepare("SELECT id, account_id, raw, recipients, subject, attempts, draft_id, reply_to_msg, reply_kind FROM outbox WHERE status='queued' AND send_at<=? ORDER BY send_at")
        else {
            return Vec::new();
        };
        st.query_map([now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?)))
            .map(|r| r.flatten().collect())
            .unwrap_or_default()
    };
    let mut events = Vec::new();
    for (id, account_id, raw, recipients, subject, attempts, draft_id, reply_to, reply_kind) in due {
        let Some(account) = store.account(account_id) else {
            let _ = store.conn.execute("UPDATE outbox SET status='failed', error='The account was removed.' WHERE id=?", [id]);
            continue;
        };
        // Claim the message. If Undo took it out (or changed it) since the
        // list was read, it must not be sent.
        let claimed = store.conn.execute("UPDATE outbox SET status='sending' WHERE id=? AND status='queued' AND send_at<=?", rusqlite::params![id, now]).unwrap_or(0);
        if claimed == 0 {
            continue;
        }
        let to: Vec<String> = recipients.split(',').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
        let from = envelope_sender(&account, &raw);
        // Recorded before the end of the message goes out: if MailForge stops
        // after this, the message may have been delivered and is not sent
        // again by itself.
        let mut commit = || store.conn.execute("UPDATE outbox SET status='data' WHERE id=? AND status='sending'", [id]).unwrap_or(0) == 1;
        let result = smtp_credentials(store, &account)
            .map_err(|e| crate::smtp::SendError { kind: if e.auth { crate::smtp::SendErrorKind::Auth } else { crate::smtp::SendErrorKind::Temporary }, message: e.message })
            .and_then(|creds| crate::smtp::send_tracked(&account.outgoing, &creds, &from, &to, &raw, &mut commit));
        match result {
            Ok(()) => {
                let _ = store.conn.execute("UPDATE outbox SET status='sent', raw=x'' WHERE id=?", [id]);
                after_sent(store, &account, &raw, draft_id, reply_to, &reply_kind, &to, true);
                events.push(Event::Sent { outbox: id, subject });
            }
            Err(e) if e.kind == crate::smtp::SendErrorKind::Unknown => {
                // Checked against the Sent folder by the account's worker
                // (or the user is asked) instead of being sent twice.
                let status = if account.kind == Kind::Imap { "unsure" } else { "ask" };
                let _ = store.conn.execute("UPDATE outbox SET status=?1, error=?2 WHERE id=?3", rusqlite::params![status, e.message, id]);
                if status == "ask" {
                    events.push(Event::SendUnsure { outbox: id, subject });
                }
            }
            Err(e) => {
                // About two days of trying before giving up.
            let retry = e.kind == crate::smtp::SendErrorKind::Temporary && attempts < 200;
                if retry {
                    let wait = (60 * (1 << attempts.clamp(0, 4))).min(900);
                    let _ = store.conn.execute(
                        "UPDATE outbox SET status='queued', attempts=attempts+1, error=?1, send_at=?2 WHERE id=?3",
                        rusqlite::params![e.message, now + wait, id],
                    );
                } else {
                    let _ = store.conn.execute("UPDATE outbox SET status='failed', attempts=attempts+1, error=?1 WHERE id=?2", rusqlite::params![e.message, id]);
                }
                // Reported once when it waits, and again when it is given up.
                if !retry || attempts == 0 {
                    events.push(Event::SendFailed { outbox: id, subject, message: e.message, retry });
                }
            }
        }
    }
    // Keep sent rows for a day (they show nothing; the raw bytes are gone).
    let _ = store.conn.execute("DELETE FROM outbox WHERE status='sent' AND send_at<?", [now - 86400]);
    events
}

#[allow(clippy::too_many_arguments)]
fn after_sent(store: &Store, account: &Account, raw: &[u8], draft_id: i64, reply_to: i64, reply_kind: &str, to: &[String], copy_to_sent: bool) {
    // A copy in Sent (servers like Gmail keep one themselves).
    if copy_to_sent && !account.server_saves_sent && account.kind == Kind::Imap {
        if let Ok(sent) = crate::actions::role_folder(store, account.id, Role::Sent) {
            if let Ok(file) = save_pending(store, raw) {
                let _ = store.push_op(account.id, "append", &json!({"folder": sent, "file": file, "flags": ["\\Seen"]}));
            }
        }
    } else if copy_to_sent && account.kind != Kind::Imap {
        if let Some(sent) = crate::actions::local_folder(store, account.id, Role::Sent) {
            let uid = store.max_uid(sent) + 1;
            let _ = store.insert_message(&NewMessage { account_id: account.id, folder_id: sent, uid, flags: store::SEEN, keywords: &[], size: raw.len() as i64, internal_date: crate::util::now(), modseq: 0, raw, full: true });
        }
    }
    if reply_to > 0 {
        let bit = if reply_kind == "Forward" { store::FORWARDED } else { store::ANSWERED };
        let _ = crate::actions::set_flag(store, &[reply_to], bit, true);
    }
    if draft_id > 0 {
        let _ = discard_draft(store, draft_id);
    }
    if let Some(p) = crate::mime::parse(raw) {
        for m in p.to.iter().chain(p.cc.iter()).chain(p.bcc.iter()) {
            store.note_recipient(&m.email, &m.name);
        }
    }
    let _ = to;
}

// ---------------------------------------------------------------------- workers

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Sync everything now.
    SyncAll,
    /// Replay queued operations soon (the user did something).
    Flush,
    /// Sync this folder now (the user opened it).
    SyncFolder(i64),
    Stop,
}

struct Worker {
    tx: Sender<Command>,
    poke: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

/// Runs the account workers and the outbox.
pub struct Engine {
    dir: PathBuf,
    notifier: Notifier,
    workers: Mutex<HashMap<i64, Worker>>,
    stop: Arc<AtomicBool>,
    outbox_poke: Arc<AtomicBool>,
    outbox_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Set while the machine is offline or the user paused syncing.
    pub paused: Arc<AtomicBool>,
}

impl Engine {
    pub fn new(dir: &Path, notifier: Notifier) -> Engine {
        Engine {
            dir: dir.to_path_buf(),
            notifier,
            workers: Mutex::new(HashMap::new()),
            stop: Arc::new(AtomicBool::new(false)),
            outbox_poke: Arc::new(AtomicBool::new(false)),
            outbox_thread: Mutex::new(None),
            paused: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Starts (or restarts) the worker for every enabled account, and the outbox.
    pub fn start(&self, accounts: &[Account]) {
        for a in accounts {
            self.restart_account(a);
        }
        let mut ot = self.outbox_thread.lock().unwrap_or_else(|p| p.into_inner());
        if ot.is_none() {
            let dir = self.dir.clone();
            let n = self.notifier.clone();
            let stop = self.stop.clone();
            let poke = self.outbox_poke.clone();
            let paused = self.paused.clone();
            *ot = Some(std::thread::Builder::new().name("outbox".into()).spawn(move || outbox_loop(&dir, n, stop, poke, paused)).expect("thread"));
        }
    }

    pub fn restart_account(&self, a: &Account) {
        self.stop_account(a.id);
        if !a.enabled || a.kind == Kind::Local {
            return;
        }
        let (tx, rx) = channel();
        let poke = Arc::new(AtomicBool::new(false));
        let dir = self.dir.clone();
        let n = self.notifier.clone();
        let stop = self.stop.clone();
        let p2 = poke.clone();
        let paused = self.paused.clone();
        let id = a.id;
        let handle = std::thread::Builder::new()
            .name(format!("sync-{id}"))
            .spawn(move || worker_loop(&dir, id, rx, p2, stop, paused, n))
            .expect("thread");
        self.workers.lock().unwrap_or_else(|p| p.into_inner()).insert(a.id, Worker { tx, poke, handle: Some(handle) });
    }

    pub fn stop_account(&self, id: i64) {
        let w = self.workers.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
        if let Some(mut w) = w {
            let _ = w.tx.send(Command::Stop);
            w.poke.store(true, Ordering::SeqCst);
            // Do not wait long: the thread finishes on its own.
            if let Some(h) = w.handle.take() {
                let started = Instant::now();
                while !h.is_finished() && started.elapsed() < Duration::from_secs(3) {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    pub fn command(&self, account: i64, c: Command) {
        if let Some(w) = self.workers.lock().unwrap_or_else(|p| p.into_inner()).get(&account) {
            let _ = w.tx.send(c);
            w.poke.store(true, Ordering::SeqCst);
        }
    }

    pub fn command_all(&self, c: Command) {
        for w in self.workers.lock().unwrap_or_else(|p| p.into_inner()).values() {
            let _ = w.tx.send(c.clone());
            w.poke.store(true, Ordering::SeqCst);
        }
    }

    /// Wakes the outbox (a message was queued or cancelled).
    pub fn poke_outbox(&self) {
        self.outbox_poke.store(true, Ordering::SeqCst);
    }

    /// Downloads a message body on a separate connection.
    pub fn fetch_body(&self, id: i64) {
        let dir = self.dir.clone();
        let n = self.notifier.clone();
        let _ = std::thread::Builder::new().name("body".into()).spawn(move || {
            let r = Store::open(&dir).map_err(SyncError::from).and_then(|s| {
                let row = s.message(id).ok_or_else(|| SyncError::from("The message is gone.".to_string()))?;
                let a = s.account(row.summary.account_id).ok_or_else(|| SyncError::from("The account is gone.".to_string()))?;
                fetch_body(&s, &a, id)
            });
            n.send(match r {
                Ok(()) => Event::BodyReady { id },
                Err(e) => Event::BodyFailed { id, message: e.message },
            });
        });
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let ids: Vec<i64> = self.workers.lock().unwrap_or_else(|p| p.into_inner()).keys().copied().collect();
        for id in ids {
            self.stop_account(id);
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn outbox_loop(dir: &Path, n: Notifier, stop: Arc<AtomicBool>, poke: Arc<AtomicBool>, paused: Arc<AtomicBool>) {
    let Ok(store) = Store::open(dir) else { return };
    // Messages left "sending" by a crash are sent again; those that may
    // already have gone out are checked first.
    recover_outbox(&store);
    while !stop.load(Ordering::Relaxed) {
        // Accounts without IMAP have no Sent folder on the server to check.
        for e in ask_unsure_without_imap(&store) {
            n.send(e);
        }
        if !paused.load(Ordering::Relaxed) {
            for e in send_due(&store, crate::util::now()) {
                n.send(e);
            }
        }
        for _ in 0..10 {
            if stop.load(Ordering::Relaxed) || poke.swap(false, Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// What a round did, also when it ended early.
#[derive(Debug, Default)]
pub struct Round {
    /// New Inbox mail that is still in the Inbox after the rules ran.
    pub kept: Vec<i64>,
    /// Older mail was still being downloaded: nothing to notify about.
    pub backfill: bool,
    /// Folders the server refused to open, with its answer.
    pub refused: Vec<(String, String)>,
    pub error: Option<SyncError>,
}

/// One full round: operations, folder list, folders, bodies, drafts.
/// Returns the new Inbox mail, or the first error.
pub fn sync_account(store: &Store, client: &mut Client, account: &Account, only: Option<i64>, n: &dyn Fn(Event)) -> Result<Vec<i64>, SyncError> {
    let r = sync_round(store, client, account, only, n);
    match r.error {
        Some(e) => Err(e),
        None => Ok(r.kept),
    }
}

/// Like [`sync_account`], but says what was done before an error. New mail
/// always goes through the rules and the junk filter, even if the
/// connection breaks later in the round.
pub fn sync_round(store: &Store, client: &mut Client, account: &Account, only: Option<i64>, n: &dyn Fn(Event)) -> Round {
    let mut round = Round::default();
    let mut new_inbox = Vec::new();
    let r = sync_folders(store, client, account, only, n, &mut round, &mut new_inbox);
    // Rules, blocked senders and the junk filter for new Inbox mail.
    round.kept = crate::rules::apply_new(store, account, &new_inbox);
    // The rules may have queued moves: do them now.
    round.error = r.and_then(|_| replay_ops(store, client, account, n).map(|_| ())).err();
    round
}

fn sync_folders(store: &Store, client: &mut Client, account: &Account, only: Option<i64>, n: &dyn Fn(Event), round: &mut Round, new_inbox: &mut Vec<i64>) -> Result<(), SyncError> {
    let mut account = account.clone();
    if client.has("X-GM-EXT-1") && !account.server_saves_sent {
        account.server_saves_sent = true;
        let _ = store.save_account(&mut account);
    }
    queue_draft_uploads(store, &account)?;
    replay_ops(store, client, &account, n)?;
    for e in check_unsure_sends(store, client, &account)? {
        n(e);
    }
    if only.is_none() || store.folders(account.id).is_empty() {
        for r in sync_folder_list(store, client, &account)? {
            n(Event::FolderRemoved { account: account.id, folder: r.name, kept: r.kept, to: r.to });
        }
    }
    let mut folders: Vec<Folder> = store.folders(account.id).into_iter().filter(|f| f.sync && !f.noselect).collect();
    if let Some(id) = only {
        folders.retain(|f| f.id == id || f.role == Role::Inbox);
    }
    // The Inbox first.
    folders.sort_by_key(|f| if f.role == Role::Inbox { 0 } else { 1 });
    let mut opened = Vec::new();
    for f in &folders {
        n(Event::Status { account: account.id, text: format!("Checking {}", f.name()) });
        let mut found = FolderResult::default();
        let r = sync_folder_into(store, client, &account, f, n, &mut found);
        if f.role == Role::Inbox {
            new_inbox.extend(found.new_ids);
            round.backfill |= found.backfill;
        }
        match r {
            Ok(()) => opened.push(f),
            // One folder the server will not open must not keep the others
            // from being checked.
            Err(e) if e.refused => round.refused.push((f.name(), e.message)),
            Err(e) => return Err(e),
        }
    }
    for f in opened {
        match fetch_missing_bodies(store, client, &account, f, 100) {
            Err(e) if !e.refused => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// What the window asked a worker to do since it last looked.
#[derive(Default)]
struct Asked {
    stop: bool,
    all: bool,
    folder: Option<i64>,
}

fn read_commands(rx: &Receiver<Command>) -> Asked {
    let mut a = Asked::default();
    loop {
        match rx.try_recv() {
            Ok(Command::Stop) => a.stop = true,
            Ok(Command::SyncAll) => a.all = true,
            Ok(Command::SyncFolder(id)) => a.folder = Some(id),
            Ok(Command::Flush) => {}
            Err(_) => return a,
        }
    }
}

/// Time left until the next full round; `last` is empty before the first
/// one (and after "Check mail").
fn until_full(last: Option<Instant>, every: Duration) -> Duration {
    last.map(|t| every.saturating_sub(t.elapsed())).unwrap_or(Duration::ZERO)
}

/// Unread new mail to notify about.
fn unread_of(store: &Store, kept: Vec<i64>) -> Vec<i64> {
    kept.into_iter().filter(|id| store.summary(*id).is_some_and(|s| !s.seen())).collect()
}

fn worker_loop(dir: &Path, account_id: i64, rx: Receiver<Command>, poke: Arc<AtomicBool>, stop: Arc<AtomicBool>, paused: Arc<AtomicBool>, n: Notifier) {
    let Ok(store) = Store::open(dir) else { return };
    let mut backoff = 15u64;
    let mut last_full: Option<Instant> = None;
    let mut only: Option<i64> = None;
    let mut first = true;
    let mut told_refused: Vec<String> = Vec::new();
    // Waits, then reads the commands; true when the worker must end.
    macro_rules! pause {
        ($d:expr) => {{
            let ended = wait(&poke, &stop, $d);
            let a = read_commands(&rx);
            if a.all {
                last_full = None;
            }
            only = a.folder.or(only);
            ended || a.stop
        }};
    }
    'outer: loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Some(account) = store.account(account_id) else { break };
        if paused.load(Ordering::Relaxed) {
            if pause!(Duration::from_secs(5)) {
                break;
            }
            continue;
        }
        let every = Duration::from_secs(account.sync.interval_minutes.max(1) as u64 * 60);
        if account.kind == Kind::Pop3 {
            let mut ids = Vec::new();
            let r = crate::pop3::sync_into(&store, &account, &mut ids);
            // Whatever arrived before an error goes through the rules too.
            let unread = unread_of(&store, crate::rules::apply_new(&store, &account, &ids));
            if !unread.is_empty() && !first {
                n.send(Event::NewMail { account: account_id, ids: unread });
            }
            let mut delay = every;
            match r {
                Ok(()) => {
                    first = false;
                    backoff = 15;
                    n.send(Event::Synced { account: account_id });
                }
                Err(e) => {
                    if e.transient {
                        delay = every.min(Duration::from_secs(backoff));
                        backoff = (backoff * 2).min(600);
                    }
                    n.send(Event::Error { account: account_id, message: e.message, auth: e.auth });
                }
            }
            if pause!(delay) {
                break;
            }
            continue;
        }
        n.send(Event::Status { account: account_id, text: "Connecting".into() });
        let mut client = match connect(&store, &account) {
            Ok(c) => c,
            Err(e) => {
                n.send(Event::Error { account: account_id, message: e.message.clone(), auth: e.auth });
                let delay = if e.auth { 3600 } else { backoff };
                backoff = (backoff * 2).min(600);
                if pause!(Duration::from_secs(delay)) {
                    break;
                }
                continue;
            }
        };
        // Connected: sync, then wait in IDLE, until an error drops the connection.
        loop {
            let full = only.is_none() && until_full(last_full, every).is_zero();
            let scope = if full { None } else { Some(only.unwrap_or(0)) };
            let r = sync_round(&store, &mut client, &account, scope, &|e| n.send(e));
            let unread = unread_of(&store, r.kept);
            if !unread.is_empty() && !first && !r.backfill {
                n.send(Event::NewMail { account: account_id, ids: unread });
            }
            if let Some(e) = r.error {
                n.send(Event::Error { account: account_id, message: e.message.clone(), auth: e.auth });
                client.logout();
                let delay = if e.auth { 3600 } else { backoff };
                backoff = (backoff * 2).min(600);
                if pause!(Duration::from_secs(delay)) {
                    break 'outer;
                }
                continue 'outer;
            }
            backoff = 15;
            if full {
                last_full = Some(Instant::now());
            }
            first = false;
            n.send(Event::Synced { account: account_id });
            for (folder, why) in r.refused {
                // Said once, not every few minutes.
                if !told_refused.contains(&folder) {
                    n.send(Event::Notice { message: format!("{}: the server did not open the folder \"{folder}\": {why}", account.name) });
                    told_refused.push(folder);
                }
            }
            // Wait for news.
            let max = until_full(last_full, every).clamp(Duration::from_secs(5), Duration::from_secs(25 * 60));
            let idle_result = if account.sync.idle && client.has("IDLE") {
                match store.folder_by_role(account.id, Role::Inbox) {
                    Some(inbox) => client.select(&raw_name(&store, &inbox), None, false).map_err(SyncError::from).and_then(|sel| {
                        // Mail that arrived between the sync and now.
                        let fresh = store.folder(inbox.id).unwrap_or(inbox);
                        if sel.uidnext > 0 && sel.uidnext as i64 != fresh.uidnext {
                            Ok(IdleEnd::Changed)
                        } else {
                            client.idle(max, &poke).map_err(SyncError::from)
                        }
                    }),
                    None => Ok(if wait(&poke, &stop, max) { IdleEnd::Stopped } else { IdleEnd::Timeout }),
                }
            } else {
                Ok(if wait(&poke, &stop, max) { IdleEnd::Stopped } else { IdleEnd::Timeout })
            };
            if stop.load(Ordering::Relaxed) {
                client.logout();
                break 'outer;
            }
            poke.store(false, Ordering::SeqCst);
            let asked = read_commands(&rx);
            if asked.stop {
                client.logout();
                break 'outer;
            }
            if asked.all {
                last_full = None;
            }
            only = asked.folder;
            match idle_result {
                Ok(IdleEnd::Changed) => {
                    client.take_pending();
                }
                Ok(_) => {}
                Err(e) => {
                    client.logout();
                    if e.transient {
                        // Reconnect quietly.
                        continue 'outer;
                    }
                    n.send(Event::Error { account: account_id, message: e.message, auth: e.auth });
                    let delay = Duration::from_secs(backoff);
                    backoff = (backoff * 2).min(600);
                    if pause!(delay) {
                        break 'outer;
                    }
                    continue 'outer;
                }
            }
        }
    }
}

/// Sleeps until the time is up, a poke arrives (false) or the app stops (true).
fn wait(poke: &AtomicBool, stop: &AtomicBool, d: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < d {
        if stop.load(Ordering::Relaxed) {
            return true;
        }
        if poke.swap(false, Ordering::SeqCst) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    stop.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{Identity, Security, Server};
    use crate::testserver::{FakeOptions, FakeServer};

    const ALICE: &str = "alice@example.test";

    fn mail(n: u32, subject: &str) -> Vec<u8> {
        format!("From: Bob <bob@example.test>\r\nTo: Alice <alice@example.test>\r\nSubject: {subject}\r\nMessage-ID: <m{n}@example.test>\r\nDate: Sat, 05 Dec 2026 10:{:02}:00 +0000\r\n\r\nHello {n}\r\n", n % 60).into_bytes()
    }

    fn setup(opts: FakeOptions) -> (FakeServer, Store, Account) {
        let srv = FakeServer::start(opts);
        srv.add_user(ALICE, "pw");
        for (f, u) in [("Sent", "\\Sent"), ("Drafts", "\\Drafts"), ("Trash", "\\Trash"), ("Archive", "\\Archive"), ("Junk", "\\Junk")] {
            srv.add_folder(ALICE, f, Some(u));
        }
        srv.add_folder(ALICE, "Projects/&BqkGJwYx-", None);
        let store = Store::open_temp("sync").unwrap();
        let local = |port| Server { host: "127.0.0.1".into(), port, security: Security::Plain, username: ALICE.into(), ..Default::default() };
        let mut a = Account {
            name: "Test".into(),
            incoming: local(srv.imap_port),
            outgoing: local(srv.smtp_port),
            identities: vec![Identity { name: "Alice".into(), email: ALICE.into(), ..Default::default() }],
            ..Default::default()
        };
        store.save_account(&mut a).unwrap();
        store.set_secret(&a.secret_key("password"), "pw").unwrap();
        (srv, store, a)
    }

    fn round(store: &Store, a: &Account) -> Vec<i64> {
        let mut c = connect(store, a).expect("connect");
        if std::env::var("MF_TRACE").is_ok() {
            c.log = Some(Box::new(|l| eprintln!("{l}")));
        }
        let r = sync_account(store, &mut c, a, None, &|_| {}).expect("sync");
        c.logout();
        r
    }

    fn inbox(store: &Store, a: &Account) -> Folder {
        store.folder_by_role(a.id, Role::Inbox).unwrap()
    }

    fn scenario(opts: FakeOptions) {
        let (srv, store, a) = setup(opts);
        for i in 1..=3 {
            srv.deliver(ALICE, "INBOX", &mail(i, &format!("Message {i}")), if i == 1 { &["\\Seen"] } else { &[] });
        }
        // Initial sync.
        let new = round(&store, &a);
        assert_eq!(new.len(), 3);
        let names: Vec<String> = store.folders(a.id).iter().map(|f| f.path.clone()).collect();
        assert!(names.contains(&"Projects/کار".to_string()), "{names:?}");
        assert_eq!(store.folder_by_role(a.id, Role::Sent).unwrap().path, "Sent");
        let ib = inbox(&store, &a);
        assert_eq!(ib.total, 3);
        assert_eq!(ib.unread, 2);
        assert!(round(&store, &a).is_empty(), "nothing new");

        // Server-side changes: new mail, flag change, expunge.
        let uids: Vec<u32> = srv.messages(ALICE, "INBOX").iter().map(|m| m.uid).collect();
        srv.set_flags(ALICE, "INBOX", uids[1], &["\\Seen", "\\Flagged", "project"]);
        srv.expunge_uid(ALICE, "INBOX", uids[2]);
        srv.deliver(ALICE, "INBOX", &mail(4, "Message 4"), &[]);
        let new = round(&store, &a);
        assert_eq!(new.len(), 1);
        let ib = inbox(&store, &a);
        assert_eq!(ib.total, 3);
        let m2 = store.summary(store.message_by_uid(ib.id, uids[1] as i64).unwrap()).unwrap();
        assert!(m2.seen() && m2.flagged());
        assert_eq!(m2.keywords, vec!["project"]);
        assert!(store.message_by_uid(ib.id, uids[2] as i64).is_none(), "expunged on the server");

        // Local actions reach the server.
        let m4 = new[0];
        crate::actions::mark_read(&store, &[m4], true).unwrap();
        crate::actions::set_tag(&store, &[m4], "urgent", true).unwrap();
        round(&store, &a);
        let srv4 = srv.messages(ALICE, "INBOX").into_iter().find(|m| String::from_utf8_lossy(&m.raw).contains("Message 4")).unwrap();
        assert!(srv4.flags.iter().any(|f| f == "\\Seen") && srv4.flags.iter().any(|f| f == "urgent"), "{:?}", srv4.flags);

        // Move, with the new UID reported by the server.
        let archive = store.folder_by_role(a.id, Role::Archive).unwrap();
        crate::actions::archive(&store, &[m4]).unwrap();
        assert_eq!(store.list(&store::View::Folder(ib.id), Default::default(), false, 100).len(), 2, "hidden at once");
        round(&store, &a);
        assert_eq!(srv.messages(ALICE, "Archive").len(), 1);
        assert_eq!(srv.messages(ALICE, "INBOX").len(), 2);
        let moved = store.summary(m4).expect("same local message after the move");
        assert_eq!(moved.folder_id, archive.id);
        assert_eq!(moved.uid, srv.messages(ALICE, "Archive")[0].uid as i64);

        // Delete goes to Trash; deleting in Trash removes it for good.
        crate::actions::delete(&store, &[m4]).unwrap();
        round(&store, &a);
        assert_eq!(srv.messages(ALICE, "Trash").len(), 1);
        let in_trash = store.list(&store::View::Folder(store.folder_by_role(a.id, Role::Trash).unwrap().id), Default::default(), false, 10);
        assert_eq!(in_trash.len(), 1);
        crate::actions::delete(&store, &[in_trash[0].id]).unwrap();
        round(&store, &a);
        assert!(srv.messages(ALICE, "Trash").is_empty());

        // Folders.
        let f = crate::actions::create_folder(&store, a.id, None, "Receipts").unwrap();
        round(&store, &a);
        assert!(srv.folders(ALICE).contains(&"Receipts".to_string()));
        crate::actions::rename_folder(&store, store.folder_by_path(a.id, "Receipts").map(|x| x.id).unwrap_or(f), "Bills").unwrap();
        round(&store, &a);
        assert!(srv.folders(ALICE).contains(&"Bills".to_string()));

        // UIDVALIDITY change: the folder is fetched again.
        srv.set_uidvalidity(ALICE, "INBOX", 999);
        round(&store, &a);
        let ib = inbox(&store, &a);
        assert_eq!(ib.uidvalidity, 999);
        assert_eq!(ib.total, 2);
    }

    #[test]
    fn sync_with_qresync() {
        scenario(FakeOptions::default());
    }

    #[test]
    fn sync_with_condstore_only() {
        scenario(FakeOptions { qresync: false, ..Default::default() });
    }

    #[test]
    fn sync_with_a_basic_server() {
        scenario(FakeOptions { qresync: false, condstore: false, move_ext: false, uidplus: false, literal_plus: false, ..Default::default() });
    }

    #[test]
    fn big_messages_wait_until_opened() {
        let (srv, store, mut a) = setup(FakeOptions::default());
        a.sync.download = Download::UpTo(1);
        store.save_account(&mut a).unwrap();
        let big = format!("From: bob@example.test\r\nSubject: big\r\n\r\n{}\r\n", "x".repeat(4000));
        srv.deliver(ALICE, "INBOX", big.as_bytes(), &[]);
        srv.deliver(ALICE, "INBOX", &mail(1, "small"), &[]);
        let ids = round(&store, &a);
        assert_eq!(ids.len(), 2);
        let big_id = ids.iter().copied().find(|id| store.summary(*id).unwrap().subject == "big").unwrap();
        assert!(store.raw(big_id).is_none(), "headers only");
        assert_eq!(store.summary(big_id).unwrap().subject, "big");
        fetch_body(&store, &a, big_id).unwrap();
        assert!(String::from_utf8_lossy(&store.raw(big_id).unwrap()).contains("xxxx"));
        assert!(!store.summary(big_id).unwrap().seen(), "peeking does not mark read");
    }

    #[test]
    fn drafts_and_sending() {
        let (srv, store, a) = setup(FakeOptions::default());
        srv.add_user("bob@example.test", "pw");
        round(&store, &a);
        let mut d = crate::compose::new_draft(&a, 0);
        d.subject = "Plans".into();
        d.text = "first version".into();
        let draft_id = save_draft(&store, 0, &d).unwrap();
        round(&store, &a);
        let on_server = srv.messages(ALICE, "Drafts");
        assert_eq!(on_server.len(), 1);
        assert!(on_server[0].flags.iter().any(|f| f == "\\Draft"));
        d.text = "second version".into();
        d.to = "Bob <bob@example.test>".into();
        save_draft(&store, draft_id, &d).unwrap();
        round(&store, &a);
        let on_server = srv.messages(ALICE, "Drafts");
        assert_eq!(on_server.len(), 1, "the old copy is replaced");
        assert!(String::from_utf8_lossy(&on_server[0].raw).contains("second version"));

        // Undo send: queued for later, then taken back.
        let built = crate::compose::build(&d, &a, crate::util::now(), None).unwrap();
        let ob = queue_send(&store, a.id, &built, &d.subject, crate::util::now() + 30, draft_id, 0, "").unwrap();
        assert!(send_due(&store, crate::util::now()).is_empty(), "not due yet");
        assert_eq!(cancel_send(&store, ob), Some(draft_id));
        assert!(outbox(&store).is_empty());

        // Send now.
        let ob = queue_send(&store, a.id, &built, &d.subject, crate::util::now(), draft_id, 0, "").unwrap();
        let ev = send_due(&store, crate::util::now());
        assert_eq!(ev, vec![Event::Sent { outbox: ob, subject: "Plans".into() }]);
        assert_eq!(srv.sent().len(), 1);
        assert_eq!(srv.messages("bob@example.test", "INBOX").len(), 1);
        round(&store, &a);
        assert_eq!(srv.messages(ALICE, "Sent").len(), 1, "a copy in Sent");
        assert!(srv.messages(ALICE, "Drafts").is_empty(), "the draft is gone");
        assert!(load_draft(&store, draft_id).is_none());
        let sent_local = store.folder_by_role(a.id, Role::Sent).unwrap();
        assert_eq!(sent_local.total, 1);
        assert_eq!(store.suggest("bo", 5).first().map(|x| x.1.clone()), Some("bob@example.test".into()));
    }

    /// Without UIDPLUS a move ends in a plain EXPUNGE. A message that another
    /// mail program only marked as deleted must survive it.
    #[test]
    fn move_without_uidplus_keeps_other_programs_deleted_mail() {
        let (srv, store, a) = setup(FakeOptions { move_ext: false, uidplus: false, qresync: false, condstore: false, ..FakeOptions::default() });
        for i in 1..=3 {
            srv.deliver(ALICE, "INBOX", &mail(i, &format!("Message {i}")), &[]);
        }
        round(&store, &a);
        let uids: Vec<u32> = srv.messages(ALICE, "INBOX").iter().map(|m| m.uid).collect();
        // Another program marks message 2 as deleted but does not expunge.
        srv.set_flags(ALICE, "INBOX", uids[1], &["\\Deleted"]);
        let ib = inbox(&store, &a);
        let m1 = store.message_by_uid(ib.id, uids[0] as i64).unwrap();
        crate::actions::archive(&store, &[m1]).unwrap();
        round(&store, &a);
        let left = srv.messages(ALICE, "INBOX");
        assert_eq!(srv.messages(ALICE, "Archive").len(), 1, "moved");
        assert_eq!(left.len(), 2, "only the moved message left the Inbox: {:?}", left.iter().map(|m| (m.uid, m.flags.clone())).collect::<Vec<_>>());
        let kept = left.iter().find(|m| m.uid == uids[1]).expect("the other program's message is still there");
        assert!(kept.flags.iter().any(|f| f == "\\Deleted"), "and still marked as deleted");
    }

    /// Undo send races the sender thread: whatever the timing, a message whose
    /// undo succeeded must never reach the server, and one whose undo failed
    /// must have been sent.
    #[test]
    fn undo_send_never_sends_a_cancelled_message() {
        let (srv, store, a) = setup(FakeOptions::default());
        let mut d = crate::compose::new_draft(&a, 0);
        d.to = "bob@example.test".into();
        let other = Store::open(&store.dir).unwrap();
        let mut cancelled = 0;
        let rounds = 40;
        for i in 0..rounds {
            d.subject = format!("race {i}");
            let built = crate::compose::build(&d, &a, crate::util::now(), None).unwrap();
            let ob = queue_send(&store, a.id, &built, &d.subject, crate::util::now(), 0, 0, "").unwrap();
            let dir = store.dir.clone();
            let sender = std::thread::spawn(move || {
                let s = Store::open(&dir).unwrap();
                send_due(&s, crate::util::now())
            });
            if i % 3 != 0 {
                std::thread::sleep(Duration::from_micros(200 * (i % 7) as u64));
            }
            if cancel_send(&other, ob).is_some() {
                cancelled += 1;
            }
            sender.join().unwrap();
        }
        let sent: Vec<String> = srv.sent().iter().map(|e| String::from_utf8_lossy(&e.data).to_string()).collect();
        assert_eq!(sent.len() + cancelled, rounds, "{cancelled} cancelled, {} sent", sent.len());
    }

    #[test]
    fn failed_sends_are_kept() {
        let (_srv, store, a) = setup(FakeOptions::default());
        store.set_secret(&a.secret_key("password"), "wrong").unwrap();
        let mut d = crate::compose::new_draft(&a, 0);
        d.to = "bob@example.test".into();
        let built = crate::compose::build(&d, &a, 0, None).unwrap();
        let ob = queue_send(&store, a.id, &built, "x", 0, 0, 0, "").unwrap();
        let ev = send_due(&store, crate::util::now());
        assert!(matches!(&ev[0], Event::SendFailed { outbox, .. } if *outbox == ob));
        let items = outbox(&store);
        assert_eq!(items[0].status, "failed");
        retry_send(&store, ob);
        assert_eq!(outbox(&store)[0].status, "queued");
    }

    #[test]
    fn idle_notices_new_mail() {
        let (srv, store, a) = setup(FakeOptions::default());
        round(&store, &a);
        let mut c = connect(&store, &a).unwrap();
        c.select("INBOX", None, false).unwrap();
        let stop = AtomicBool::new(false);
        let user = ALICE.to_string();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(400));
                srv.deliver(&user, "INBOX", &mail(9, "pushed"), &[]);
            });
            let end = c.idle(Duration::from_secs(10), &stop).unwrap();
            assert_eq!(end, IdleEnd::Changed);
        });
        let r = sync_folder(&store, &mut c, &a, &inbox(&store, &a), &|_| {}).unwrap();
        assert_eq!(r.new_ids.len(), 1);
    }

    #[test]
    fn engine_runs_end_to_end() {
        let (srv, store, a) = setup(FakeOptions::default());
        srv.deliver(ALICE, "INBOX", &mail(1, "first"), &[]);
        let (tx, rx) = channel();
        let engine = Engine::new(&store.dir, Notifier::new(tx, Arc::new(|| {})));
        engine.start(std::slice::from_ref(&a));
        let wait_for = |pred: &dyn Fn(&Event) -> bool| {
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(20) {
                if let Ok(e) = rx.recv_timeout(Duration::from_millis(200)) {
                    eprintln!("event {e:?}");
                    if pred(&e) {
                        return e;
                    }
                }
            }
            panic!("timed out");
        };
        wait_for(&|e| matches!(e, Event::Synced { .. }));
        assert_eq!(inbox(&store, &a).total, 1);
        // Push: new mail while the worker idles.
        srv.deliver(ALICE, "INBOX", &mail(2, "second"), &[]);
        let e = wait_for(&|e| matches!(e, Event::NewMail { .. }));
        if let Event::NewMail { ids, .. } = e {
            assert_eq!(store.summary(ids[0]).unwrap().subject, "second");
        }
        // A local change is flushed when poked.
        let id = store.list(&store::View::Folder(inbox(&store, &a).id), Default::default(), false, 10)[0].id;
        crate::actions::star(&store, &[id], true).unwrap();
        engine.command(a.id, Command::Flush);
        let started = Instant::now();
        while store.pending_ops() > 0 && started.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(store.pending_ops(), 0);
        assert!(srv.messages(ALICE, "INBOX").iter().any(|m| m.flags.iter().any(|f| f == "\\Flagged")));
        engine.shutdown();
    }

    fn status(store: &Store, id: i64) -> String {
        store.conn.query_row("SELECT status FROM outbox WHERE id=?", [id], |r| r.get(0)).unwrap_or_default()
    }

    fn sent_with(srv: &FakeServer, subject: &str) -> usize {
        srv.messages(ALICE, "Sent").iter().filter(|m| String::from_utf8_lossy(&m.raw).contains(subject)).count()
    }

    #[test]
    fn a_message_that_may_have_been_sent_is_not_sent_twice() {
        let (srv, store, a) = setup(FakeOptions::default());
        srv.add_user("bob@example.test", "pw");
        round(&store, &a);
        let mut d = crate::compose::new_draft(&a, 0);
        d.to = "bob@example.test".into();
        let mut queue = |subject: &str| {
            d.subject = subject.into();
            let built = crate::compose::build(&d, &a, crate::util::now(), None).unwrap();
            (queue_send(&store, a.id, &built, subject, crate::util::now(), 0, 0, "").unwrap(), built.raw)
        };
        let now = crate::util::now;

        // 1. MailForge stopped before the end of the message went out: it
        //    cannot have been delivered, so it is sent again.
        let (ob1, _) = queue("Before the end");
        store.conn.execute("UPDATE outbox SET status='sending' WHERE id=?", [ob1]).unwrap();
        recover_outbox(&store);
        assert_eq!(status(&store, ob1), "queued");
        assert_eq!(send_due(&store, now()), vec![Event::Sent { outbox: ob1, subject: "Before the end".into() }]);
        assert_eq!(srv.sent().len(), 1);

        // 2. Stopped while the end went out, and the server keeps a copy in
        //    Sent: found by Message-ID, handled as sent, not sent again.
        let (ob2, raw2) = queue("In Sent already");
        store.conn.execute("UPDATE outbox SET status='data' WHERE id=?", [ob2]).unwrap();
        srv.deliver(ALICE, "Sent", &raw2, &["\\Seen"]);
        recover_outbox(&store);
        assert_eq!(status(&store, ob2), "unsure");
        assert!(send_due(&store, now()).is_empty(), "not sent again by itself");
        let mut c = connect(&store, &a).unwrap();
        assert_eq!(check_unsure_sends(&store, &mut c, &a).unwrap(), vec![Event::Sent { outbox: ob2, subject: "In Sent already".into() }]);
        c.logout();
        assert_eq!(status(&store, ob2), "sent");
        round(&store, &a);
        assert_eq!(sent_with(&srv, "In Sent already"), 1, "no second copy in Sent");

        // 3. Not in Sent: the user is asked, and nothing is sent meanwhile.
        let (ob3, _) = queue("Not in Sent");
        store.conn.execute("UPDATE outbox SET status='data' WHERE id=?", [ob3]).unwrap();
        recover_outbox(&store);
        let events = std::cell::RefCell::new(Vec::new());
        let mut c = connect(&store, &a).unwrap();
        sync_account(&store, &mut c, &a, None, &|e| if matches!(e, Event::SendUnsure { .. }) { events.borrow_mut().push(e) }).unwrap();
        c.logout();
        assert_eq!(events.into_inner(), vec![Event::SendUnsure { outbox: ob3, subject: "Not in Sent".into() }]);
        assert_eq!(status(&store, ob3), "ask");
        assert!(send_due(&store, now()).is_empty());
        assert_eq!(srv.sent().len(), 1);
        // "Send again".
        retry_send(&store, ob3);
        assert_eq!(send_due(&store, now()), vec![Event::Sent { outbox: ob3, subject: "Not in Sent".into() }]);
        assert_eq!(srv.sent().len(), 2);

        // 4. "It was sent": not sent, but a copy goes to Sent.
        let (ob4, _) = queue("User says sent");
        store.conn.execute("UPDATE outbox SET status='ask' WHERE id=?", [ob4]).unwrap();
        assert!(confirm_sent(&store, ob4));
        assert!(!confirm_sent(&store, ob4), "only once");
        assert!(send_due(&store, now()).is_empty());
        round(&store, &a);
        assert_eq!(srv.sent().len(), 2);
        assert_eq!(sent_with(&srv, "User says sent"), 1);
    }

    /// A server that takes the whole message and then drops the connection
    /// without answering: the client cannot know whether it was delivered.
    fn silent_smtp(conns: Arc<std::sync::atomic::AtomicUsize>) -> u16 {
        use std::io::{BufRead, BufReader, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                conns.fetch_add(1, Ordering::SeqCst);
                let mut w = s.try_clone().unwrap();
                let mut r = BufReader::new(s);
                let _ = w.write_all(b"220 test ESMTP\r\n");
                let mut line = String::new();
                let mut in_data = false;
                while r.read_line(&mut line).unwrap_or(0) > 0 {
                    let up = line.to_ascii_uppercase();
                    if in_data {
                        if line == ".\r\n" {
                            // Took it, and vanish.
                            let _ = w.shutdown(std::net::Shutdown::Both);
                            break;
                        }
                    } else if up.starts_with("EHLO") {
                        let _ = w.write_all(b"250-test\r\n250 8BITMIME\r\n");
                    } else if up.starts_with("DATA") {
                        in_data = true;
                        let _ = w.write_all(b"354 go ahead\r\n");
                    } else if up.starts_with("QUIT") {
                        let _ = w.write_all(b"221 bye\r\n");
                        break;
                    } else {
                        let _ = w.write_all(b"250 OK\r\n");
                    }
                    line.clear();
                }
            }
        });
        port
    }

    #[test]
    fn a_connection_lost_at_the_end_of_the_message_is_not_retried_by_itself() {
        let store = Store::open_temp("unknown").unwrap();
        let conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let port = silent_smtp(conns.clone());
        let local = |port| Server { host: "127.0.0.1".into(), port, security: Security::Plain, ..Default::default() };
        let mut a = Account { name: "T".into(), incoming: local(1), outgoing: local(port), identities: vec![Identity { email: ALICE.into(), ..Default::default() }], ..Default::default() };
        store.save_account(&mut a).unwrap();
        let mut d = crate::compose::new_draft(&a, 0);
        d.to = "bob@example.test".into();
        d.subject = "Lost answer".into();
        let built = crate::compose::build(&d, &a, crate::util::now(), None).unwrap();
        let ob = queue_send(&store, a.id, &built, "Lost answer", crate::util::now(), 0, 0, "").unwrap();
        assert!(send_due(&store, crate::util::now()).is_empty());
        assert_eq!(status(&store, ob), "unsure");
        for _ in 0..3 {
            assert!(send_due(&store, crate::util::now() + 3600).is_empty());
        }
        assert_eq!(conns.load(Ordering::SeqCst), 1, "sent once, never again by itself");
        // A POP3 account has no Sent folder to look in: asked at once.
        let mut pop = a.clone();
        pop.kind = Kind::Pop3;
        store.save_account(&mut pop).unwrap();
        assert_eq!(ask_unsure_without_imap(&store), vec![Event::SendUnsure { outbox: ob, subject: "Lost answer".into() }]);
        assert_eq!(status(&store, ob), "ask");
        let _ = std::fs::remove_dir_all(&store.dir);
    }

    #[test]
    fn a_folder_deleted_on_the_server_is_kept_locally() {
        let (srv, store, a) = setup(FakeOptions::default());
        srv.add_folder(ALICE, "Receipts", None);
        for i in 0..3 {
            srv.deliver(ALICE, "Receipts", mail(i, &format!("Receipt {i}")).as_slice(), &["\\Seen"]);
        }
        round(&store, &a);
        let f = store.folder_by_path(a.id, "Receipts").unwrap();
        assert_eq!(f.total, 3);
        let ids = store.folder_message_ids(f.id);
        // Another program deletes the folder.
        srv.remove_folder(ALICE, "Receipts");
        let removed = std::cell::RefCell::new(Vec::new());
        let mut c = connect(&store, &a).unwrap();
        sync_account(&store, &mut c, &a, None, &|e| if let Event::FolderRemoved { folder, kept, .. } = e { removed.borrow_mut().push((folder, kept)) }).unwrap();
        c.logout();
        assert_eq!(removed.into_inner(), vec![("Receipts".to_string(), 3)]);
        assert!(store.folder_by_path(a.id, "Receipts").is_none(), "gone from the account");
        let local = crate::local::account(&store).unwrap();
        let kept = store.folder_by_path(local.id, &format!("{REMOVED_FOLDER}/Test - Receipts")).expect("kept locally");
        assert_eq!(kept.total, 3);
        for id in &ids {
            assert!(store.raw(*id).is_some_and(|r| String::from_utf8_lossy(&r).contains("Receipt")), "the message is still readable");
        }
        // Another round leaves them alone.
        round(&store, &a);
        assert_eq!(store.folder_by_path(local.id, &format!("{REMOVED_FOLDER}/Test - Receipts")).unwrap().total, 3);
        // The user empties the archive by deleting it.
        let top = store.folder_by_path(local.id, REMOVED_FOLDER).unwrap();
        crate::actions::delete_folder(&store, top.id).unwrap();
        assert!(store.folder_by_path(local.id, &format!("{REMOVED_FOLDER}/Test - Receipts")).is_none());
        assert!(ids.iter().all(|id| store.summary(*id).is_none()));
    }

    #[test]
    fn a_folder_created_here_but_not_yet_on_the_server_is_not_archived() {
        let (srv, store, a) = setup(FakeOptions::default());
        round(&store, &a);
        let id = store.upsert_folder(a.id, "Later", "/", Role::Other, false).unwrap();
        store.push_op(a.id, "create_folder", &json!({"path": "Later"})).unwrap();
        // The list is read before the operation reaches the server.
        let mut c = connect(&store, &a).unwrap();
        assert!(sync_folder_list(&store, &mut c, &a).unwrap().is_empty());
        c.logout();
        assert!(store.folder(id).is_some());
        round(&store, &a);
        assert!(srv.folders(ALICE).iter().any(|f| f == "Later"));
    }

    #[test]
    fn an_interrupted_first_download_goes_on() {
        let (srv, store, a) = setup(FakeOptions::default());
        for i in 1..=6 {
            srv.deliver(ALICE, "INBOX", &mail(i, &format!("Message {i}")), &[]);
        }
        round(&store, &a);
        let ib = inbox(&store, &a);
        assert_eq!(ib.total, 6);
        // As if it had stopped after the newest three.
        store.conn.execute("DELETE FROM messages WHERE folder_id=?1 AND uid<=3", [ib.id]).unwrap();
        store.conn.execute("DELETE FROM meta WHERE key=?", [complete_key(ib.id)]).unwrap();
        let mut c = connect(&store, &a).unwrap();
        let r = sync_round(&store, &mut c, &a, None, &|_| {});
        c.logout();
        assert!(r.error.is_none());
        assert!(r.backfill, "old mail is not announced as new");
        assert_eq!(store.uid_map(ib.id).len(), 6);
        assert!(round(&store, &a).is_empty());
    }

    #[test]
    fn one_refused_folder_or_message_does_not_stop_the_rest() {
        let (srv, store, a) = setup(FakeOptions::default());
        srv.deliver(ALICE, "INBOX", &mail(1, "one"), &[]);
        round(&store, &a);
        srv.deliver(ALICE, "INBOX", &mail(2, "two"), &[]);
        srv.deliver(ALICE, "Archive", &mail(3, "three"), &[]);
        srv.refuse("Projects");
        let mut c = connect(&store, &a).unwrap();
        let r = sync_round(&store, &mut c, &a, None, &|_| {});
        c.logout();
        assert!(r.error.is_none(), "{:?}", r.error);
        assert_eq!(r.refused.len(), 1);
        assert_eq!(inbox(&store, &a).total, 2);
        assert_eq!(store.folder_by_role(a.id, Role::Archive).unwrap().total, 1);
    }

    #[test]
    fn queued_changes_never_hit_a_renumbered_folder() {
        let (srv, store, a) = setup(FakeOptions::default());
        srv.deliver(ALICE, "INBOX", &mail(1, "one"), &[]);
        srv.deliver(ALICE, "INBOX", &mail(2, "two"), &[]);
        round(&store, &a);
        let ids: Vec<i64> = store.list(&store::View::Folder(inbox(&store, &a).id), Default::default(), false, 10).iter().map(|m| m.id).collect();
        crate::actions::delete(&store, &ids[..1]).unwrap();
        crate::actions::star(&store, &ids[1..], true).unwrap();
        srv.set_uidvalidity(ALICE, "INBOX", 77);
        let mut c = connect(&store, &a).unwrap();
        let _ = sync_round(&store, &mut c, &a, None, &|_| {});
        c.logout();
        round(&store, &a);
        assert_eq!(srv.messages(ALICE, "INBOX").len(), 2);
        assert!(srv.messages(ALICE, "Trash").is_empty());
        assert!(srv.messages(ALICE, "INBOX").iter().all(|m| !m.flags.iter().any(|f| f == "\\Flagged")));
        assert_eq!(inbox(&store, &a).total, 2, "both are shown again");
    }

    #[test]
    fn a_sent_copy_the_server_refuses_is_kept_here() {
        let (srv, store, a) = setup(FakeOptions::default());
        srv.add_user("bob@example.test", "pw");
        round(&store, &a);
        srv.refuse("APPEND");
        let mut d = crate::compose::new_draft(&a, 0);
        d.to = "bob@example.test".into();
        d.subject = "Keep me".into();
        let built = crate::compose::build(&d, &a, crate::util::now(), None).unwrap();
        queue_send(&store, a.id, &built, "Keep me", crate::util::now(), 0, 0, "").unwrap();
        assert_eq!(send_due(&store, crate::util::now()).len(), 1);
        let notices = std::cell::RefCell::new(0);
        // Refusals can pass, so it is tried three times before giving up (a
        // round goes through the queue at its start and at its end).
        for round in 1..=2 {
            assert_eq!(*notices.borrow(), 0, "told too early, in round {round}");
            let mut c = connect(&store, &a).unwrap();
            let r = sync_round(&store, &mut c, &a, None, &|e| *notices.borrow_mut() += matches!(e, Event::Notice { .. }) as i32);
            c.logout();
            assert!(r.error.is_none(), "{:?}", r.error);
        }
        assert_eq!(notices.into_inner(), 1);
        let local = crate::local::account(&store).unwrap();
        let f = store.folder_by_path(local.id, NOT_UPLOADED).unwrap();
        assert_eq!(store.list(&store::View::Folder(f.id), Default::default(), false, 10)[0].subject, "Keep me");
        assert_eq!(store.pending_ops(), 0);
    }

    fn drafts(srv: &FakeServer) -> usize {
        srv.messages(ALICE, "Drafts").len()
    }

    fn drafts_scenario(opts: FakeOptions) {
        let (srv, store, a) = setup(opts);
        round(&store, &a);
        let upload = || {
            store.conn.execute("UPDATE drafts SET updated=0", []).unwrap();
            queue_draft_uploads(&store, &a).unwrap();
            round(&store, &a);
        };
        let mut d = crate::compose::new_draft(&a, 0);
        d.to = "bob@example.test".into();
        d.subject = "Draft one".into();
        d.text = "first".into();
        let id = save_draft(&store, 0, &d).unwrap();
        upload();
        assert_eq!(drafts(&srv), 1);
        // Edited: replaced, not added.
        d.text = "second".into();
        assert_eq!(save_draft(&store, id, &d).unwrap(), id);
        upload();
        round(&store, &a);
        let m = srv.messages(ALICE, "Drafts");
        assert_eq!(m.len(), 1);
        assert!(String::from_utf8_lossy(&m[0].raw).contains("second"));
        discard_draft(&store, id).unwrap();
        round(&store, &a);
        round(&store, &a);
        assert_eq!(drafts(&srv), 0);
        // Discarded before the upload: never reaches the server.
        d.subject = "Draft two".into();
        let id = save_draft(&store, 0, &d).unwrap();
        store.conn.execute("UPDATE drafts SET updated=0", []).unwrap();
        assert_eq!(queue_draft_uploads(&store, &a).unwrap(), 1);
        discard_draft(&store, id).unwrap();
        round(&store, &a);
        assert_eq!(drafts(&srv), 0);
    }

    #[test]
    fn drafts_on_the_server_follow_the_local_ones() {
        drafts_scenario(FakeOptions::default());
        drafts_scenario(FakeOptions { uidplus: false, ..Default::default() });
    }

    #[test]
    fn mail_waits_when_the_server_cannot_be_reached() {
        let (_srv, store, mut a) = setup(FakeOptions::default());
        // A port nobody listens on.
        a.outgoing.port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        store.save_account(&mut a).unwrap();
        let mut d = crate::compose::new_draft(&a, 0);
        d.to = "bob@example.test".into();
        let built = crate::compose::build(&d, &a, crate::util::now(), None).unwrap();
        let id = queue_send(&store, a.id, &built, "x", crate::util::now(), 0, 0, "").unwrap();
        let due = |s: &Store| {
            s.conn.execute("UPDATE outbox SET send_at=0", []).unwrap();
            send_due(s, crate::util::now())
        };
        assert!(matches!(due(&store).as_slice(), [Event::SendFailed { retry: true, .. }]));
        assert!(due(&store).is_empty(), "said once");
        store.conn.execute("UPDATE outbox SET attempts=500", []).unwrap();
        assert!(matches!(due(&store).as_slice(), [Event::SendFailed { retry: false, .. }]));
        assert_ne!(status(&store, id), "queued");
    }

    #[test]
    fn the_chosen_address_is_the_envelope_sender() {
        let mut a = Account { identities: vec![Identity { email: ALICE.into(), ..Default::default() }, Identity { email: "Info@example.test".into(), ..Default::default() }], ..Default::default() };
        a.id = 1;
        assert_eq!(envelope_sender(&a, b"From: Info@example.test\r\n\r\nx").to_lowercase(), "info@example.test");
        assert_eq!(envelope_sender(&a, b"From: stranger@example.org\r\n\r\nx"), ALICE);
    }

    #[test]
    fn the_first_round_is_due_at_once() {
        assert!(until_full(None, Duration::from_secs(600)).is_zero());
        assert!(until_full(Some(Instant::now()), Duration::from_secs(600)) > Duration::from_secs(590));
    }
}
