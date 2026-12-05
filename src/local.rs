//! "Local folders": an account that lives only on this computer. Imported
//! mailboxes (mbox, .eml, Maildir, another mail program's folders) land here.

use crate::account::{Account, Identity, Kind};
use crate::import::ImportedMessage;
use crate::store::{self, NewMessage, Role, Store};
use std::collections::HashMap;

pub const NAME: &str = "Local folders";

/// The local account, created on first use.
pub fn account(store: &Store) -> Result<Account, String> {
    if let Some(a) = store.accounts().into_iter().find(|a| a.kind == Kind::Local) {
        return Ok(a);
    }
    let mut a = Account { name: NAME.into(), kind: Kind::Local, color: [0x94, 0xa3, 0xb8], identities: vec![Identity::default()], ..Default::default() };
    store.save_account(&mut a)?;
    Ok(a)
}

/// Collects imported messages into local folders under `top`.
pub struct Importer<'a> {
    store: &'a Store,
    account: i64,
    top: String,
    folders: HashMap<Vec<String>, (i64, i64)>,
    pub count: usize,
    /// Messages left out because the folder already has them (importing
    /// the same file twice).
    pub skipped: usize,
}

impl<'a> Importer<'a> {
    pub fn new(store: &'a Store, top: &str) -> Result<Importer<'a>, String> {
        let a = account(store)?;
        let top = crate::util::squash_ws(top).replace('/', "-");
        let top = if top.trim().is_empty() { "Imported".to_string() } else { top };
        Ok(Importer { store, account: a.id, top, folders: HashMap::new(), count: 0, skipped: 0 })
    }

    fn folder(&mut self, path: &[String]) -> Result<(i64, i64), String> {
        if let Some(f) = self.folders.get(path) {
            return Ok(*f);
        }
        let mut full = self.top.clone();
        self.store.upsert_folder(self.account, &full, "/", Role::Other, false)?;
        for p in path {
            full = format!("{full}/{}", p.replace('/', "-"));
            self.store.upsert_folder(self.account, &full, "/", Role::Other, false)?;
        }
        let id = self.store.folder_by_path(self.account, &full).map(|f| f.id).ok_or("The folder could not be created.")?;
        let _ = self.store.update_folder_state(id, 1, 1, 0);
        let next = self.store.max_uid(id) + 1;
        self.folders.insert(path.to_vec(), (id, next));
        Ok((id, next))
    }

    /// Whether `folder` already holds this message: the same Message-ID, or
    /// for messages without one, the same subject, date and size (the date
    /// as the store records it: the Date header, else the import date).
    fn already_there(&self, folder: i64, raw: &[u8], fallback_date: i64) -> bool {
        let headers = mail_parser::MessageParser::default().parse_headers(raw);
        let msgid = headers.as_ref().and_then(|h| h.message_id()).unwrap_or("").trim().to_string();
        let conn = &self.store.conn;
        if !msgid.is_empty() {
            return conn
                .query_row(
                    "SELECT 1 FROM messages WHERE account_id=?1 AND msgid=?2 AND folder_id=?3 LIMIT 1",
                    rusqlite::params![self.account, msgid, folder],
                    |_| Ok(()),
                )
                .is_ok();
        }
        let subject = headers.as_ref().and_then(|h| h.subject()).unwrap_or("").trim().to_string();
        let date = headers.as_ref().and_then(|h| h.date()).map(|d| d.to_timestamp()).filter(|d| *d > 0).unwrap_or(fallback_date);
        conn.query_row(
            "SELECT 1 FROM messages WHERE folder_id=?1 AND msgid='' AND subject=?2 AND date=?3 AND size=?4 LIMIT 1",
            rusqlite::params![folder, subject, date, raw.len() as i64],
            |_| Ok(()),
        )
        .is_ok()
    }

    pub fn add(&mut self, m: ImportedMessage) -> Result<(), String> {
        if m.deleted {
            return Ok(());
        }
        let (folder, uid) = self.folder(&m.folder)?;
        let mut flags = 0;
        if m.seen {
            flags |= store::SEEN;
        }
        if m.flagged {
            flags |= store::FLAGGED;
        }
        if m.answered {
            flags |= store::ANSWERED;
        }
        let date = m.date.unwrap_or_else(crate::util::now);
        if self.already_there(folder, &m.raw, date) {
            self.skipped += 1;
            return Ok(());
        }
        self.store.insert_message(&NewMessage { account_id: self.account, folder_id: folder, uid, flags, keywords: &[], size: m.raw.len() as i64, internal_date: date, modseq: 0, raw: &m.raw, full: true })?;
        self.folders.insert(m.folder.clone(), (folder, uid + 1));
        self.count += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mbox_import_into_local_folders() {
        let s = Store::open_temp("local-import").unwrap();
        let dir = std::env::temp_dir().join(format!("mf-mbox-{}", crate::util::random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("Old mail.mbox");
        let mbox = "From alice@example.test Mon Jan  5 10:00:00 2026\nFrom: Alice <alice@example.test>\nSubject: First\nX-Mozilla-Status: 0001\n\nHello\n>From the start\n\nFrom bob@example.test Tue Jan  6 11:00:00 2026\nFrom: Bob <bob@example.test>\nSubject: =?utf-8?b?2LPZhNin2YU=?=\n\nسلام\n";
        std::fs::write(&path, mbox).unwrap();
        let mut imp = Importer::new(&s, "Old mail").unwrap();
        let n = crate::import::read_mbox(&path, vec!["Inbox".into()], &mut |m| imp.add(m)).unwrap();
        assert_eq!(n, 2);
        assert_eq!(imp.count, 2);
        let a = account(&s).unwrap();
        assert_eq!(a.kind, Kind::Local);
        let f = s.folder_by_path(a.id, "Old mail/Inbox").unwrap();
        let list = s.list(&store::View::Folder(f.id), Default::default(), false, 10);
        assert_eq!(list.len(), 2);
        assert!(list.iter().any(|m| m.subject == "سلام" && !m.seen()));
        assert!(list.iter().any(|m| m.subject == "First" && m.seen()));
        // The "From " line inside the body is unescaped.
        let first = list.iter().find(|m| m.subject == "First").unwrap();
        assert!(String::from_utf8_lossy(&s.raw(first.id).unwrap()).contains("\nFrom the start"));
        // Arabic text is searchable.
        assert_eq!(s.list(&store::View::Search("سلام".into()), Default::default(), false, 10).len(), 1);
        // Importing the same file again adds nothing.
        let mut again = Importer::new(&s, "Old mail").unwrap();
        crate::import::read_mbox(&path, vec!["Inbox".into()], &mut |m| again.add(m)).unwrap();
        assert_eq!((again.count, again.skipped), (0, 2));
        assert_eq!(s.list(&store::View::Folder(f.id), Default::default(), false, 10).len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
