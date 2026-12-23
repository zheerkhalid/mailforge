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

/// Saves a folder as an mbox file. The file only appears once it is
/// complete. Returns how many messages are in it and how many were left out
/// because only their headers are here.
pub fn export_mbox(store: &Store, folder: i64, path: &std::path::Path) -> Result<(usize, usize), String> {
    use std::io::Write;
    let tmp = path.with_extension(format!("part{}", crate::util::random_hex(3)));
    let write = || -> Result<(usize, usize), String> {
        let err = |e: std::io::Error| format!("Could not write the file: {e}");
        let mut out = std::io::BufWriter::new(std::fs::File::create(&tmp).map_err(err)?);
        let (mut n, mut missing) = (0, 0);
        for id in store.folder_message_ids(folder) {
            let Some(s) = store.summary(id) else { continue };
            match store.raw(id) {
                Some(raw) => {
                    crate::import::write_mbox_message(&mut out, &raw, s.date).map_err(err)?;
                    n += 1;
                }
                None => missing += 1,
            }
        }
        out.flush().map_err(err)?;
        out.into_inner().map_err(|e| err(e.into_error()))?.sync_all().map_err(err)?;
        std::fs::rename(&tmp, path).map_err(err)?;
        Ok((n, missing))
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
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

    /// Imports every mail folder of a Thunderbird profile, each account
    /// under its own name. Returns the folders that could not be read.
    pub fn add_profile(&mut self, dir: &std::path::Path) -> Result<Vec<String>, String> {
        let mut failed = Vec::new();
        for f in crate::import::scan_thunderbird_profile(dir)? {
            let mut path = vec![f.account.clone()];
            path.extend(f.folder.iter().cloned());
            let name = path.join("/");
            let r = if f.maildir {
                crate::import::read_maildir(&f.path, path, &mut |m| self.add(m))
            } else {
                crate::import::read_mbox(&f.path, path, &mut |m| self.add(m))
            };
            if let Err(e) = r {
                failed.push(format!("{name} ({e})"));
            }
        }
        Ok(failed)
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

    #[test]
    fn a_folder_is_exported_completely_or_not_at_all() {
        let s = Store::open_temp("local-export").unwrap();
        let a = account(&s).unwrap();
        let f = crate::actions::create_folder(&s, a.id, None, "Box").unwrap();
        for (uid, full) in [(1, true), (2, true), (3, false)] {
            let raw = format!("From: a@example.test\r\nSubject: m{uid}\r\nMessage-ID: <{uid}@x>\r\n\r\nFrom here\r\n");
            s.insert_message(&crate::store::NewMessage { account_id: a.id, folder_id: f, uid, flags: 0, keywords: &[], size: 0, internal_date: 0, modseq: 0, raw: raw.as_bytes(), full }).unwrap();
        }
        let dir = std::env::temp_dir().join(format!("mf-export-{}", crate::util::random_hex(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("Box.mbox");
        assert_eq!(export_mbox(&s, f, &path).unwrap(), (2, 1));
        let mut n = 0;
        crate::import::read_mbox(&path, vec![], &mut |_| {
            n += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(n, 2);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        assert!(export_mbox(&s, f, &dir.join("missing").join("x.mbox")).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
