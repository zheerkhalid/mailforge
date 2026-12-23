//! The local address book: contacts kept in the database, vCard/CSV import
//! and export, and two-way-lite CardDAV sync (the server's copy wins).

use crate::store::Store;
use crate::vcard::Contact;
use rusqlite::params;

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: i64,
    pub contact: Contact,
    /// "local" or "carddav".
    pub source: String,
}

fn index_emails(store: &Store, id: i64, c: &Contact) -> Result<(), String> {
    store.conn.execute("DELETE FROM contact_emails WHERE contact_id=?", [id]).map_err(|e| e.to_string())?;
    for e in &c.emails {
        let e = e.trim().to_lowercase();
        if !e.is_empty() {
            store.conn.execute("INSERT INTO contact_emails(contact_id, email) VALUES(?1, ?2)", params![id, e]).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Adds (id 0) or updates a contact; returns its id.
pub fn save(store: &Store, id: i64, c: &Contact) -> Result<i64, String> {
    if c.display_name().trim().is_empty() && c.emails.is_empty() {
        return Err("Enter a name or an email address.".into());
    }
    for e in &c.emails {
        if !e.trim().is_empty() && !crate::util::looks_like_email(e.trim()) {
            return Err(format!("\"{e}\" is not a valid email address."));
        }
    }
    let mut c = c.clone();
    if c.uid.is_empty() {
        c.uid = format!("{}-{}", crate::util::random_hex(8), crate::util::random_hex(4));
    }
    let data = serde_json::to_string(&c).map_err(|e| e.to_string())?;
    let id = if id > 0 {
        store.conn.execute("UPDATE contacts SET data=?1, updated=?2 WHERE id=?3", params![data, crate::util::now(), id]).map_err(|e| e.to_string())?;
        id
    } else {
        store.conn.execute("INSERT INTO contacts(data, updated) VALUES(?1, ?2)", params![data, crate::util::now()]).map_err(|e| e.to_string())?;
        store.conn.last_insert_rowid()
    };
    index_emails(store, id, &c)?;
    for e in &c.emails {
        store.note_recipient(e, &c.display_name());
    }
    Ok(id)
}

pub fn delete(store: &Store, id: i64) {
    let _ = store.conn.execute("DELETE FROM contact_emails WHERE contact_id=?", [id]);
    let _ = store.conn.execute("DELETE FROM contacts WHERE id=?", [id]);
}

pub fn list(store: &Store) -> Vec<Entry> {
    let mut st = match store.conn.prepare("SELECT id, data, source FROM contacts") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let mut v: Vec<Entry> = st
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))
        .map(|rows| rows.flatten().filter_map(|(id, d, source)| serde_json::from_str(&d).ok().map(|contact| Entry { id, contact, source })).collect())
        .unwrap_or_default();
    v.sort_by_key(|e| e.contact.display_name().to_lowercase());
    v
}

pub fn find_by_email(store: &Store, email: &str) -> Option<Entry> {
    let id: i64 = store.conn.query_row("SELECT contact_id FROM contact_emails WHERE email=? LIMIT 1", [email.trim().to_lowercase()], |r| r.get(0)).ok()?;
    let (data, source): (String, String) = store.conn.query_row("SELECT data, source FROM contacts WHERE id=?", [id], |r| Ok((r.get(0)?, r.get(1)?))).ok()?;
    Some(Entry { id, contact: serde_json::from_str(&data).ok()?, source })
}

/// Imports a .vcf or .csv file's text; contacts whose first address is
/// already known are updated instead of duplicated. Returns how many.
pub fn import(store: &Store, text: &str, csv: bool) -> Result<usize, String> {
    let cards = if csv { crate::vcard::parse_csv(text) } else { crate::vcard::parse_vcards(text) };
    if cards.is_empty() {
        return Err("No contacts were found in the file.".into());
    }
    let mut n = 0;
    store.conn.execute_batch("BEGIN").map_err(|e| e.to_string())?;
    for c in cards {
        let existing = c.emails.first().and_then(|e| find_by_email(store, e)).map(|e| e.id).unwrap_or(0);
        if save(store, existing, &c).is_ok() {
            n += 1;
        }
    }
    store.conn.execute_batch("COMMIT").map_err(|e| e.to_string())?;
    Ok(n)
}

pub fn export(store: &Store, csv: bool) -> String {
    let all: Vec<Contact> = list(store).into_iter().map(|e| e.contact).collect();
    if csv {
        crate::vcard::write_csv(&all)
    } else {
        crate::vcard::write_vcards(&all)
    }
}

/// Settings of a CardDAV address book.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CardDavConfig {
    pub url: String,
    pub username: String,
}

pub fn carddav_config(store: &Store) -> Option<CardDavConfig> {
    store.get_meta("carddav").and_then(|t| serde_json::from_str(&t).ok())
}

pub fn set_carddav_config(store: &Store, c: Option<&CardDavConfig>, password: &str) -> Result<(), String> {
    match c {
        Some(c) => {
            store.set_meta("carddav", &serde_json::to_string(c).map_err(|e| e.to_string())?)?;
            if !password.is_empty() {
                store.set_secret("carddav:password", password)?;
            }
        }
        None => {
            let _ = store.conn.execute("DELETE FROM meta WHERE key='carddav'", []);
            store.delete_secret("carddav:password");
            let _ = store.conn.execute("DELETE FROM contact_emails WHERE contact_id IN (SELECT id FROM contacts WHERE source='carddav')", []);
            let _ = store.conn.execute("DELETE FROM contacts WHERE source='carddav'", []);
        }
    }
    Ok(())
}

/// Downloads the address books' cards. Server cards replace local copies
/// of the same card; cards deleted on the server are removed here.
/// Returns (added or changed, removed).
pub fn sync_carddav(store: &Store) -> Result<(usize, usize), String> {
    let cfg = carddav_config(store).ok_or("No CardDAV address book is set up.")?;
    let pw = store.secret("carddav:password").unwrap_or_default();
    let dav = crate::carddav::CardDav::new(&cfg.url, crate::carddav::Auth::Basic { user: cfg.username.clone(), password: pw })?;
    let books = dav.discover()?;
    let local: Vec<(i64, String, String)> = {
        let mut st = store.conn.prepare("SELECT id, href, etag FROM contacts WHERE source='carddav'").map_err(|e| e.to_string())?;
        let r = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(|e| e.to_string())?;
        r.flatten().collect()
    };
    let mut remote = Vec::new();
    for b in &books {
        for (href, etag) in dav.list(b)? {
            remote.push((b.clone(), href, etag));
        }
    }
    let plan = crate::carddav::plan_sync(
        &local.iter().map(|(_, h, e)| (h.clone(), e.clone())).collect::<Vec<_>>(),
        &remote.iter().map(|(_, h, e)| (h.clone(), e.clone())).collect::<Vec<_>>(),
    );
    let mut changed = 0;
    for b in &books {
        let wanted: Vec<String> = remote.iter().filter(|(bb, h, _)| bb.href == b.href && plan.fetch.contains(h)).map(|(_, h, _)| h.clone()).collect();
        if wanted.is_empty() {
            continue;
        }
        for card in dav.fetch(b, &wanted)? {
            for c in crate::vcard::parse_vcards(&card.vcard) {
                let existing = local.iter().find(|(_, h, _)| h == &card.href).map(|(id, _, _)| *id).unwrap_or(0);
                if let Ok(id) = save(store, existing, &c) {
                    let _ = store.conn.execute("UPDATE contacts SET source='carddav', href=?1, etag=?2 WHERE id=?3", params![card.href, card.etag, id]);
                    changed += 1;
                }
            }
        }
    }
    let mut removed = 0;
    for href in &plan.delete_local {
        if let Some((id, _, _)) = local.iter().find(|(_, h, _)| h == href) {
            delete(store, *id);
            removed += 1;
        }
    }
    Ok((changed, removed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_book() {
        let s = Store::open_temp("contacts").unwrap();
        let id = save(&s, 0, &Contact { full_name: "ژیار ئەحمەد".into(), emails: vec!["Zhyar@Example.test".into()], ..Default::default() }).unwrap();
        assert!(save(&s, 0, &Contact { full_name: "Bad".into(), emails: vec!["nope".into()], ..Default::default() }).is_err());
        assert_eq!(find_by_email(&s, "zhyar@example.test").unwrap().id, id);
        assert_eq!(s.suggest("zhy", 5)[0].1, "zhyar@example.test");
        let n = import(&s, "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Zhyar A.\r\nEMAIL:zhyar@example.test\r\nEND:VCARD\r\nBEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\nEMAIL:bob@example.test\r\nEND:VCARD\r\n", false).unwrap();
        assert_eq!(n, 2);
        assert_eq!(list(&s).len(), 2, "the known address was updated, not duplicated");
        let csv = export(&s, true);
        assert!(csv.contains("bob@example.test"));
        let vcf = export(&s, false);
        assert_eq!(crate::vcard::parse_vcards(&vcf).len(), 2);
        delete(&s, id);
        assert!(find_by_email(&s, "zhyar@example.test").is_none());
    }
}
