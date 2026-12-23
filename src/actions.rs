//! What the user does to messages and folders. Each action changes the local
//! store at once (so the window updates immediately) and, for IMAP accounts,
//! queues the same change for the server.

use crate::account::Kind;
use crate::store::{self, Role, Store};
use serde_json::json;
use std::collections::BTreeMap;

fn kind_of(store: &Store, account_id: i64) -> Kind {
    store.account(account_id).map(|a| a.kind).unwrap_or(Kind::Local)
}

/// Rows grouped by (account, folder): (id, uid).
fn grouped(store: &Store, ids: &[i64]) -> BTreeMap<(i64, i64), Vec<(i64, i64)>> {
    let mut g: BTreeMap<(i64, i64), Vec<(i64, i64)>> = BTreeMap::new();
    for id in ids {
        if let Some(s) = store.summary(*id) {
            g.entry((s.account_id, s.folder_id)).or_default().push((*id, s.uid));
        }
    }
    g
}

fn flag_name(bit: i64) -> &'static str {
    store::imap_flag_names(bit).first().copied().unwrap_or("")
}

/// Sets or clears a flag bit (SEEN, FLAGGED, ANSWERED, FORWARDED, JUNK…).
pub fn set_flag(store: &Store, ids: &[i64], bit: i64, on: bool) -> Result<(), String> {
    for ((account, folder), rows) in grouped(store, ids) {
        let mut uids = Vec::new();
        for (id, uid) in &rows {
            let before = store.summary(*id).map(|s| s.flags).unwrap_or(0);
            let after = if on { store.change_flags(*id, bit, 0)? } else { store.change_flags(*id, 0, bit)? };
            if before != after && *uid > 0 {
                uids.push(*uid);
            }
        }
        let name = flag_name(bit);
        if kind_of(store, account) == Kind::Imap && !uids.is_empty() && !name.is_empty() {
            let (add, remove): (Vec<&str>, Vec<&str>) = if on { (vec![name], vec![]) } else { (vec![], vec![name]) };
            store.push_op(account, "flags", &json!({"folder": folder, "uids": uids, "add": add, "remove": remove}))?;
        }
    }
    Ok(())
}

pub fn mark_read(store: &Store, ids: &[i64], read: bool) -> Result<(), String> {
    set_flag(store, ids, store::SEEN, read)
}

pub fn star(store: &Store, ids: &[i64], on: bool) -> Result<(), String> {
    set_flag(store, ids, store::FLAGGED, on)
}

/// Adds or removes a tag (an IMAP keyword such as `$label1` or `project-x`).
pub fn set_tag(store: &Store, ids: &[i64], keyword: &str, on: bool) -> Result<(), String> {
    let keyword = keyword_from_label(keyword);
    if keyword.is_empty() {
        return Err("Enter a tag name.".into());
    }
    for ((account, folder), rows) in grouped(store, ids) {
        let mut uids = Vec::new();
        for (id, uid) in &rows {
            store.set_keyword(*id, &keyword, on)?;
            if *uid > 0 {
                uids.push(*uid);
            }
        }
        if kind_of(store, account) == Kind::Imap && !uids.is_empty() {
            let (add, remove) = if on { (vec![keyword.clone()], vec![]) } else { (vec![], vec![keyword.clone()]) };
            store.push_op(account, "flags", &json!({"folder": folder, "uids": uids, "add": add, "remove": remove}))?;
        }
    }
    Ok(())
}

/// IMAP keywords are atoms: no spaces, brackets, quotes or `\`. Other
/// characters (including non-Latin letters) are replaced by `_`.
pub fn keyword_from_label(label: &str) -> String {
    label
        .trim()
        .chars()
        .map(|c| if c.is_ascii_graphic() && !"(){]%*\"\\".contains(c) { c } else { '_' })
        .collect::<String>()
        .trim_matches('_')
        .chars()
        .take(60)
        .collect()
}

/// The keyword of a new tag. Servers only take ASCII there, so a label in
/// another script ("گرنگ") gets a keyword made from its hash; the label itself
/// is kept here.
pub fn keyword_for_tag(label: &str) -> String {
    let label = label.trim();
    if label.is_ascii() {
        return keyword_from_label(label);
    }
    use sha2::{Digest, Sha256};
    format!("tag-{}", &crate::util::hex(&Sha256::digest(label.as_bytes()))[..10])
}

/// Moves messages to another folder of the same account.
pub fn move_to(store: &Store, ids: &[i64], dest: i64) -> Result<(), String> {
    let dest_folder = store.folder(dest).ok_or("The folder no longer exists.")?;
    for ((account, folder), rows) in grouped(store, ids) {
        if folder == dest {
            continue;
        }
        if account != dest_folder.account_id {
            return Err("Messages can only be moved to folders of the same account.".into());
        }
        if kind_of(store, account) == Kind::Imap {
            let uids: Vec<i64> = rows.iter().map(|r| r.1).filter(|u| *u > 0).collect();
            let ids: Vec<i64> = rows.iter().map(|r| r.0).collect();
            for id in &ids {
                store.set_hidden(*id, true)?;
            }
            store.push_op(account, "move", &json!({"folder": folder, "dest": dest, "uids": uids, "ids": ids}))?;
        } else {
            for (id, _) in rows {
                let uid = store.max_uid(dest) + 1;
                store.relocate(id, dest, uid)?;
            }
        }
    }
    Ok(())
}

/// Puts moved messages back where they were: (message id, original folder).
/// A move the server has not seen yet is simply cancelled.
pub fn undo_move(store: &Store, list: &[(i64, i64)]) -> Result<(), String> {
    let mut back: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
    for (id, from) in list {
        let Some(s) = store.summary(*id) else { continue };
        let hidden: bool = store.conn.query_row("SELECT hidden FROM messages WHERE id=?", [id], |r| r.get(0)).unwrap_or(false);
        if s.folder_id == *from && hidden {
            // Still queued: take it out of the pending operation.
            for (op_id, kind, data, _) in store.ops(s.account_id) {
                if kind != "move" && kind != "expunge" {
                    continue;
                }
                let ids: Vec<i64> = data["ids"].as_array().map(|a| a.iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_default();
                if !ids.contains(id) {
                    continue;
                }
                let keep_ids: Vec<i64> = ids.iter().copied().filter(|x| x != id).collect();
                let uids: Vec<i64> = data["uids"].as_array().map(|a| a.iter().filter_map(|x| x.as_i64()).collect()).unwrap_or_default();
                let keep_uids: Vec<i64> = uids.into_iter().filter(|u| *u != s.uid).collect();
                if keep_ids.is_empty() {
                    store.op_done(op_id);
                } else {
                    let mut d = data.clone();
                    d["ids"] = json!(keep_ids);
                    d["uids"] = json!(keep_uids);
                    let _ = store.conn.execute("UPDATE ops SET data=?1 WHERE id=?2", rusqlite::params![d.to_string(), op_id]);
                }
            }
            store.set_hidden(*id, false)?;
        } else if s.folder_id != *from {
            back.entry(*from).or_default().push(*id);
        }
    }
    for (folder, ids) in back {
        move_to(store, &ids, folder)?;
    }
    Ok(())
}

/// Deletes for good (no Trash).
pub fn expunge(store: &Store, ids: &[i64]) -> Result<(), String> {
    for ((account, folder), rows) in grouped(store, ids) {
        if kind_of(store, account) == Kind::Imap {
            let uids: Vec<i64> = rows.iter().map(|r| r.1).filter(|u| *u > 0).collect();
            let ids: Vec<i64> = rows.iter().map(|r| r.0).collect();
            for id in &ids {
                store.set_hidden(*id, true)?;
            }
            store.push_op(account, "expunge", &json!({"folder": folder, "uids": uids, "ids": ids}))?;
        } else {
            for (id, _) in rows {
                store.delete_message(id)?;
            }
        }
    }
    Ok(())
}

/// A folder with this role, created locally for POP3 and local accounts.
pub fn local_folder(store: &Store, account_id: i64, role: Role) -> Option<i64> {
    if let Some(f) = store.folder_by_role(account_id, role) {
        return Some(f.id);
    }
    if kind_of(store, account_id) == Kind::Imap {
        return None;
    }
    let path = match role {
        Role::Inbox => "INBOX",
        Role::Other => return None,
        r => r.label(),
    };
    let id = store.upsert_folder(account_id, path, "/", role, false).ok()?;
    let _ = store.update_folder_state(id, 1, 1, 0);
    Some(id)
}

/// The folder for a role, creating it on the server if the account has none.
pub(crate) fn role_folder(store: &Store, account_id: i64, role: Role) -> Result<i64, String> {
    if let Some(id) = local_folder(store, account_id, role) {
        return Ok(id);
    }
    let path = role.label().to_string();
    let id = store.upsert_folder(account_id, &path, "/", role, false)?;
    store.push_op(account_id, "create_folder", &json!({"path": path}))?;
    Ok(id)
}

/// Whether [`delete`] would remove some of these messages for good: they
/// are in Trash, or in Junk on a server without a Trash folder. The window
/// asks before doing that.
pub fn delete_is_permanent(store: &Store, ids: &[i64]) -> bool {
    grouped(store, ids).into_iter().any(|((account, folder), _)| match store.folder(folder).map(|f| f.role).unwrap_or(Role::Other) {
        Role::Trash => true,
        Role::Junk => local_folder(store, account, Role::Trash).is_none(),
        _ => false,
    })
}

/// Delete: to Trash (from Junk as well), or for good when already in Trash
/// or in Junk on a server that has no Trash folder.
pub fn delete(store: &Store, ids: &[i64]) -> Result<(), String> {
    for ((account, folder), rows) in grouped(store, ids) {
        let ids: Vec<i64> = rows.iter().map(|r| r.0).collect();
        let role = store.folder(folder).map(|f| f.role).unwrap_or(Role::Other);
        let no_trash = role == Role::Junk && local_folder(store, account, Role::Trash).is_none();
        if role == Role::Trash || no_trash {
            expunge(store, &ids)?;
        } else {
            let trash = role_folder(store, account, Role::Trash)?;
            move_to(store, &ids, trash)?;
        }
    }
    Ok(())
}

pub fn archive(store: &Store, ids: &[i64]) -> Result<(), String> {
    for ((account, folder), rows) in grouped(store, ids) {
        let ids: Vec<i64> = rows.iter().map(|r| r.0).collect();
        let dest = role_folder(store, account, Role::Archive)?;
        if dest != folder {
            move_to(store, &ids, dest)?;
        }
    }
    Ok(())
}

/// Marks as junk (moves to Junk and trains the filter) or as not junk (back to the Inbox).
pub fn mark_junk(store: &Store, ids: &[i64], junk: bool) -> Result<(), String> {
    for id in ids {
        if let Some(raw) = store.raw(*id) {
            crate::junk::train(store, &raw, junk);
        }
    }
    set_flag(store, ids, if junk { store::NOTJUNK } else { store::JUNK }, false)?;
    set_flag(store, ids, if junk { store::JUNK } else { store::NOTJUNK }, true)?;
    for ((account, folder), rows) in grouped(store, ids) {
        let ids: Vec<i64> = rows.iter().map(|r| r.0).collect();
        let role = store.folder(folder).map(|f| f.role).unwrap_or(Role::Other);
        if junk && role != Role::Junk {
            let dest = role_folder(store, account, Role::Junk)?;
            move_to(store, &ids, dest)?;
        } else if !junk && role == Role::Junk {
            let dest = role_folder(store, account, Role::Inbox)?;
            move_to(store, &ids, dest)?;
        }
    }
    Ok(())
}

/// Hides messages until `until`; they come back unread.
pub fn snooze(store: &Store, ids: &[i64], until: i64) -> Result<(), String> {
    for id in ids {
        store.set_snooze(*id, until)?;
    }
    Ok(())
}

/// Blocks a sender: their mail goes straight to Trash from now on.
pub fn block_sender(store: &Store, email: &str, move_existing: bool) -> Result<usize, String> {
    let email = email.trim().to_lowercase();
    if email.is_empty() {
        return Ok(0);
    }
    store.block(&email, true);
    if !move_existing {
        return Ok(0);
    }
    let ids: Vec<i64> = {
        let mut st = store
            .conn
            .prepare("SELECT m.id FROM messages m JOIN folders f ON f.id=m.folder_id WHERE m.from_addr=? AND m.hidden=0 AND f.role NOT IN ('trash','junk','sent','drafts')")
            .map_err(|e| e.to_string())?;
        let rows = st.query_map([&email], |r| r.get(0)).map_err(|e| e.to_string())?;
        rows.flatten().collect()
    };
    delete(store, &ids)?;
    Ok(ids.len())
}

// ---------------------------------------------------------------------- folders

pub fn create_folder(store: &Store, account_id: i64, parent: Option<i64>, name: &str) -> Result<i64, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Enter a folder name.".into());
    }
    let (path, delim) = match parent.and_then(|p| store.folder(p)) {
        Some(p) => {
            let d = if p.delim.is_empty() { "/".to_string() } else { p.delim.clone() };
            if name.contains(d.as_str()) {
                return Err(format!("A folder name cannot contain \"{d}\"."));
            }
            (format!("{}{d}{name}", p.path), d)
        }
        None => {
            let d = store.folders(account_id).iter().map(|f| f.delim.clone()).find(|d| !d.is_empty()).unwrap_or_else(|| "/".into());
            (name.to_string(), d)
        }
    };
    if store.folder_by_path(account_id, &path).is_some() {
        return Err("A folder with that name already exists.".into());
    }
    let id = store.upsert_folder(account_id, &path, &delim, Role::Other, false)?;
    if kind_of(store, account_id) == Kind::Imap {
        store.push_op(account_id, "create_folder", &json!({"path": path}))?;
    } else {
        store.update_folder_state(id, 1, 1, 0)?;
    }
    Ok(id)
}

pub fn rename_folder(store: &Store, id: i64, new_name: &str) -> Result<(), String> {
    let f = store.folder(id).ok_or("The folder no longer exists.")?;
    if f.role == Role::Inbox {
        return Err("The Inbox cannot be renamed.".into());
    }
    let new_name = new_name.trim();
    if new_name.is_empty() {
        return Err("Enter a folder name.".into());
    }
    if !f.delim.is_empty() && new_name.contains(f.delim.as_str()) {
        return Err(format!("A folder name cannot contain \"{}\".", f.delim));
    }
    let new_path = match f.path.rfind(f.delim.as_str()).filter(|_| !f.delim.is_empty()) {
        Some(i) => format!("{}{}{new_name}", &f.path[..i], f.delim),
        None => new_name.to_string(),
    };
    if new_path == f.path {
        return Ok(());
    }
    // "Bills" to "bills" is still the same folder.
    if store.folder_by_path(f.account_id, &new_path).is_some_and(|x| x.id != id) {
        return Err("A folder with that name already exists.".into());
    }
    // Sub-folders move along.
    let prefix = format!("{}{}", f.path, f.delim);
    for sub in store.folders(f.account_id) {
        if !f.delim.is_empty() && sub.path.starts_with(&prefix) {
            store.rename_folder(sub.id, &format!("{new_path}{}{}", f.delim, &sub.path[prefix.len()..]))?;
        }
    }
    store.rename_folder(id, &new_path)?;
    if kind_of(store, f.account_id) == Kind::Imap {
        store.push_op(f.account_id, "rename_folder", &json!({"from": f.path, "to": new_path}))?;
    }
    Ok(())
}

pub fn delete_folder(store: &Store, id: i64) -> Result<(), String> {
    let f = store.folder(id).ok_or("The folder no longer exists.")?;
    if f.role != Role::Other {
        return Err(format!("The {} folder cannot be deleted.", f.role.label()));
    }
    if kind_of(store, f.account_id) == Kind::Imap {
        store.push_op(f.account_id, "delete_folder", &json!({"path": f.path}))?;
    } else {
        // Local folders: the folders inside go too (for example
        // "Removed from server" and everything kept under it).
        let inner = format!("{}{}", f.path, f.delim);
        for c in store.folders(f.account_id).into_iter().filter(|c| c.path.starts_with(&inner)) {
            store.delete_folder(c.id)?;
        }
    }
    store.delete_folder(id)
}

/// Deletes every message in a folder for good (Empty Trash / Empty Junk).
pub fn empty_folder(store: &Store, id: i64) -> Result<usize, String> {
    let ids = store.folder_message_ids(id);
    expunge(store, &ids)?;
    Ok(ids.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{Account, Identity};

    #[test]
    fn keywords() {
        assert_eq!(keyword_from_label("Project X"), "Project_X");
        assert_eq!(keyword_from_label("$label1"), "$label1");
        assert_eq!(keyword_from_label("کار"), "");
    }

    fn local_store() -> (Store, i64, i64) {
        let s = Store::open_temp("actions").unwrap();
        let mut a = Account { name: "Local".into(), kind: Kind::Local, identities: vec![Identity { email: "me@example.test".into(), ..Default::default() }], ..Default::default() };
        s.save_account(&mut a).unwrap();
        let inbox = local_folder(&s, a.id, Role::Inbox).unwrap();
        (s, a.id, inbox)
    }

    #[test]
    fn local_moves_and_deletes() {
        let (s, acct, inbox) = local_store();
        let raw = b"From: bob@example.test\r\nSubject: hi\r\nMessage-ID: <1@example.test>\r\n\r\nbody\r\n";
        let (id, _) = s.insert_message(&store::NewMessage { account_id: acct, folder_id: inbox, uid: 1, flags: 0, keywords: &[], size: 0, internal_date: 0, modseq: 0, raw, full: true }).unwrap();
        mark_read(&s, &[id], true).unwrap();
        assert!(s.summary(id).unwrap().seen());
        set_tag(&s, &[id], "Work", true).unwrap();
        assert_eq!(s.summary(id).unwrap().keywords, vec!["Work"]);
        archive(&s, &[id]).unwrap();
        let arch = s.folder_by_role(acct, Role::Archive).unwrap();
        assert_eq!(s.summary(id).unwrap().folder_id, arch.id);
        delete(&s, &[id]).unwrap();
        let trash = s.folder_by_role(acct, Role::Trash).unwrap();
        assert_eq!(s.summary(id).unwrap().folder_id, trash.id);
        delete(&s, &[id]).unwrap();
        assert!(s.summary(id).is_none(), "deleting in Trash removes it");
        assert_eq!(s.pending_ops(), 0, "local accounts queue nothing");
    }

    #[test]
    fn undo_cancels_a_queued_move() {
        let s = Store::open_temp("undo").unwrap();
        let mut a = crate::account::Account { name: "I".into(), identities: vec![Identity { email: "me@example.test".into(), ..Default::default() }], ..Default::default() };
        s.save_account(&mut a).unwrap();
        let inbox = s.upsert_folder(a.id, "INBOX", "/", Role::Inbox, false).unwrap();
        let arch = s.upsert_folder(a.id, "Archive", "/", Role::Archive, false).unwrap();
        let raw = b"Subject: x

y
";
        let (id, _) = s.insert_message(&store::NewMessage { account_id: a.id, folder_id: inbox, uid: 7, flags: 0, keywords: &[], size: 0, internal_date: 0, modseq: 0, raw, full: true }).unwrap();
        archive(&s, &[id]).unwrap();
        assert_eq!(s.pending_ops(), 1);
        undo_move(&s, &[(id, inbox)]).unwrap();
        assert_eq!(s.pending_ops(), 0);
        assert_eq!(s.list(&store::View::Folder(inbox), Default::default(), false, 10).len(), 1);
        let _ = arch;
    }

    #[test]
    fn delete_in_junk_goes_to_trash() {
        let s = Store::open_temp("junkdel").unwrap();
        let mut a = crate::account::Account { name: "I".into(), identities: vec![Identity { email: "me@example.test".into(), ..Default::default() }], ..Default::default() };
        s.save_account(&mut a).unwrap();
        let junk = s.upsert_folder(a.id, "Junk", "/", Role::Junk, false).unwrap();
        let put = |uid: i64| s.insert_message(&store::NewMessage { account_id: a.id, folder_id: junk, uid, flags: 0, keywords: &[], size: 0, internal_date: 0, modseq: 0, raw: b"Subject: x\r\n\r\ny\r\n", full: true }).unwrap().0;
        // No Trash on the server: deleting would be for good, so the window asks first.
        let id = put(1);
        assert!(delete_is_permanent(&s, &[id]));
        let trash = s.upsert_folder(a.id, "Trash", "/", Role::Trash, false).unwrap();
        assert!(!delete_is_permanent(&s, &[id]));
        delete(&s, &[id]).unwrap();
        let ops = s.ops(a.id);
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].1, "move", "moved, not expunged");
        assert_eq!(ops[0].2["dest"], trash);
        // In Trash, deleting is for good.
        let t = s.insert_message(&store::NewMessage { account_id: a.id, folder_id: trash, uid: 9, flags: 0, keywords: &[], size: 0, internal_date: 0, modseq: 0, raw: b"Subject: t\r\n\r\ny\r\n", full: true }).unwrap().0;
        assert!(delete_is_permanent(&s, &[t]));
    }

    #[test]
    fn folders() {
        let (s, acct, inbox) = local_store();
        let p = create_folder(&s, acct, None, "Projects").unwrap();
        let c = create_folder(&s, acct, Some(p), "ئەرشیف").unwrap();
        assert_eq!(s.folder(c).unwrap().path, "Projects/ئەرشیف");
        assert!(create_folder(&s, acct, None, "Projects").is_err());
        rename_folder(&s, p, "Work").unwrap();
        assert_eq!(s.folder(c).unwrap().path, "Work/ئەرشیف");
        assert!(rename_folder(&s, inbox, "x").is_err());
        assert!(delete_folder(&s, inbox).is_err());
        delete_folder(&s, c).unwrap();
        assert!(s.folder(c).is_none());
    }

    #[test]
    fn tags_in_other_scripts_get_a_keyword() {
        assert_eq!(keyword_for_tag(" Project X "), "Project_X");
        let k = keyword_for_tag("گرنگ");
        assert!(k.starts_with("tag-") && k.is_ascii() && k.len() == 14, "{k}");
        assert_eq!(k, keyword_for_tag("گرنگ"));
        assert_ne!(k, keyword_for_tag("کار"));
    }

    #[test]
    fn renaming_never_merges_folders() {
        let (s, acct, _) = local_store();
        let bills = create_folder(&s, acct, None, "Bills").unwrap();
        let sub = create_folder(&s, acct, Some(bills), "2026").unwrap();
        create_folder(&s, acct, None, "Work").unwrap();
        assert!(rename_folder(&s, bills, "Work").is_err());
        assert!(rename_folder(&s, bills, "a/b").is_err());
        assert!(rename_folder(&s, bills, "  ").is_err());
        rename_folder(&s, bills, "Bills").unwrap();
        rename_folder(&s, bills, "bills").unwrap();
        assert_eq!(s.folder(sub).unwrap().path, "bills/2026");
    }
}
