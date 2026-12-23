//! Message rules ("filters"): conditions on new mail and what to do with it.
//! Blocked senders and the junk filter run first.

use crate::account::Account;
use crate::store::{self, Role, Store};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Field {
    From,
    /// To or Cc.
    Recipients,
    Subject,
    Body,
    /// The List-Id header (mailing lists).
    ListId,
    /// Any header, by name ("X-Mailer: …"): the value is `Name: text`.
    Header,
    HasAttachment,
    /// Bigger than N kilobytes.
    SizeOverKb,
}

impl Field {
    pub const ALL: [Field; 8] = [Field::From, Field::Recipients, Field::Subject, Field::Body, Field::ListId, Field::Header, Field::HasAttachment, Field::SizeOverKb];
    pub fn label(self) -> &'static str {
        match self {
            Field::From => "From",
            Field::Recipients => "To or Cc",
            Field::Subject => "Subject",
            Field::Body => "Message text",
            Field::ListId => "Mailing list",
            Field::Header => "Header",
            Field::HasAttachment => "Has attachments",
            Field::SizeOverKb => "Size over (KB)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    Contains,
    NotContains,
    Is,
    StartsWith,
    EndsWith,
    /// A regular expression (case-insensitive).
    Matches,
}

impl Op {
    pub const ALL: [Op; 6] = [Op::Contains, Op::NotContains, Op::Is, Op::StartsWith, Op::EndsWith, Op::Matches];
    pub fn label(self) -> &'static str {
        match self {
            Op::Contains => "contains",
            Op::NotContains => "does not contain",
            Op::Is => "is",
            Op::StartsWith => "starts with",
            Op::EndsWith => "ends with",
            Op::Matches => "matches pattern",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    pub field: Field,
    pub op: Op,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    MoveTo(i64),
    MarkRead,
    Star,
    Tag(String),
    Delete,
    Junk,
    Archive,
}

impl Action {
    pub fn label(&self, store: &Store) -> String {
        match self {
            Action::MoveTo(f) => format!("Move to {}", store.folder(*f).map(|f| f.path).unwrap_or_else(|| "(missing folder)".into())),
            Action::MarkRead => "Mark as read".into(),
            Action::Star => "Star".into(),
            Action::Tag(t) => format!("Tag \"{t}\""),
            Action::Delete => "Delete".into(),
            Action::Junk => "Mark as junk".into(),
            Action::Archive => "Archive".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    /// All conditions must match (otherwise any one).
    pub match_all: bool,
    pub conditions: Vec<Condition>,
    pub actions: Vec<Action>,
    /// Do not run later rules on a matching message.
    pub stop: bool,
    /// Only for this account (None: every account).
    pub account: Option<i64>,
}

impl Default for Rule {
    fn default() -> Self {
        Rule { id: 0, name: "New rule".into(), enabled: true, match_all: true, conditions: Vec::new(), actions: Vec::new(), stop: false, account: None }
    }
}

pub fn rules(store: &Store) -> Vec<Rule> {
    let mut st = match store.conn.prepare("SELECT id, data FROM rules ORDER BY sort, id") {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        .map(|rows| {
            rows.flatten()
                .filter_map(|(id, d)| serde_json::from_str::<Rule>(&d).ok().map(|mut r| {
                    r.id = id;
                    r
                }))
                .collect()
        })
        .unwrap_or_default()
}

pub fn save_rule(store: &Store, rule: &mut Rule) -> Result<(), String> {
    if rule.conditions.is_empty() {
        return Err("Add at least one condition.".into());
    }
    if rule.actions.is_empty() {
        return Err("Add at least one action.".into());
    }
    for c in &rule.conditions {
        if c.op == Op::Matches {
            regex::RegexBuilder::new(&c.value).case_insensitive(true).build().map_err(|e| format!("The pattern \"{}\" is not valid: {e}", c.value))?;
        }
    }
    let data = serde_json::to_string(rule).map_err(|e| e.to_string())?;
    if rule.id > 0 {
        store.conn.execute("UPDATE rules SET data=?1 WHERE id=?2", rusqlite::params![data, rule.id]).map_err(|e| e.to_string())?;
    } else {
        let sort: i64 = store.conn.query_row("SELECT coalesce(max(sort),0)+1 FROM rules", [], |r| r.get(0)).unwrap_or(1);
        store.conn.execute("INSERT INTO rules(sort, data) VALUES(?1, ?2)", rusqlite::params![sort, data]).map_err(|e| e.to_string())?;
        rule.id = store.conn.last_insert_rowid();
    }
    Ok(())
}

pub fn delete_rule(store: &Store, id: i64) {
    let _ = store.conn.execute("DELETE FROM rules WHERE id=?", [id]);
}

/// Moves a rule up (-1) or down (+1) in the order.
pub fn move_rule(store: &Store, id: i64, delta: i64) {
    let list = rules(store);
    let Some(i) = list.iter().position(|r| r.id == id) else { return };
    let j = i as i64 + delta;
    if j < 0 || j >= list.len() as i64 {
        return;
    }
    let mut ids: Vec<i64> = list.iter().map(|r| r.id).collect();
    ids.swap(i, j as usize);
    for (n, id) in ids.iter().enumerate() {
        let _ = store.conn.execute("UPDATE rules SET sort=?1 WHERE id=?2", rusqlite::params![n as i64, id]);
    }
}

/// What a condition is checked against.
pub struct Facts {
    pub from: String,
    pub recipients: String,
    pub subject: String,
    pub body: String,
    pub list_id: String,
    pub headers: Vec<(String, String)>,
    pub has_attachment: bool,
    pub size: i64,
}

impl Facts {
    pub fn of(raw: &[u8], size: i64) -> Facts {
        let p = crate::mime::parse(raw).unwrap_or_default();
        let from = p.from.as_ref().map(|f| format!("{} <{}>", f.name, f.email)).unwrap_or_default();
        let recipients = p.to.iter().chain(p.cc.iter()).map(|m| format!("{} <{}>", m.name, m.email)).collect::<Vec<_>>().join(", ");
        let body = p.text.clone().unwrap_or_else(|| p.html.as_deref().map(crate::html::to_text).unwrap_or_default());
        Facts {
            from,
            recipients,
            subject: p.subject.clone(),
            body,
            list_id: p.list_id.clone().unwrap_or_default(),
            headers: p.headers.clone(),
            has_attachment: !p.listed_attachments().is_empty(),
            size: if size > 0 { size } else { raw.len() as i64 },
        }
    }
}

/// The facts of a stored message. When only its headers were downloaded,
/// what the list shows (sender, recipients, subject, size) is used.
pub fn facts_of(store: &Store, s: &store::Summary, raw: &[u8]) -> Facts {
    if !raw.is_empty() {
        return Facts::of(raw, s.size);
    }
    let cc = store.message(s.id).map(|m| m.cc_text).unwrap_or_default();
    Facts {
        from: format!("{} <{}>", s.from_name, s.from_addr),
        recipients: format!("{}, {cc}", s.to_text),
        subject: s.subject.clone(),
        body: String::new(),
        list_id: String::new(),
        headers: Vec::new(),
        has_attachment: s.has_attach,
        size: s.size,
    }
}

fn text_matches(hay: &str, op: Op, value: &str) -> bool {
    let h = crate::search::normalize(hay);
    let v = crate::search::normalize(value.trim());
    match op {
        Op::Contains => h.contains(&v),
        Op::NotContains => !h.contains(&v),
        Op::Is => h.trim() == v,
        Op::StartsWith => h.trim_start().starts_with(&v),
        Op::EndsWith => h.trim_end().ends_with(&v),
        Op::Matches => regex::RegexBuilder::new(value).case_insensitive(true).size_limit(1 << 20).build().map(|r| r.is_match(hay)).unwrap_or(false),
    }
}

pub fn condition_matches(c: &Condition, f: &Facts) -> bool {
    match c.field {
        Field::From => text_matches(&f.from, c.op, &c.value),
        Field::Recipients => text_matches(&f.recipients, c.op, &c.value),
        Field::Subject => text_matches(&f.subject, c.op, &c.value),
        Field::Body => text_matches(&f.body, c.op, &c.value),
        Field::ListId => text_matches(&f.list_id, c.op, &c.value),
        Field::Header => {
            let (name, value) = c.value.split_once(':').unwrap_or((c.value.as_str(), ""));
            let hits: Vec<&String> = f.headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name.trim())).map(|(_, v)| v).collect();
            if c.op == Op::NotContains {
                hits.iter().all(|v| text_matches(v, Op::NotContains, value))
            } else {
                hits.iter().any(|v| text_matches(v, c.op, value))
            }
        }
        Field::HasAttachment => f.has_attachment == !matches!(c.op, Op::NotContains),
        Field::SizeOverKb => c.value.trim().parse::<i64>().is_ok_and(|kb| f.size > kb * 1024),
    }
}

pub fn rule_matches(r: &Rule, f: &Facts) -> bool {
    if r.conditions.is_empty() {
        return false;
    }
    if r.match_all {
        r.conditions.iter().all(|c| condition_matches(c, f))
    } else {
        r.conditions.iter().any(|c| condition_matches(c, f))
    }
}

/// Runs blocked senders, the junk filter and the rules over new Inbox
/// messages. Returns the ones still in the Inbox afterwards.
pub fn apply_new(store: &Store, account: &Account, ids: &[i64]) -> Vec<i64> {
    let all = rules(store);
    let mut kept = Vec::new();
    for id in ids {
        let Some(s) = store.summary(*id) else { continue };
        if store.is_blocked(&s.from_addr) {
            let _ = crate::actions::delete(store, &[*id]);
            continue;
        }
        let raw = store.raw(*id).unwrap_or_default();
        // Junk: the server's verdict (Junk flag) or our filter.
        if s.flags & store::NOTJUNK == 0 {
            let known = store.is_remote_allowed(&s.from_addr) || store.conn.query_row("SELECT 1 FROM contact_emails WHERE email=?", [&s.from_addr], |_| Ok(())).is_ok();
            let filter = if known || raw.is_empty() { None } else { crate::junk::score(store, &raw) };
            if s.flags & store::JUNK != 0 || filter.is_some_and(|p| p > crate::junk::THRESHOLD) {
                let _ = crate::actions::mark_junk(store, &[*id], true);
                continue;
            }
        }
        let facts = facts_of(store, &s, &raw);
        let mut todo = Vec::new();
        for r in all.iter().filter(|r| r.enabled && r.account.is_none_or(|a| a == account.id)) {
            if !rule_matches(r, &facts) {
                continue;
            }
            todo.extend(r.actions.iter().cloned());
            if r.stop {
                break;
            }
        }
        if !run_actions(store, &todo, &[*id]) {
            kept.push(*id);
        }
    }
    kept
}

/// Runs actions; returns true when the messages left their folder. Marks
/// and tags come first, whatever the order: once a message is on its way to
/// another folder they would no longer reach it.
pub fn run_actions(store: &Store, actions: &[Action], ids: &[i64]) -> bool {
    let place = |id: &i64| store.conn.query_row("SELECT folder_id, hidden FROM messages WHERE id=?", [id], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))).ok();
    let before: Vec<_> = ids.iter().map(place).collect();
    let moves = |a: &&Action| matches!(a, Action::MoveTo(_) | Action::Delete | Action::Junk | Action::Archive);
    for a in actions.iter().filter(|a| !moves(a)).chain(actions.iter().filter(moves)) {
        let _ = match a {
            Action::MoveTo(f) => crate::actions::move_to(store, ids, *f),
            Action::MarkRead => crate::actions::mark_read(store, ids, true),
            Action::Star => crate::actions::star(store, ids, true),
            Action::Tag(t) => crate::actions::set_tag(store, ids, t, true),
            Action::Delete => crate::actions::delete(store, ids),
            Action::Junk => crate::actions::mark_junk(store, ids, true),
            Action::Archive => crate::actions::archive(store, ids),
        };
        // The first move that worked decides.
        if moves(&a) && ids.iter().map(place).ne(before.iter().copied()) {
            return true;
        }
    }
    false
}

/// Runs one rule over a folder now; returns how many messages matched.
pub fn run_on_folder(store: &Store, rule: &Rule, folder: i64) -> usize {
    let mut n = 0;
    for id in store.folder_message_ids(folder) {
        let Some(s) = store.summary(id) else { continue };
        let raw = store.raw(id).unwrap_or_default();
        if rule_matches(rule, &facts_of(store, &s, &raw)) {
            run_actions(store, &rule.actions, &[id]);
            n += 1;
        }
    }
    n
}

#[allow(dead_code)]
fn _role_used(_: Role) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{Identity, Kind};

    fn facts(raw: &str) -> Facts {
        Facts::of(raw.as_bytes(), 0)
    }

    #[test]
    fn conditions() {
        let f = facts("From: Newsletter <news@shop.example.test>\r\nTo: me@example.test\r\nSubject: Weekly deals – داشکاندن\r\nList-Id: Deals <deals.shop.example.test>\r\nX-Mailer: BulkSend 2\r\n\r\nBig sale today\r\n");
        let c = |field, op, value: &str| condition_matches(&Condition { field, op, value: value.into() }, &f);
        assert!(c(Field::From, Op::Contains, "shop.example.test"));
        assert!(c(Field::From, Op::Contains, "NEWSLETTER"), "case-insensitive");
        assert!(c(Field::Subject, Op::Contains, "داشکاندن"));
        assert!(c(Field::Subject, Op::StartsWith, "weekly"));
        assert!(c(Field::ListId, Op::Contains, "deals.shop"));
        assert!(c(Field::Header, Op::Contains, "X-Mailer: bulksend"));
        assert!(!c(Field::Header, Op::Contains, "X-Other: bulksend"));
        assert!(c(Field::Body, Op::NotContains, "invoice"));
        assert!(c(Field::Subject, Op::Matches, r"^weekly\s+deals"));
        assert!(!c(Field::HasAttachment, Op::Is, ""));
        assert!(!c(Field::SizeOverKb, Op::Is, "100"));
        let r = Rule { conditions: vec![Condition { field: Field::From, op: Op::Contains, value: "nobody".into() }, Condition { field: Field::Subject, op: Op::Contains, value: "deals".into() }], match_all: false, ..Default::default() };
        assert!(rule_matches(&r, &f));
        assert!(!rule_matches(&Rule { match_all: true, ..r }, &f));
    }

    #[test]
    fn rules_run_on_new_mail() {
        let s = Store::open_temp("rules").unwrap();
        let mut a = Account { name: "L".into(), kind: Kind::Local, identities: vec![Identity { email: "me@example.test".into(), ..Default::default() }], ..Default::default() };
        s.save_account(&mut a).unwrap();
        let inbox = crate::actions::local_folder(&s, a.id, Role::Inbox).unwrap();
        let news = crate::actions::create_folder(&s, a.id, None, "News").unwrap();
        let mut r = Rule { name: "News".into(), conditions: vec![Condition { field: Field::ListId, op: Op::Contains, value: "deals".into() }], actions: vec![Action::MarkRead, Action::MoveTo(news)], ..Default::default() };
        save_rule(&s, &mut r).unwrap();
        assert!(save_rule(&s, &mut Rule::default()).is_err());
        let ins = |uid: i64, raw: &str| s.insert_message(&store::NewMessage { account_id: a.id, folder_id: inbox, uid, flags: 0, keywords: &[], size: 0, internal_date: 0, modseq: 0, raw: raw.as_bytes(), full: true }).unwrap().0;
        let n1 = ins(1, "From: news@shop.example.test\r\nList-Id: <deals.shop.example.test>\r\nSubject: sale\r\n\r\nx\r\n");
        let n2 = ins(2, "From: bob@example.test\r\nSubject: lunch?\r\n\r\nx\r\n");
        let n3 = ins(3, "From: pest@spam.example.test\r\nSubject: buy\r\n\r\nx\r\n");
        s.block("pest@spam.example.test", true);
        let kept = apply_new(&s, &a, &[n1, n2, n3]);
        assert_eq!(kept, vec![n2]);
        let m1 = s.summary(n1).unwrap();
        assert_eq!(m1.folder_id, news);
        assert!(m1.seen());
        assert_eq!(s.summary(n3).unwrap().folder_id, s.folder_by_role(a.id, Role::Trash).unwrap().id, "blocked sender goes to Trash");
        assert_eq!(rules(&s).len(), 1);
    }

    #[test]
    fn every_matching_rule_counts_and_header_only_mail_is_sorted_too() {
        let s = Store::open_temp("rules2").unwrap();
        let mut a = Account { name: "L".into(), kind: Kind::Local, identities: vec![Identity { email: "me@example.test".into(), ..Default::default() }], ..Default::default() };
        s.save_account(&mut a).unwrap();
        let inbox = crate::actions::local_folder(&s, a.id, Role::Inbox).unwrap();
        let shop = crate::actions::create_folder(&s, a.id, None, "Shop").unwrap();
        let from = |v: &str| vec![Condition { field: Field::From, op: Op::Contains, value: v.into() }];
        // The move comes first, the star belongs to a later rule.
        save_rule(&s, &mut Rule { name: "Move".into(), conditions: from("shop.example"), actions: vec![Action::MoveTo(shop)], ..Default::default() }).unwrap();
        save_rule(&s, &mut Rule { name: "Read".into(), conditions: from("shop.example"), actions: vec![Action::MarkRead], ..Default::default() }).unwrap();
        // This folder does not exist: the message stays and is still news.
        save_rule(&s, &mut Rule { name: "Gone".into(), conditions: from("bob@"), actions: vec![Action::MoveTo(9999)], ..Default::default() }).unwrap();
        let ins = |uid: i64, raw: &str, full| s.insert_message(&store::NewMessage { account_id: a.id, folder_id: inbox, uid, flags: 0, keywords: &[], size: 0, internal_date: 0, modseq: 0, raw: raw.as_bytes(), full }).unwrap().0;
        let headers_only = ins(1, "From: Shop <news@shop.example>\r\nSubject: sale\r\n\r\n", false);
        let bob = ins(2, "From: bob@example.test\r\nSubject: hi\r\n\r\nx\r\n", true);
        assert_eq!(apply_new(&s, &a, &[headers_only, bob]), vec![bob]);
        let m = s.summary(headers_only).unwrap();
        assert_eq!(m.folder_id, shop);
        assert!(m.seen());
    }
}
