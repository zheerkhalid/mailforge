//! `MailForge.exe --selftest`: a full round trip against a mail server that
//! runs inside this process on 127.0.0.1, with invented addresses. Nothing
//! on this PC outside a temporary folder is touched, and no real server is
//! contacted.

use crate::account::{Account, Identity, Security, Server};
use crate::store::{Role, Store, View};
use crate::testserver::{FakeOptions, FakeServer};

const ALICE: &str = "alice@example.test";
const BOB: &str = "bob@example.test";

fn check(ok: bool, what: &str, log: &mut Vec<String>) -> Result<(), String> {
    if ok {
        log.push(format!("ok    {what}"));
        Ok(())
    } else {
        Err(format!("FAILED {what}"))
    }
}

pub fn run() -> Result<Vec<String>, String> {
    let mut log = Vec::new();
    let srv = FakeServer::start(FakeOptions::default());
    srv.add_user(ALICE, "pw-alice");
    srv.add_user(BOB, "pw-bob");
    for (f, u) in [("Sent", "\\Sent"), ("Drafts", "\\Drafts"), ("Trash", "\\Trash"), ("Archive", "\\Archive"), ("Junk", "\\Junk")] {
        srv.add_folder(ALICE, f, Some(u));
    }
    log.push(format!("Local test server on 127.0.0.1 (IMAP {}, SMTP {})", srv.imap_port, srv.smtp_port));

    let store = Store::open_temp("selftest")?;
    let local = |port| Server { host: "127.0.0.1".into(), port, security: Security::Plain, username: ALICE.into(), ..Default::default() };
    let mut a = Account {
        name: "Self-test".into(),
        incoming: local(srv.imap_port),
        outgoing: local(srv.smtp_port),
        identities: vec![Identity { name: "Alice Example".into(), email: ALICE.into(), ..Default::default() }],
        ..Default::default()
    };
    store.save_account(&mut a)?;
    store.set_secret(&a.secret_key("password"), "pw-alice")?;
    check(store.secret(&a.secret_key("password")).as_deref() == Some("pw-alice"), "password stored with Windows protection", &mut log)?;

    // Incoming mail, including Kurdish and Arabic.
    srv.deliver(ALICE, "INBOX", "From: Bob <bob@example.test>\r\nTo: alice@example.test\r\nSubject: Lunch on Friday?\r\nMessage-ID: <s1@example.test>\r\nDate: Mon, 5 Jan 2026 10:00:00 +0000\r\n\r\nShall we meet at noon?\r\n".as_bytes(), &[]);
    srv.deliver(ALICE, "INBOX", "From: Bob <bob@example.test>\r\nTo: alice@example.test\r\nSubject: =?utf-8?b?2qnbhtio2YjZiNmG25XZiNuV24wg2KrbjNmF?=\r\nMessage-ID: <s2@example.test>\r\nDate: Mon, 5 Jan 2026 11:00:00 +0000\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nسڵاو، کۆبوونەوەکە سبەینێیە.\r\n".as_bytes(), &[]);

    let mut c = crate::sync::connect(&store, &a).map_err(|e| e.message)?;
    let new = crate::sync::sync_account(&store, &mut c, &a, None, &|_| {}).map_err(|e| e.message)?;
    check(new.len() == 2, "two new messages downloaded", &mut log)?;
    let inbox = store.folder_by_role(a.id, Role::Inbox).ok_or("no Inbox")?;
    check(store.folder_by_role(a.id, Role::Sent).is_some(), "special folders recognised", &mut log)?;
    let found = store.list(&View::Search("کۆبوونەوە".into()), Default::default(), false, 10);
    check(found.len() == 1, "Kurdish text is searchable", &mut log)?;

    // Flags and moves go back to the server.
    let lunch = store.list(&View::Folder(inbox.id), Default::default(), false, 10).into_iter().find(|s| s.subject.starts_with("Lunch")).ok_or("message missing")?;
    crate::actions::mark_read(&store, &[lunch.id], true)?;
    crate::actions::archive(&store, &[lunch.id])?;
    crate::sync::replay_ops(&store, &mut c, &a, &|_| {}).map_err(|e| e.message)?;
    check(srv.messages(ALICE, "Archive").len() == 1 && srv.messages(ALICE, "INBOX").len() == 1, "archive reached the server", &mut log)?;
    check(srv.messages(ALICE, "Archive")[0].flags.iter().any(|f| f == "\\Seen"), "read flag reached the server", &mut log)?;

    // Sending.
    let mut d = crate::compose::new_draft(&a, 0);
    d.to = BOB.into();
    d.subject = "Self-test message".into();
    d.text = "Hello Bob, this is a test.\nسڵاو".into();
    let now = crate::util::now();
    let built = crate::compose::build(&d, &a, now, None)?;
    crate::sync::queue_send(&store, a.id, &built, &d.subject, now, 0, 0, "")?;
    let events = crate::sync::send_due(&store, now + 1);
    check(events.iter().any(|e| matches!(e, crate::sync::Event::Sent { .. })), "message sent through SMTP", &mut log)?;
    check(srv.sent().iter().any(|e| e.to.iter().any(|r| r == BOB)), "server received it for bob@example.test", &mut log)?;
    check(srv.messages(BOB, "INBOX").len() == 1, "delivered to the recipient's Inbox", &mut log)?;
    crate::sync::replay_ops(&store, &mut c, &a, &|_| {}).map_err(|e| e.message)?;
    check(srv.messages(ALICE, "Sent").len() == 1, "copy saved in Sent", &mut log)?;
    c.logout();

    let _ = std::fs::remove_dir_all(&store.dir);
    Ok(log)
}
