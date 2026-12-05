//! End-to-end checks against a real IMAP/SMTP/POP3 server running on this
//! computer (GreenMail in Docker). Skipped unless MF_GREENMAIL=1.
//!
//! docker run -d --name mf-greenmail -p 127.0.0.1:3025:3025 -p 127.0.0.1:3143:3143 -p 127.0.0.1:3110:3110 \
//!   -e GREENMAIL_OPTS="-Dgreenmail.setup.test.all -Dgreenmail.hostname=0.0.0.0 \
//!   -Dgreenmail.users=alice:pw-alice@example.test,bob:pw-bob@example.test -Dgreenmail.users.login=email" \
//!   greenmail/standalone:2.1.2

use mailforge::account::{Account, Identity, Kind, Security, Server};
use mailforge::store::{Role, Store, View};
use mailforge::{actions, compose, sync};

fn enabled() -> bool {
    std::env::var("MF_GREENMAIL").is_ok()
}

fn account(store: &Store, email: &str, password: &str, kind: Kind) -> Account {
    let srv = |port| Server { host: "127.0.0.1".into(), port, security: Security::Plain, username: email.into(), ..Default::default() };
    let mut a = Account {
        name: email.into(),
        kind,
        incoming: srv(if kind == Kind::Pop3 { 3110 } else { 3143 }),
        outgoing: srv(3025),
        identities: vec![Identity { name: email.split('@').next().unwrap_or("").into(), email: email.into(), ..Default::default() }],
        ..Default::default()
    };
    store.save_account(&mut a).unwrap();
    store.set_secret(&a.secret_key("password"), password).unwrap();
    a
}

fn round(store: &Store, a: &Account) -> Vec<i64> {
    let mut c = sync::connect(store, a).expect("connect to GreenMail");
    let r = sync::sync_account(store, &mut c, a, None, &|_| {}).expect("sync");
    c.logout();
    r
}

#[test]
fn greenmail_round_trip() {
    if !enabled() {
        eprintln!("skipped: set MF_GREENMAIL=1 with GreenMail running on localhost");
        return;
    }
    let tag = mailforge::util::random_hex(4);
    let store = Store::open_temp("greenmail").unwrap();
    let alice = account(&store, "alice@example.test", "pw-alice", Kind::Imap);
    let bob = account(&store, "bob@example.test", "pw-bob", Kind::Imap);
    round(&store, &alice);
    round(&store, &bob);

    // Alice sends Bob a message with an attachment, in Kurdish and English.
    let mut d = compose::new_draft(&alice, 0);
    d.to = "Bob <bob@example.test>".into();
    d.subject = format!("ڕاپۆرتی هەفتانە – weekly report {tag}");
    d.text = "سڵاو Bob, the report is attached.".into();
    let file = std::env::temp_dir().join(format!("mf-gm-{tag}.txt"));
    std::fs::write(&file, "numbers").unwrap();
    d.attachments.push(compose::DraftAttachment { name: "report.txt".into(), mime: "text/plain".into(), path: file.clone(), size: 7 });
    let built = compose::build(&d, &alice, mailforge::util::now(), None).unwrap();
    sync::queue_send(&store, alice.id, &built, &d.subject, 0, 0, 0, "").unwrap();
    let ev = sync::send_due(&store, mailforge::util::now());
    assert!(matches!(ev.as_slice(), [sync::Event::Sent { .. }]), "{ev:?}");

    // Bob receives it.
    let mut got = Vec::new();
    for _ in 0..20 {
        got = round(&store, &bob);
        if !got.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    assert_eq!(got.len(), 1, "Bob got the message");
    let row = store.message(got[0]).unwrap();
    assert_eq!(row.summary.subject, d.subject);
    assert!(row.summary.has_attach);
    let parsed = mailforge::mime::parse(&store.raw(got[0]).unwrap()).unwrap();
    assert!(parsed.text.unwrap().contains("سڵاو Bob"));

    // Search finds it in Kurdish and English.
    assert_eq!(store.list(&View::Search(format!("هەفتانە {tag}")), Default::default(), false, 10).len(), 1);
    assert_eq!(store.list(&View::Search(format!("weekly {tag}")), Default::default(), false, 10).len(), 1);

    // Flags, a reply, a move and a delete, all through the server.
    actions::mark_read(&store, &got, true).unwrap();
    actions::star(&store, &got, true).unwrap();
    let reply = compose::reply(&bob, &parsed_of(&store, got[0]), got[0], false, 0);
    let rb = compose::build(&reply, &bob, mailforge::util::now(), None).unwrap();
    sync::queue_send(&store, bob.id, &rb, &reply.subject, 0, 0, got[0], "Reply").unwrap();
    assert!(matches!(sync::send_due(&store, mailforge::util::now()).as_slice(), [sync::Event::Sent { .. }]));
    let f = actions::create_folder(&store, bob.id, None, &format!("Reports-{tag}")).unwrap();
    round(&store, &bob);
    actions::move_to(&store, &got, store.folder(f).map(|x| x.id).unwrap()).unwrap();
    round(&store, &bob);
    let moved = store.summary(got[0]).expect("the moved message keeps its identity or is fetched again");
    let _ = moved;
    let in_folder = store.list(&View::Folder(f), Default::default(), false, 10);
    assert_eq!(in_folder.len(), 1);
    assert!(in_folder[0].seen() && in_folder[0].flagged());
    assert!(in_folder[0].flags & mailforge::store::ANSWERED != 0, "answered after the reply");

    // Alice gets the reply in the same conversation as her sent message.
    let mut replies = Vec::new();
    for _ in 0..20 {
        replies = round(&store, &alice);
        if !replies.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    assert_eq!(replies.len(), 1);
    let r = store.summary(replies[0]).unwrap();
    assert!(r.subject.starts_with("Re: "));

    // Delete: to Trash (created on the server if missing), then for good.
    actions::delete(&store, &[in_folder[0].id]).unwrap();
    round(&store, &bob);
    let trash = store.folder_by_role(bob.id, Role::Trash).expect("Trash");
    let t = store.list(&View::Folder(trash.id), Default::default(), false, 10);
    assert_eq!(t.len(), 1);
    actions::empty_folder(&store, trash.id).unwrap();
    round(&store, &bob);
    assert!(store.list(&View::Folder(trash.id), Default::default(), false, 10).is_empty());

    // POP3 sees Alice's inbox too.
    let pop = account(&store, "alice@example.test", "pw-alice", Kind::Pop3);
    let ids = mailforge::pop3::sync(&store, &pop).expect("pop3");
    assert!(!ids.is_empty());
    let _ = std::fs::remove_file(file);
}

fn parsed_of(store: &Store, id: i64) -> mailforge::mime::Parsed {
    mailforge::mime::parse(&store.raw(id).unwrap()).unwrap()
}
