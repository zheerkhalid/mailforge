//! Large mailbox check: 100 000 generated messages. Slow, so ignored by
//! default: `cargo test --release --test perf_100k -- --ignored --nocapture`.
use mailforge::account::Account;
use mailforge::store::{NewMessage, QuickFilter, Role, Store, View};
use std::time::Instant;

#[test]
#[ignore]
fn hundred_thousand_messages() {
    let s = Store::open_temp("perf").unwrap();
    let mut a = Account { name: "Perf".into(), ..Default::default() };
    s.save_account(&mut a).unwrap();
    let inbox = s.upsert_folder(a.id, "INBOX", "/", Role::Inbox, false).unwrap();
    let words = ["report", "invoice", "meeting", "سڵاو", "هەواڵ", "کۆبوونەوە", "مرحبا", "project", "lunch", "budget"];
    let t = Instant::now();
    s.conn.execute_batch("BEGIN").unwrap();
    let n = 100_000;
    for i in 0..n {
        let w = words[i % words.len()];
        let thread = i / 3;
        let refs = if i % 3 == 0 { String::new() } else { format!("In-Reply-To: <t{thread}-0@example.test>\r\n") };
        let raw = format!(
            "From: Sender {s} <sender{s}@example.test>\r\nTo: me@example.test\r\nSubject: {w} number {thread}\r\nMessage-ID: <t{thread}-{k}@example.test>\r\n{refs}Date: {date}\r\n\r\nBody text {w} {i} lorem ipsum dolor sit amet.\r\n",
            s = i % 500,
            k = i % 3,
            // A quarter of the mail shares one second (bulk mail, imports).
            date = if i % 4 == 0 { "Sat, 05 Dec 2026 10:00:00 +0000".to_string() } else { format!("Sat, 05 Dec 2026 {:02}:{:02}:{:02} +0000", (i / 3600) % 24, (i / 60) % 60, i % 60) }
        );
        s.insert_message(&NewMessage { account_id: a.id, folder_id: inbox, uid: i as i64 + 1, flags: if i % 4 == 0 { 0 } else { 1 }, keywords: &[], size: raw.len() as i64, internal_date: 1_780_000_000 + i as i64, modseq: 0, raw: raw.as_bytes(), full: i % 10 == 0 })
            .unwrap();
    }
    s.conn.execute_batch("COMMIT").unwrap();
    println!("insert {n}: {:?}", t.elapsed());
    let time = |label: &str, f: &dyn Fn() -> usize| {
        let t = Instant::now();
        let r = f();
        println!("{label}: {:?} ({r} rows)", t.elapsed());
        t.elapsed()
    };
    let q = QuickFilter::default();
    let slow = [
        time("folders()", &|| s.folders(a.id).len()),
        time("list folder flat 500", &|| s.list(&View::Folder(inbox), q, false, 500).len()),
        time("list folder threads 500", &|| s.list(&View::Folder(inbox), q, true, 500).len()),
        time("list unified inbox threads 500", &|| s.list(&View::Unified(Role::Inbox), q, true, 500).len()),
        time("list unread threads", &|| s.list(&View::Unread, q, true, 500).len()),
        time("search english", &|| s.list(&View::Search("invoice".into()), q, false, 500).len()),
        time("search kurdish", &|| s.list(&View::Search("هەواڵ".into()), q, false, 500).len()),
        time("search arabic", &|| s.list(&View::Search("مرحبا".into()), q, false, 500).len()),
        time("search from:", &|| s.list(&View::Search("from:sender42".into()), q, false, 500).len()),
        time("thread", &|| s.thread(s.list(&View::Folder(inbox), q, false, 1)[0].thread_id).len()),
    ];
    assert!(s.list(&View::Search("هەواڵ".into()), q, false, 50_000).len() >= 9_000);
    for d in slow {
        assert!(d.as_millis() < 1500, "a list query took {d:?}");
    }
    let _ = std::fs::remove_dir_all(&s.dir);
}
