//! Memory of a 100 000-message mailbox: synchronising it from a server
//! (in this process, on 127.0.0.1), listing, searching and threading it.
//! Slow, so ignored by default:
//! `cargo test --release --test mem_100k -- --ignored --nocapture`
//!
//! Heap use is counted per thread by a counting allocator, so the test
//! server's own memory (other threads) is not included. SQLite's page cache
//! is outside it (bounded by `cache_size`, 16 MB per connection).
use mailforge::account::{Account, Download, Identity, Security, Server};
use mailforge::store::{QuickFilter, Role, Store, View};
use mailforge::testserver::{FakeOptions, FakeServer};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::Instant;

struct Counting;

thread_local! {
    static CUR: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let _ = CUR.try_with(|c| {
            let n = c.get() + l.size() as isize;
            c.set(n);
            let _ = PEAK.try_with(|p| p.set(p.get().max(n)));
        });
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let _ = CUR.try_with(|c| c.set(c.get() - l.size() as isize));
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let _ = CUR.try_with(|c| {
            let n = c.get() + new as isize - l.size() as isize;
            c.set(n);
            let _ = PEAK.try_with(|p| p.set(p.get().max(n)));
        });
        System.realloc(p, l, new)
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Runs `f` and returns its result with the most extra heap it held at once (MB).
fn peak<R>(label: &str, f: impl FnOnce() -> R) -> (R, f64) {
    let base = CUR.with(|c| c.get());
    PEAK.with(|p| p.set(base));
    let t = Instant::now();
    let r = f();
    let mb = (PEAK.with(|p| p.get()) - base) as f64 / 1048576.0;
    let kept = (CUR.with(|c| c.get()) - base) as f64 / 1048576.0;
    println!("{label}: peak +{mb:.1} MB, still held +{kept:.1} MB, {:?}", t.elapsed());
    (r, mb)
}

const ME: &str = "perf@example.test";

#[test]
#[ignore]
fn memory_of_a_hundred_thousand_messages() {
    let n: u32 = std::env::var("MF_N").ok().and_then(|v| v.parse().ok()).unwrap_or(100_000);
    // No CONDSTORE/QRESYNC: the second round fetches every message's flags,
    // the most memory a resynchronisation can take.
    let srv = FakeServer::start(FakeOptions { condstore: false, qresync: false, ..Default::default() });
    srv.add_user(ME, "pw");
    srv.add_folder(ME, "Sent", Some("\\Sent"));
    let words = ["report", "invoice", "meeting", "سڵاو", "هەواڵ", "مرحبا", "project", "lunch", "budget", "travel"];
    for i in 0..n {
        let w = words[i as usize % words.len()];
        let thread = if i % 100 == 0 { 0 } else { i / 3 };
        let refs = if i % 3 == 0 && thread != 0 { String::new() } else { format!("In-Reply-To: <t{thread}-0@example.test>\r\n") };
        let raw = format!(
            "From: Sender {s} <sender{s}@example.test>\r\nTo: {ME}\r\nSubject: {w} number {thread}\r\nMessage-ID: <t{thread}-{i}@example.test>\r\n{refs}Date: Sat, 05 Dec 2026 {h:02}:{m:02}:{sec:02} +0000\r\n\r\nBody text {w} {i} lorem ipsum dolor sit amet.\r\n",
            s = i % 500,
            h = (i / 3600) % 24,
            m = (i / 60) % 60,
            sec = i % 60
        );
        srv.deliver(ME, "INBOX", raw.as_bytes(), if i % 4 == 0 { &[] } else { &["\\Seen"] });
    }
    let store = Store::open_temp("mem").unwrap();
    let local = |port| Server { host: "127.0.0.1".into(), port, security: Security::Plain, username: ME.into(), ..Default::default() };
    let mut a = Account {
        name: "Perf".into(),
        incoming: local(srv.imap_port),
        outgoing: local(srv.smtp_port),
        identities: vec![Identity { email: ME.into(), ..Default::default() }],
        ..Default::default()
    };
    a.sync.download = Download::HeadersOnly;
    store.save_account(&mut a).unwrap();
    store.set_secret(&a.secret_key("password"), "pw").unwrap();

    let round = |label: &str| {
        peak(label, || {
            let mut c = mailforge::sync::connect(&store, &a).expect("connect");
            mailforge::sync::sync_account(&store, &mut c, &a, None, &|_| {}).expect("sync");
            let pending = c.pending.len();
            c.logout();
            pending
        })
    };
    let (pending1, first) = round("first sync (headers)");
    let (pending2, second) = round("second sync (all flags)");
    let inbox = store.folder_by_role(a.id, Role::Inbox).unwrap();
    assert_eq!(inbox.total, n as i64);

    let q = QuickFilter::default();
    let (_, l1) = peak("list 500", || store.list(&View::Folder(inbox.id), q, false, 500).len());
    let (_, l2) = peak("list 500 conversations", || store.list(&View::Folder(inbox.id), q, true, 500).len());
    let (_, l3) = peak("list 5 000 (Show more x10)", || store.list(&View::Folder(inbox.id), q, false, 5000).len());
    let (_, l4) = peak("unified inbox conversations", || store.list(&View::Unified(Role::Inbox), q, true, 500).len());
    let (_, s1) = peak("search 500", || store.list(&View::Search("invoice".into()), q, false, 500).len());
    let (_, s2) = peak("search kurdish 500", || store.list(&View::Search("هەواڵ".into()), q, false, 500).len());
    let big = store.list(&View::Search("number 0".into()), q, false, 1).first().map(|s| s.thread_id).unwrap_or(0);
    let (len, t1) = peak("biggest conversation", || store.thread(big).len());
    let (_, f1) = peak("folders()", || store.folders(a.id).len());
    let (_, u1) = peak("uid map", || store.uid_map(inbox.id).len());
    println!("pending untagged responses after the rounds: {pending1}, {pending2}; conversation of {len}");

    assert!(pending1 < 1000 && pending2 < 1000, "untagged responses piled up: {pending1}, {pending2}");
    assert!(first < 24.0, "first sync held {first:.1} MB");
    assert!(second < 24.0, "second sync held {second:.1} MB");
    for (what, mb) in [("list", l1), ("conversations", l2), ("unified", l4), ("search", s1), ("search ku", s2), ("folders", f1)] {
        assert!(mb < 8.0, "{what} held {mb:.1} MB");
    }
    assert!(l3 < 32.0, "list 5000 held {l3:.1} MB");
    assert!(t1 < 16.0, "the conversation held {t1:.1} MB");
    assert!(u1 < 16.0, "uid map held {u1:.1} MB");
    let _ = std::fs::remove_dir_all(&store.dir);
}
