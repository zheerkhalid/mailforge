//! Manual check: registers the notification identity, shows one toast with
//! invented text and prints whatever the user clicks within 30 seconds.
//!
//! Run with `cargo run --example toast_spike`. It writes one per-user
//! registry key: `HKCU\Software\Classes\AppUserModelId\ZheerKhalid.MailForge`.

use mailforge::notify::{register_aumid, Notifier, Toast};
use std::time::Duration;

fn main() {
    let exe = std::env::current_exe().unwrap_or_default();
    if let Err(e) = register_aumid(&exe, None) {
        eprintln!("register: {e}");
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let Some(n) = Notifier::new(tx, Box::new(|| {})) else {
        eprintln!("toasts unavailable");
        return;
    };
    let toast = Toast {
        title: "Bob Example".into(),
        body: "Lunch? — Shall we meet at 12 at the usual place?".into(),
        tag: "spike-1@example.test".into(),
        actions: vec![
            ("Mark as read".into(), "read:spike-1@example.test".into()),
            ("Delete".into(), "delete:spike-1@example.test".into()),
        ],
    };
    match n.show(&toast) {
        Ok(()) => println!("shown; click it within 30 s"),
        Err(e) => {
            eprintln!("{e}");
            return;
        }
    }
    match rx.recv_timeout(Duration::from_secs(30)) {
        Ok(arg) => println!("activated: {arg}"),
        Err(_) => println!("no click"),
    }
    n.clear();
}
