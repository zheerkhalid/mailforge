#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use mailforge::ui::{self, Options};
use std::path::PathBuf;

const USAGE: &str = "MailForge

  MailForge.exe                         open the program
  MailForge.exe mailto:someone@example.com?subject=Hello
                                        open a new message from an email link
  MailForge.exe --compose [to=a@b.c,d@e.f] [cc=...] [subject=...] [body=...]
                                        open a new message with these fields
  MailForge.exe --tray                  start hidden in the notification area
  MailForge.exe --demo                  show invented accounts and mail; no server is contacted
  MailForge.exe --screenshot <png>      render the window to a PNG and exit (uses the demo data)
        [--view <name>] [--light]       views: reader, kurdish, arabic, invite, phishing,
                                        newsletter, compose, settings, contacts, setup,
                                        search, stacked, shortcuts
  MailForge.exe --selftest              sync, flag, move and send against a mail server that
                                        runs inside MailForge on 127.0.0.1, then print the result";

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|a| a == flag);
    let value = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned();
    if has("--help") || has("-h") || has("/?") || has("--selftest") {
        mailforge::sys::attach_console();
    }
    if has("--help") || has("-h") || has("/?") {
        println!("{USAGE}");
        return Ok(());
    }
    if has("--selftest") {
        match mailforge::selftest::run() {
            Ok(log) => {
                for line in log {
                    println!("{line}");
                }
                println!("SELFTEST PASSED");
                std::process::exit(0);
            }
            Err(e) => {
                println!("{e}");
                println!("SELFTEST FAILED");
                std::process::exit(1);
            }
        }
    }
    // What the running copy should act on: an email link or --compose.
    let mut pass: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.to_ascii_lowercase().starts_with("mailto:") {
            pass.push(a.clone());
        } else if a == "--compose" {
            pass.push(a.clone());
            while let Some(n) = args.get(i + 1).filter(|n| !n.starts_with("--")) {
                pass.push(n.clone());
                i += 1;
            }
        } else if a == "--screenshot" || a == "--view" {
            i += 1;
        }
        i += 1;
    }
    let demo = has("--demo");
    let screenshot = value("--screenshot").map(PathBuf::from);
    let mut _running = None;
    if !demo && screenshot.is_none() {
        match mailforge::desktop::single_instance(&pass) {
            Some(g) => _running = Some(g),
            // Another copy is running and has been handed the arguments.
            None => return Ok(()),
        }
    }
    let options = Options {
        demo,
        screenshot,
        view: value("--view").or_else(|| std::env::var("MAILFORGE_VIEW").ok()),
        light: has("--light"),
        start_hidden: has("--tray"),
        args: pass,
    };
    ui::run(options, window_icon())
}

fn window_icon() -> egui::IconData {
    let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/icon-256.png"));
    match image::load_from_memory(bytes) {
        Ok(img) => {
            let rgba = img.into_rgba8();
            let (width, height) = rgba.dimensions();
            egui::IconData { rgba: rgba.into_raw(), width, height }
        }
        Err(_) => egui::IconData::default(),
    }
}
