//! MailForge: a private, local-first email client for Windows.
//!
//! The logic lives in this library so that it can be tested; `main.rs` only
//! parses the command line and opens the window.

// Long argument lists and tuple rows are deliberate here (UI helpers, SQL rows).
#![allow(clippy::too_many_arguments, clippy::type_complexity)]
pub mod account;
pub mod actions;
pub mod applock;
pub mod autoconfig;
pub mod backup;
pub mod carddav;
pub mod compose;
pub mod contacts;
pub mod demo;
pub mod desktop;
pub mod html;
pub mod ics;
pub mod imap;
pub mod import;
pub mod junk;
pub mod keyring;
pub mod local;
pub mod mailto;
pub mod mime;
pub mod notify;
pub mod oauth;
pub mod pgp;
pub mod pop3;
pub mod reg;
pub mod rules;
pub mod search;
pub mod selftest;
pub mod settings;
pub mod smtp;
pub mod store;
pub mod sync;
pub mod sys;
pub mod testserver;
pub mod unsubscribe;
pub mod util;
pub mod vcard;
pub mod webview;
mod xmltext;
pub mod ui;
