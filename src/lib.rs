//! MailForge: a private, local-first email client for Windows.
//!
//! The logic lives in this library so that it can be tested; `main.rs` only
//! parses the command line and opens the window.
pub mod account;
pub mod actions;
pub mod autoconfig;
pub mod backup;
pub mod carddav;
pub mod compose;
pub mod contacts;
pub mod demo;
pub mod html;
pub mod ics;
pub mod imap;
pub mod import;
pub mod junk;
pub mod mime;
pub mod oauth;
pub mod pgp;
pub mod pop3;
pub mod rules;
pub mod search;
pub mod settings;
pub mod smtp;
pub mod store;
pub mod sync;
pub mod sys;
pub mod testserver;
pub mod util;
pub mod vcard;
pub mod webview;
