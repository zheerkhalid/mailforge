//! LetterForge: a private, local-first email client for Windows.
//!
//! The logic lives in this library so that it can be tested; `main.rs` only
//! parses the command line and opens the window.
pub mod backup;
pub mod import;
pub mod sys;
pub mod util;
