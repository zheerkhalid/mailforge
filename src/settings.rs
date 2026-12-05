//! Window and behaviour settings, saved as JSON next to the mail database.

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeChoice {
    Dark,
    Light,
    System,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Layout {
    /// Folders | list | reading pane, side by side.
    ThreePane,
    /// Folders | list above the reading pane (for narrow windows).
    Stacked,
    /// Folders | list; messages open over the list.
    ListOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MarkRead {
    /// As soon as a message is shown.
    Immediately,
    /// After it has been shown for a few seconds.
    AfterSeconds(u32),
    /// Only with the "Mark as read" command.
    Manually,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Density {
    Comfortable,
    Compact,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: ThemeChoice,
    pub layout: Layout,
    pub density: Density,
    /// Group messages into conversations.
    pub threads: bool,
    pub mark_read: MarkRead,
    /// Show the first line of the message in the list.
    pub snippets: bool,
    /// Seconds a sent message waits so it can be taken back (0 = off).
    pub undo_send_seconds: u32,
    /// Write new messages with formatting (otherwise plain text).
    pub compose_rich: bool,
    /// Warn when a message mentions an attachment but has none.
    pub attachment_reminder: bool,
    /// Ask before sending without a subject.
    pub empty_subject_warning: bool,
    /// Show the address a link goes to and ask before opening it.
    pub confirm_links: bool,
    pub notifications: bool,
    /// Notify only for messages from contacts.
    pub notify_contacts_only: bool,
    pub tray: bool,
    /// Closing the window keeps the program running in the tray.
    pub close_to_tray: bool,
    pub start_with_windows: bool,
    /// Reading pane text zoom, 1.0 = 100%.
    pub zoom: f32,
    /// Show messages with the formatted (HTML) version when there is one.
    pub prefer_html: bool,
    /// Lock the program after this many idle minutes (0 = never). Needs a password.
    pub lock_minutes: u32,
    /// argon2 hash of the lock password; empty = no lock.
    pub lock_hash: String,
    /// Ask before deleting messages.
    pub confirm_delete: bool,
    pub folder_pane_width: f32,
    pub list_width: f32,
    /// Sizes of the window when last closed.
    pub window: Option<[f32; 4]>,
    /// The cheat sheet was shown once.
    pub seen_intro: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            theme: ThemeChoice::System,
            layout: Layout::ThreePane,
            density: Density::Comfortable,
            threads: true,
            mark_read: MarkRead::AfterSeconds(2),
            snippets: true,
            undo_send_seconds: 10,
            compose_rich: true,
            attachment_reminder: true,
            empty_subject_warning: true,
            confirm_links: true,
            notifications: true,
            notify_contacts_only: false,
            tray: true,
            close_to_tray: false,
            start_with_windows: false,
            zoom: 1.0,
            prefer_html: true,
            lock_minutes: 0,
            lock_hash: String::new(),
            confirm_delete: false,
            folder_pane_width: 230.0,
            list_width: 400.0,
            window: None,
            seen_intro: false,
        }
    }
}

impl Settings {
    pub fn load(dir: &Path) -> Settings {
        std::fs::read_to_string(dir.join("settings.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        crate::sys::write_atomic(&dir.join("settings.json"), text.as_bytes()).map_err(|e| format!("Could not save settings: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_defaults() {
        let dir = std::env::temp_dir().join(format!("mf-settings-{}", crate::util::random_hex(4)));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(Settings::load(&dir), Settings::default());
        let s = Settings { layout: Layout::Stacked, undo_send_seconds: 30, ..Default::default() };
        s.save(&dir).unwrap();
        assert_eq!(Settings::load(&dir), s);
        // Older files with missing fields still load.
        std::fs::write(dir.join("settings.json"), r#"{"threads": false}"#).unwrap();
        let s = Settings::load(&dir);
        assert!(!s.threads);
        assert_eq!(s.undo_send_seconds, 10);
        let _ = std::fs::remove_dir_all(dir);
    }
}
