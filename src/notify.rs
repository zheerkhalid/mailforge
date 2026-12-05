//! Windows toast notifications for new mail.
//!
//! MailForge is an unpackaged desktop app, so it identifies itself to the
//! notification system with an AppUserModelID registered under
//! `HKCU\Software\Classes\AppUserModelId`. When the user clicks a toast or
//! one of its buttons while MailForge runs, the toast's argument string (for
//! example `open:<message id>`) is sent to the app through a channel.

use crate::reg;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use windows::core::{IInspectable, Interface, HSTRING};
use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{
    ToastActivatedEventArgs, ToastNotification, ToastNotificationManager, ToastNotifier,
};

/// The identity MailForge's notifications are shown under.
pub const AUMID: &str = "ZheerKhalid.MailForge";
/// All mail toasts share this group, so they can be removed by tag.
const GROUP: &str = "mail";
/// Windows shows at most five buttons.
const MAX_ACTIONS: usize = 5;
/// Longer texts are cut; the toast only shows a few lines anyway.
const MAX_TITLE: usize = 200;
const MAX_BODY: usize = 600;
/// How many recent toasts keep their click handler alive.
const KEEP: usize = 32;

/// Registers the notification identity for the current user and adopts it
/// for this process. Safe to call at every start.
///
/// `exe` is the program file; it is only used to check that the identity is
/// registered by a real installation path (an empty path is refused).
/// `icon_png` is a PNG file (the app writes its 256 px icon into its data
/// folder) shown in toasts and in Settings > Notifications.
pub fn register_aumid(exe: &Path, icon_png: Option<&Path>) -> Result<(), String> {
    if exe.as_os_str().is_empty() {
        return Err("The program path is empty.".into());
    }
    let key = format!("Software\\Classes\\AppUserModelId\\{AUMID}");
    reg::set_string(&key, "DisplayName", "MailForge")?;
    match icon_png {
        Some(png) => reg::set_string(&key, "IconUri", &png.display().to_string())?,
        None => reg::delete_value(&key, "IconUri")?,
    }
    set_process_aumid()
}

/// Makes this process's windows and toasts use [`AUMID`].
pub fn set_process_aumid() -> Result<(), String> {
    // SAFETY: a valid HSTRING that outlives the call.
    unsafe {
        windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID(&HSTRING::from(AUMID))
    }
    .map_err(|e| format!("Could not set the app identity: {e}"))
}

/// One notification.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Toast {
    /// First line, e.g. the sender's name.
    pub title: String,
    /// Following lines, e.g. the subject and a preview.
    pub body: String,
    /// Identifies the toast (for example the message id). Clicking the toast
    /// sends `open:<tag>`.
    pub tag: String,
    /// Buttons: label and the argument string sent when it is clicked.
    pub actions: Vec<(String, String)>,
}

/// Escapes text for XML content and attribute values, dropping characters
/// XML 1.0 does not allow at all.
fn xml_escape(text: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars().take(max_chars) {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' => out.push(ch),
            '\r' => {}
            c if (c as u32) < 0x20 || c == '\u{FFFE}' || c == '\u{FFFF}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Builds the toast's XML (the "ToastGeneric" template).
pub fn toast_xml(t: &Toast) -> String {
    let mut xml = format!(
        "<toast launch=\"{}\" activationType=\"foreground\">\
         <visual><binding template=\"ToastGeneric\">\
         <text hint-maxLines=\"1\">{}</text><text>{}</text>\
         </binding></visual>",
        xml_escape(&format!("open:{}", t.tag), 2048),
        xml_escape(&t.title, MAX_TITLE),
        xml_escape(&t.body, MAX_BODY),
    );
    if !t.actions.is_empty() {
        xml.push_str("<actions>");
        for (label, argument) in t.actions.iter().take(MAX_ACTIONS) {
            xml.push_str(&format!(
                "<action content=\"{}\" arguments=\"{}\" activationType=\"foreground\"/>",
                xml_escape(label, 64),
                xml_escape(argument, 2048),
            ));
        }
        xml.push_str("</actions>");
    }
    xml.push_str("<audio src=\"ms-winsoundevent:Notification.Mail\"/></toast>");
    xml
}

/// Windows limits toast tags to 64 characters; longer ones are hashed.
fn short_tag(tag: &str) -> String {
    if tag.chars().count() <= 64 {
        return tag.to_owned();
    }
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(tag.as_bytes());
    digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// Shows toasts and reports clicks on them.
pub struct Notifier {
    notifier: ToastNotifier,
    tx: Sender<String>,
    wake: Arc<dyn Fn() + Send + Sync>,
    /// Recently shown toasts, kept so their click handlers stay registered.
    recent: Mutex<VecDeque<ToastNotification>>,
}

impl Notifier {
    /// Connects to the notification system. Clicks arrive as argument strings
    /// on `tx` (`open:<tag>` for the toast itself, the action's argument for
    /// a button), after which `wake` is called. Returns `None` if toasts are
    /// unavailable (for example on Windows Server Core).
    pub fn new(tx: Sender<String>, wake: Box<dyn Fn() + Send + Sync>) -> Option<Notifier> {
        // SAFETY: keeps the multithreaded apartment alive for the process so
        // WinRT calls work from any thread, without changing the calling
        // thread's own apartment (the UI thread stays single-threaded).
        unsafe {
            let _ = windows::Win32::System::Com::CoIncrementMTAUsage();
        }
        let notifier =
            ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID)).ok()?;
        Some(Notifier {
            notifier,
            tx,
            wake: Arc::from(wake),
            recent: Mutex::new(VecDeque::new()),
        })
    }

    /// Shows a toast. A toast with the same tag replaces the earlier one.
    pub fn show(&self, t: &Toast) -> Result<(), String> {
        let err = |e: windows::core::Error| format!("Could not show the notification: {e}");
        let doc = XmlDocument::new().map_err(err)?;
        doc.LoadXml(&HSTRING::from(toast_xml(t))).map_err(err)?;
        let toast = ToastNotification::CreateToastNotification(&doc).map_err(err)?;
        if !t.tag.is_empty() {
            toast
                .SetTag(&HSTRING::from(short_tag(&t.tag)))
                .map_err(err)?;
            toast.SetGroup(&HSTRING::from(GROUP)).map_err(err)?;
        }
        let tx = self.tx.clone();
        let wake = Arc::clone(&self.wake);
        // Runs on a system thread pool thread; it only sends on a channel.
        let handler = TypedEventHandler::<ToastNotification, IInspectable>::new(
            move |_, args: &Option<IInspectable>| {
                let argument = args
                    .as_ref()
                    .and_then(|a| a.cast::<ToastActivatedEventArgs>().ok())
                    .and_then(|a| a.Arguments().ok())
                    .map(|h| h.to_string_lossy())
                    .unwrap_or_default();
                if tx.send(argument).is_ok() {
                    wake();
                }
                Ok(())
            },
        );
        toast.Activated(&handler).map_err(err)?;
        self.notifier.Show(&toast).map_err(err)?;
        if let Ok(mut recent) = self.recent.lock() {
            recent.push_back(toast);
            while recent.len() > KEEP {
                recent.pop_front();
            }
        }
        Ok(())
    }

    /// Removes the toast with this tag from the screen and Action Center,
    /// for example after the message was read elsewhere.
    pub fn remove(&self, tag: &str) {
        if let Ok(history) = ToastNotificationManager::History() {
            let _ = history.RemoveGroupedTagWithId(
                &HSTRING::from(short_tag(tag)),
                &HSTRING::from(GROUP),
                &HSTRING::from(AUMID),
            );
        }
    }

    /// Removes all of MailForge's toasts from Action Center.
    pub fn clear(&self) {
        if let Ok(history) = ToastNotificationManager::History() {
            let _ = history.ClearWithId(&HSTRING::from(AUMID));
        }
        if let Ok(mut recent) = self.recent.lock() {
            recent.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Toast {
        Toast {
            title: "Bob Example <bob@example.test>".into(),
            body: "Lunch? \"Tom & Jerry's\" place\r\nat 12".into(),
            tag: "<abc&1@example.test>".into(),
            actions: vec![
                ("Mark as read".into(), "read:<abc&1@example.test>".into()),
                ("Delete".into(), "delete:<abc&1@example.test>".into()),
            ],
        }
    }

    #[test]
    fn xml_is_escaped() {
        let xml = toast_xml(&sample());
        assert!(xml.starts_with("<toast launch=\"open:&lt;abc&amp;1@example.test&gt;\""));
        assert!(
            xml.contains("<text hint-maxLines=\"1\">Bob Example &lt;bob@example.test&gt;</text>")
        );
        assert!(xml.contains("<text>Lunch? &quot;Tom &amp; Jerry&apos;s&quot; place\nat 12</text>"));
        assert!(xml.contains(
            "<action content=\"Mark as read\" arguments=\"read:&lt;abc&amp;1@example.test&gt;\" activationType=\"foreground\"/>"
        ));
        assert!(xml.contains("template=\"ToastGeneric\""));
        // Nothing unescaped slipped through.
        let inner = ["&amp;", "&lt;", "&gt;", "&quot;", "&apos;"]
            .iter()
            .fold(xml.clone(), |s, e| s.replace(e, ""));
        assert!(!inner.contains('&'));
    }

    #[test]
    fn kurdish_and_arabic_text_pass_through() {
        let t = Toast {
            title: "دارا ئەحمەد".into(),
            body: "سڵاو، کۆبوونەوەی سبەینێ <مهم> & مرحبا بالعالم".into(),
            tag: "id-1".into(),
            actions: vec![("وەڵام".into(), "reply:id-1".into())],
        };
        let xml = toast_xml(&t);
        assert!(xml.contains(">دارا ئەحمەد</text>"));
        assert!(xml.contains("سڵاو، کۆبوونەوەی سبەینێ &lt;مهم&gt; &amp; مرحبا بالعالم"));
        assert!(xml.contains("content=\"وەڵام\""));
    }

    #[test]
    fn invalid_characters_and_limits() {
        let t = Toast {
            title: "a\u{0}b\u{7}c\u{FFFF}".into(),
            body: "x".repeat(5000),
            tag: String::new(),
            actions: (0..9).map(|i| (format!("B{i}"), format!("a{i}"))).collect(),
        };
        let xml = toast_xml(&t);
        assert!(xml.contains(">abc</text>"));
        assert!(xml.contains(&format!("<text>{}</text>", "x".repeat(MAX_BODY))));
        assert_eq!(xml.matches("<action ").count(), MAX_ACTIONS);
        assert!(xml.contains("launch=\"open:\""));
        // No buttons, no <actions> element.
        let plain = toast_xml(&Toast::default());
        assert!(!plain.contains("<actions>"));
    }

    #[test]
    fn long_tags_are_hashed() {
        assert_eq!(short_tag("id-1"), "id-1");
        let long = format!("<{}@example.test>", "z".repeat(100));
        let a = short_tag(&long);
        assert_eq!(a.len(), 32);
        assert_eq!(a, short_tag(&long));
        assert_ne!(a, short_tag(&format!("{long}x")));
    }
}
