//! The reading pane: the conversation, the focused message's header and
//! safety notes, its body (in the locked-down web view, or the built-in
//! simple viewer), invitations and attachments.

use super::app::{avatar_color, initials, tag_color, App, Modal, Page};
use super::theme::{pal, regular, semibold, Icon, Palette};
use super::web::Web;
use super::widgets;
use crate::html::{Block, BlockKind, Prepared};
use crate::mime::{AuthTrust, Parsed, Trust};
use crate::settings::{MarkRead, Settings};
use crate::store::{Store, Summary};
use crate::webview::{Document, WebEvent};
use eframe::egui::{self, vec2, Align2, Color32, CornerRadius, Frame, Margin, Rect, RichText, Sense, Stroke, Ui};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Instant;

/// Blocks the simple viewer lays out; longer messages are cut there (the
/// web viewer shows them whole).
const NATIVE_MAX_BLOCKS: usize = 3000;
/// Source text the simple viewer shows.
const NATIVE_MAX_SOURCE: usize = 1024 * 1024;

/// Where the bytes of the message to show come from.
pub(crate) enum RawSource {
    Bytes(Vec<u8>),
    /// The stored .eml file (read on the worker, not the UI thread).
    File(PathBuf),
}

/// Everything [`Shown::build`] needs, so that it can run off the UI thread.
pub(crate) struct BuildInput {
    pub id: i64,
    pub raw: RawSource,
    /// The store's folder: OpenPGP opens its own connection for the keyring.
    pub dir: PathBuf,
    /// Whose sender checks to believe (the message's account).
    pub auth: AuthTrust,
    /// The sender is on the "always show pictures" list.
    pub remote_listed: bool,
    /// "Show pictures" was clicked for this message.
    pub allow_once: bool,
    pub prefer_html: bool,
    pub passphrases: Vec<String>,
}

/// A message being prepared on a worker thread.
pub(crate) struct Building {
    pub id: i64,
    rx: Receiver<Option<Shown>>,
}

/// The focused message, ready to show.
pub(crate) struct Shown {
    #[allow(dead_code)]
    pub id: i64,
    pub raw: Vec<u8>,
    /// The message as received (headers, authentication results).
    pub outer: Parsed,
    /// What is shown: the decrypted inner message, or the same as `outer`.
    pub content: Parsed,
    /// Bytes `content` was parsed from (for its attachments).
    pub content_raw: Vec<u8>,
    pub prepared: Option<Prepared>,
    pub blocks: Vec<Block>,
    pub resources: HashMap<String, (String, Vec<u8>)>,
    pub html: bool,
    pub invite: Option<crate::ics::Invite>,
    /// (good, text) about OpenPGP.
    pub pgp: Option<(bool, String)>,
    pub needs_passphrase: bool,
    pub rtl: bool,
    /// The trust badge, from the checks of the account's own servers.
    pub trust: Trust,
    /// Remote pictures are loaded in this document.
    pub allow_remote: bool,
    /// The sender is on the "always show pictures" list, but this message's
    /// sender could not be verified, so its pictures were not loaded.
    pub listed_but_unverified: bool,
    images: HashMap<String, Option<egui::TextureHandle>>,
}

#[derive(Default)]
pub(crate) struct Reader {
    pub focused: Option<i64>,
    pub summary: Option<Summary>,
    pub thread: Vec<Summary>,
    pub shown: Option<Shown>,
    /// The focused message is being prepared off the UI thread.
    pub building: Option<Building>,
    pub fetching: bool,
    pub body_error: Option<String>,
    pub show_source: bool,
    pub allow_once: bool,
    pub plain: bool,
    /// The web view must be given the document again.
    pub dirty: bool,
    pub read_timer: Option<Instant>,
    pub flags_changed: bool,
    pub passphrase: String,
    pub passphrases: Vec<String>,
    pub thread_open: bool,
    pub zoom: f32,
}

fn decrypt(store: &Store, raw: &[u8], passphrases: &[String]) -> Result<(Vec<u8>, Option<crate::pgp::Verification>), bool> {
    let Some(armored) = crate::pgp::find_encrypted(raw) else { return Err(false) };
    let secrets = crate::keyring::all_secrets(store);
    if secrets.is_empty() {
        return Err(false);
    }
    let publics = crate::keyring::all_public(store);
    let pub_refs: Vec<&str> = publics.iter().map(|s| s.as_str()).collect();
    let mut tries: Vec<(&str, &str)> = Vec::new();
    for s in &secrets {
        tries.push((s, ""));
        for p in passphrases {
            tries.push((s, p));
        }
    }
    let mut wrong_pass = false;
    for t in &tries {
        match crate::pgp::decrypt(&armored, &[*t], &pub_refs) {
            Ok(d) => return Ok((d.data, d.signature)),
            Err(e) => {
                if e.to_lowercase().contains("passphrase") || e.to_lowercase().contains("password") {
                    wrong_pass = true;
                }
            }
        }
    }
    Err(wrong_pass)
}

pub(crate) fn signer_text(v: &crate::pgp::Verification, from_email: &str) -> (bool, String) {
    if v.valid {
        let who = v.signer_user.clone().unwrap_or_else(|| v.signer_key_id.clone().unwrap_or_default());
        // A good signature only vouches for the sender if the key belongs to
        // the address in From; anyone can sign a message that claims to be
        // from someone else.
        let from = from_email.trim().to_lowercase();
        // "notbob@x" must not vouch for "bob@x": the whole address counts.
        let address = who.rsplit_once('<').map(|(_, a)| a.trim_end_matches('>')).unwrap_or(&who).trim().to_lowercase();
        if !from.is_empty() && address != from {
            return (false, format!("Signed by {who}, which is not the sender's address ({from_email})"));
        }
        (true, format!("Signed by {who} (signature checked)"))
    } else if let Some(k) = &v.signer_key_id {
        (false, format!("Signed with key {k}, which is not in your keyring or does not match"))
    } else {
        (false, "The signature does not match the message".into())
    }
}

impl Shown {
    /// Starts preparing a message on a worker thread. The result is picked
    /// up by [`Reader::tick`]; `ctx` is asked to repaint when it is ready.
    pub fn spawn(input: BuildInput, ctx: &egui::Context) -> Building {
        let (tx, rx) = std::sync::mpsc::channel();
        let id = input.id;
        let ctx = ctx.clone();
        let _ = std::thread::Builder::new().name("prepare".into()).spawn(move || {
            let _ = tx.send(Shown::build(input));
            ctx.request_repaint();
        });
        Building { id, rx }
    }

    /// Parses, decrypts and cleans a message for display. Slow for big
    /// formatted mail: call it through [`Shown::spawn`] from the window.
    pub fn build(input: BuildInput) -> Option<Shown> {
        let BuildInput { id, raw, dir, auth, remote_listed, allow_once, prefer_html, passphrases } = input;
        let raw = match raw {
            RawSource::Bytes(b) => b,
            RawSource::File(p) => std::fs::read(p).ok()?,
        };
        let outer = crate::mime::parse(&raw).unwrap_or_default();
        let trust = outer.sender_trust(&auth);
        // Pictures are loaded automatically only for a listed sender whose
        // address was confirmed by the account's own servers: anyone can
        // write a listed address into From.
        let allow_remote = allow_once || (remote_listed && trust == Trust::Verified);
        let listed_but_unverified = remote_listed && trust != Trust::Verified;
        let mut content = outer.clone();
        let mut content_raw = raw.clone();
        let mut pgp = None;
        let mut needs_passphrase = false;
        let store = if outer.encrypted || outer.signed { Store::open(&dir).ok() } else { None };
        if let (true, Some(store)) = (outer.encrypted, &store) {
            match decrypt(store, &raw, &passphrases) {
                Ok((data, sig)) => {
                    content = crate::mime::parse(&data).unwrap_or_else(|| Parsed { text: Some(String::from_utf8_lossy(&data).to_string()), ..Default::default() });
                    content_raw = data;
                    let from = outer.from.as_ref().map(|f| f.email.clone()).unwrap_or_default();
                    pgp = Some(match sig.as_ref().map(|v| signer_text(v, &from)) {
                        Some((ok, t)) => (ok, format!("Encrypted message. {t}.")),
                        None => (true, "Encrypted message, decrypted on this computer.".into()),
                    });
                }
                Err(pass) => {
                    needs_passphrase = pass;
                    pgp = Some((false, if pass { "This message is encrypted. Enter your key's passphrase to read it.".into() } else { "This message is encrypted, and none of your keys can open it.".into() }));
                }
            }
        } else if let (true, Some(store)) = (outer.signed, &store) {
            if let Some((entity, sig)) = crate::pgp::find_signed(&raw) {
                let publics = crate::keyring::all_public(store);
                let refs: Vec<&str> = publics.iter().map(|s| s.as_str()).collect();
                let v = crate::pgp::verify_detached(&entity, &sig, &refs);
                pgp = Some(signer_text(&v, outer.from.as_ref().map(|f| f.email.as_str()).unwrap_or("")));
            }
        }
        // Inline images become resources of the document.
        let mut resources = HashMap::new();
        let mut cids = HashMap::new();
        for (i, a) in content.attachments.iter().enumerate() {
            if let Some(cid) = &a.content_id {
                if let Some(bytes) = crate::mime::attachment_bytes(&content_raw, a.part) {
                    let path = format!("cid/{i}");
                    cids.insert(cid.trim_matches(['<', '>']).to_string(), format!("{}{path}", crate::html::ORIGIN));
                    resources.insert(path, (a.mime.clone(), bytes));
                }
            }
        }
        let use_html = prefer_html && content.html.is_some() || content.text.is_none() && content.html.is_some();
        let (prepared, blocks) = if use_html {
            let p = crate::html::prepare(content.html.as_deref().unwrap_or(""), &cids, allow_remote);
            let b = crate::html::blocks(&p.html);
            (Some(p), b)
        } else {
            (None, crate::html::text_blocks(content.text.as_deref().unwrap_or("")))
        };
        let sample = content.text.clone().unwrap_or_else(|| blocks.iter().take(5).map(|b| b.text()).collect::<Vec<_>>().join(" "));
        let rtl = crate::util::starts_rtl(&sample);
        let invite = content.calendar.as_deref().and_then(crate::ics::parse_invite);
        Some(Shown { id, raw, outer, content, content_raw, prepared, blocks, resources, html: use_html, invite, pgp, needs_passphrase, rtl, trust, allow_remote, listed_but_unverified, images: HashMap::new() })
    }

    /// The page for the web view.
    pub fn document(&self, dark: bool, source: bool) -> Document {
        let allow_remote = self.allow_remote;
        if source {
            let text = crate::util::html_escape(&String::from_utf8_lossy(&self.raw));
            let (bg, fg) = if dark { ("#161d23", "#e8eef2") } else { ("#ffffff", "#141f29") };
            let html = format!("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><style>body{{margin:0;padding:14px 18px;background:{bg};color:{fg}}}pre{{font:12.5px/1.45 Consolas,monospace;white-space:pre-wrap;word-break:break-all}}</style></head><body><pre>{text}</pre></body></html>");
            return Document { html, ..Default::default() };
        }
        let (body, paper) = match &self.prepared {
            Some(p) => (p.html.clone(), true),
            None => (crate::html::text_to_html(self.content.text.as_deref().unwrap_or("")), false),
        };
        let (bg, fg, link, quote) = if paper || !dark { ("#ffffff", "#1b1b1b", "#0b5cad", "#c4c7cc") } else { ("#161d23", "#e8eef2", "#5eead4", "#3b4954") };
        let html = format!(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta name=\"color-scheme\" content=\"{}\"><style>\
             html{{background:{bg}}}body{{margin:0;padding:16px 22px 28px;background:{bg};color:{fg};font:15px/1.55 \"Segoe UI\",Tahoma,sans-serif;overflow-wrap:anywhere}}\
             img{{max-width:100%;height:auto}}a{{color:{link}}}pre{{white-space:pre-wrap}}\
             blockquote{{margin:0 0 0 .6em;padding-inline-start:.8em;border-inline-start:3px solid {quote};color:inherit}}\
             .mf-text{{white-space:pre-wrap;unicode-bidi:plaintext}}table{{max-width:100%}}\
             </style></head><body dir=\"auto\">{body}</body></html>",
            if paper || !dark { "light" } else { "dark" }
        );
        Document { html, resources: self.resources.clone(), allow_remote, base_dir_rtl: self.rtl && !paper }
    }

    fn texture(&mut self, ctx: &egui::Context, src: &str) -> Option<egui::TextureHandle> {
        if let Some(t) = self.images.get(src) {
            return t.clone();
        }
        let key = src.strip_prefix(crate::html::ORIGIN).unwrap_or(src);
        let tex = self.resources.get(key).and_then(|(_, bytes)| {
            let img = image::load_from_memory(bytes).ok()?;
            let img = img.thumbnail(1400, 1400).into_rgba8();
            let (w, h) = img.dimensions();
            let ci = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &img.into_raw());
            Some(ctx.load_texture(format!("mf-img-{src}"), ci, egui::TextureOptions::LINEAR))
        });
        self.images.insert(src.to_string(), tex.clone());
        tex
    }
}

impl Reader {
    pub fn clear(&mut self) {
        let zoom = self.zoom;
        let passphrases = std::mem::take(&mut self.passphrases);
        *self = Reader { zoom, passphrases, ..Default::default() };
    }

    pub fn open(app: &mut App, id: i64, threads: bool) {
        let Some(s) = app.store.summary(id) else { return };
        let same = app.reader.focused == Some(id);
        let passphrases = std::mem::take(&mut app.reader.passphrases);
        let zoom = app.reader.zoom;
        let thread_open = app.reader.thread_open && same;
        app.reader = Reader { zoom, passphrases, thread_open, ..Default::default() };
        app.reader.thread = if threads && s.count != 0 { app.store.thread(s.thread_id) } else { vec![s.clone()] };
        if app.reader.thread.is_empty() {
            app.reader.thread = vec![s.clone()];
        }
        // In a conversation, show the first unread message, else the newest.
        let focus = if threads && app.reader.thread.len() > 1 {
            app.reader.thread.iter().find(|m| !m.seen()).or(app.reader.thread.last()).map(|m| m.id).unwrap_or(id)
        } else {
            id
        };
        Self::focus(app, focus);
    }

    pub fn focus(app: &mut App, id: i64) {
        let Some(s) = app.store.summary(id) else { return };
        let r = &mut app.reader;
        r.focused = Some(id);
        r.summary = Some(s.clone());
        r.shown = None;
        r.body_error = None;
        r.fetching = false;
        r.dirty = true;
        r.allow_once = false;
        r.show_source = false;
        app.reader.building = None;
        match app.store.raw_path(id) {
            Some(path) => {
                let input = app.build_input(&s, RawSource::File(path));
                app.reader.building = Some(Shown::spawn(input, &app.web.ctx));
            }
            None => match &app.engine {
                Some(e) => {
                    e.fetch_body(id);
                    app.reader.fetching = true;
                }
                None => app.reader.body_error = Some("This message has not been downloaded.".into()),
            },
        }
        if !s.seen() {
            match app.settings.mark_read {
                MarkRead::Immediately => {
                    let _ = crate::actions::mark_read(&app.store, &[id], true);
                    app.reader.flags_changed = true;
                }
                MarkRead::AfterSeconds(n) => app.reader.read_timer = Some(Instant::now() + std::time::Duration::from_secs(n as u64)),
                MarkRead::Manually => {}
            }
        }
    }

    pub fn refresh_flags(&mut self, store: &Store) {
        if let Some(id) = self.focused {
            self.summary = store.summary(id);
        }
        for m in &mut self.thread {
            if let Some(s) = store.summary(m.id) {
                *m = s;
            }
        }
    }

    pub fn tick(&mut self, store: &Store, _settings: &Settings, ctx: &egui::Context) {
        if let Some(b) = &self.building {
            match b.rx.try_recv() {
                Ok(shown) => {
                    if self.focused == Some(b.id) {
                        match shown {
                            Some(sh) => self.shown = Some(sh),
                            None => self.body_error = Some("The message could not be read.".into()),
                        }
                        self.dirty = true;
                    }
                    self.building = None;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => {
                    self.building = None;
                    self.body_error = Some("The message could not be shown.".into());
                }
            }
        }
        if let Some(t) = self.read_timer {
            if Instant::now() >= t {
                self.read_timer = None;
                if let Some(id) = self.focused {
                    let _ = crate::actions::mark_read(store, &[id], true);
                    self.flags_changed = true;
                    self.refresh_flags(store);
                }
            } else {
                ctx.request_repaint_after(t - Instant::now());
            }
        }
    }

    pub fn print(&mut self, web: &mut Web) {
        if !web.print_reader() {
            self.body_error = Some("Printing needs the web viewer (WebView2).".into());
        }
    }
}

impl App {
    /// What a worker needs to prepare message `s` for the reader.
    pub(crate) fn build_input(&self, s: &Summary, raw: RawSource) -> BuildInput {
        BuildInput {
            id: s.id,
            raw,
            dir: self.store.dir.clone(),
            auth: self.account(s.account_id).map(AuthTrust::for_account).unwrap_or_default(),
            remote_listed: self.store.is_remote_allowed(&s.from_addr),
            allow_once: self.reader.allow_once,
            prefer_html: self.settings.prefer_html && !self.reader.plain,
            passphrases: self.reader.passphrases.clone(),
        }
    }

    /// Prepares the focused message again (pictures allowed, plain text
    /// chosen, passphrase entered). The old view stays until the new one is ready.
    pub(crate) fn rebuild_reader(&mut self) {
        let (Some(s), Some(sh)) = (self.reader.summary.clone(), self.reader.shown.as_ref()) else { return };
        let input = self.build_input(&s, RawSource::Bytes(sh.raw.clone()));
        self.reader.building = Some(Shown::spawn(input, &self.web.ctx));
    }

    /// The body arrived from the server for message `id`.
    pub(crate) fn body_loaded(&mut self, id: i64) {
        if self.reader.focused != Some(id) {
            return;
        }
        let (Some(s), Some(path)) = (self.reader.summary.clone(), self.store.raw_path(id)) else { return };
        self.reader.fetching = false;
        let input = self.build_input(&s, RawSource::File(path));
        self.reader.building = Some(Shown::spawn(input, &self.web.ctx));
    }
}

fn trust_badge(ui: &mut Ui, p: &Palette, t: Trust) {
    let (icon, text, color, tip) = match t {
        Trust::Verified => (Icon::SHIELD_OK, "Verified sender", p.ok, "The sender's domain confirmed that it sent this message (DMARC/DKIM)."),
        Trust::Failed => (Icon::WARNING, "Failed sender check", p.danger, "The sender's domain says it did NOT send this message. It may be fake."),
        Trust::Unverified => (Icon::INFO, "Not verified", p.faint, "The sender's domain could not be confirmed. Most mail is fine; be careful with links and attachments."),
        Trust::NotChecked => (Icon::INFO, "Not checked", p.faint, "Your mail server's sender checks were not found in this message, so MailForge does not say whether the sender is real. Only checks written by the account's own server count (Settings > Accounts > Server settings > Receiving server name)."),
        Trust::Unknown => return,
    };
    widgets::badge(ui, &format!("{}  {text}", icon.glyph()), color).on_hover_text(tip);
}

/// Wraps right-to-left (or mixed) text into lines and paints them with the
/// system shaper, which joins Arabic-script letters correctly.
fn bidi_paragraph(ui: &mut Ui, text: &str, size: f32, bold: bool, color: Color32, rtl: bool) {
    let width = ui.available_width().max(50.0);
    let mut lines: Vec<String> = Vec::new();
    for para in text.split('\n') {
        let mut line = String::new();
        for word in para.split(' ') {
            let candidate = if line.is_empty() { word.to_string() } else { format!("{line} {word}") };
            let w = super::bidi::measure(ui, &candidate, size, bold).map(|v| v.x).unwrap_or(candidate.chars().count() as f32 * size * 0.5);
            if w > width && !line.is_empty() {
                lines.push(std::mem::take(&mut line));
                line = word.to_string();
            } else {
                line = candidate;
            }
        }
        lines.push(line);
    }
    let lh = size * 1.6;
    for l in lines {
        let (rect, _) = ui.allocate_exact_size(vec2(width, lh), Sense::hover());
        if super::bidi::needs_native(&l) {
            super::bidi::paint(ui, rect, &l, size, bold, color, rtl);
        } else {
            let align = if rtl { Align2::RIGHT_CENTER } else { Align2::LEFT_CENTER };
            let pos = if rtl { rect.right_center() } else { rect.left_center() };
            ui.painter().text(pos, align, &l, if bold { semibold(size) } else { regular(size) }, color);
        }
    }
}

impl App {
    pub(crate) fn web_events(&mut self) {
        while let Ok(e) = self.web.reader.rx.try_recv() {
            match e {
                WebEvent::LinkClicked(url) => self.link_clicked(url),
                WebEvent::PdfDone(r) => match r {
                    Ok(p) => {
                        self.toast(format!("Saved {}", p.display()));
                        let _ = crate::sys::reveal_in_explorer(&p);
                    }
                    Err(e) => self.error(format!("Could not save the PDF: {e}")),
                },
                WebEvent::Key { vk, ctrl, shift, .. } => self.web_key(vk, ctrl, shift),
                WebEvent::Failed(e) => self.reader.body_error = Some(e),
                WebEvent::Crashed => {
                    self.web.crashed(false);
                    self.reader.dirty = true;
                }
                _ => {}
            }
        }
        while let Ok(e) = self.web.editor.rx.try_recv() {
            self.editor_event(e);
        }
    }

    fn web_key(&mut self, vk: u32, ctrl: bool, shift: bool) {
        // Keys pressed while the message has keyboard focus.
        match (vk, ctrl, shift) {
            (0x52, true, false) => self.reply(false),
            (0x52, true, true) => self.reply(true),
            (0x4C, true, _) => self.forward(),
            (0x4E, true, _) => self.compose_new(),
            (0x2E, false, false) => self.do_delete(false),
            (0x2E, false, true) => self.do_delete_permanently(false),
            (0x50, true, _) => self.reader.print(&mut self.web),
            (0x74, _, _) => self.check_mail(),
            (0x1B, _, _) => self.web.reader.view.as_ref().map(|v| v.focus_parent()).unwrap_or(()),
            _ => {}
        }
    }

    pub(crate) fn link_clicked(&mut self, url: String) {
        let lower = url.to_ascii_lowercase();
        if lower.starts_with("mailto:") {
            self.handle_mailto(&url);
            return;
        }
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            self.error("That kind of link is not opened, for safety.");
            return;
        }
        let mismatch = self.reader.shown.as_ref().and_then(|s| s.prepared.as_ref()).and_then(|p| p.mismatch_for(&url).map(|l| l.text.clone()));
        if self.settings.confirm_links || mismatch.is_some() {
            self.modal = Some(Modal::Link { url, mismatch });
        } else {
            self.open_link(&url);
        }
    }

    pub(crate) fn open_link(&mut self, url: &str) {
        if let Err(e) = crate::sys::open_url(url) {
            self.error(e);
        }
    }

    pub(crate) fn handle_mailto(&mut self, url: &str) {
        self.handle_args_public(vec![url.to_string()]);
    }

    pub(crate) fn reader_pane(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        let Some(summary) = self.reader.summary.clone() else {
            let n = self.selected.len();
            ui.add_space(ui.available_height() * 0.3);
            if n > 1 {
                widgets::empty_state(ui, Icon::MAIL, p.accent, &format!("{n} conversations selected"), "Use the buttons above the list, or right-click, to act on all of them.");
            } else {
                widgets::empty_state(ui, Icon::MAIL, p.accent, "No message selected", "Pick a message from the list. Press F1 to see the keyboard shortcuts.");
            }
            return;
        };
        Frame::new().inner_margin(Margin { left: 20, right: 16, top: 12, bottom: 0 }).show(ui, |ui| {
            self.reader_toolbar(ui, &summary);
            ui.add_space(4.0);
            // Subject.
            let subject = if summary.subject.trim().is_empty() { "(no subject)".to_string() } else { summary.subject.clone() };
            if super::bidi::needs_native(&subject) {
                bidi_paragraph(ui, &subject, 20.0, true, p.text, crate::util::starts_rtl(&subject));
            } else {
                ui.add(egui::Label::new(RichText::new(&subject).font(semibold(20.0))).wrap());
            }
            if !summary.keywords.is_empty() {
                ui.horizontal(|ui| {
                    let tags = self.store.tags();
                    for kw in &summary.keywords {
                        let (label, color) = tags.iter().find(|t| &t.0 == kw).map(|t| (t.1.clone(), tag_color(t.2))).unwrap_or((kw.clone(), p.muted));
                        if widgets::badge(ui, &label, color).on_hover_text("Click to remove the tag").clicked() {
                            self.do_tag(kw, false);
                        }
                    }
                });
            }
            self.conversation_strip(ui);
            ui.add_space(4.0);
            self.message_header(ui, &summary);
            self.safety_bars(ui, &summary);
        });
        // Body.
        let p = pal(ui);
        if let Some(e) = self.reader.body_error.clone() {
            Frame::new().inner_margin(Margin::symmetric(20, 8)).show(ui, |ui| {
                ui.label(RichText::new(e).color(p.warn));
            });
        }
        if self.reader.fetching || (self.reader.building.is_some() && self.reader.shown.is_none()) {
            let text = if self.reader.fetching { "Downloading the message…" } else { "Preparing the message…" };
            Frame::new().inner_margin(Margin::symmetric(20, 20)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(text).color(p.muted));
                });
            });
            return;
        }
        if self.reader.shown.is_none() {
            return;
        }
        let attach_h = self.attachments_height(ui);
        let avail = ui.available_rect_before_wrap();
        let body_rect = Rect::from_min_max(avail.min + vec2(8.0, 0.0), egui::pos2(avail.max.x - 4.0, avail.max.y - attach_h));
        let use_web = !self.screenshot_mode && self.web.place_reader(body_rect);
        if use_web {
            if self.reader.dirty {
                self.reader.dirty = false;
                let dark = ui.visuals().dark_mode;
                if let Some(s) = &self.reader.shown {
                    let doc = s.document(dark, self.reader.show_source);
                    self.web.load_reader(doc);
                    self.web.set_zoom(self.settings.zoom);
                }
            }
            ui.allocate_rect(body_rect, Sense::hover());
        } else {
            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(body_rect));
            self.native_body(&mut child);
            ui.allocate_rect(body_rect, Sense::hover());
        }
        if attach_h > 0.0 {
            self.attachments_bar(ui);
        }
    }

    fn reader_toolbar(&mut self, ui: &mut Ui, s: &Summary) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            if widgets::icon_button(ui, Icon::REPLY, "Reply (R)").clicked() {
                self.reply(false);
            }
            if widgets::icon_button(ui, Icon::REPLY_ALL, "Reply all (Shift+R)").clicked() {
                self.reply(true);
            }
            if widgets::icon_button(ui, Icon::FORWARD, "Forward (F)").clicked() {
                self.forward();
            }
            ui.add_space(10.0);
            if widgets::icon_button(ui, Icon::ARCHIVE, "Archive (E)").clicked() {
                self.do_archive();
            }
            if widgets::icon_button(ui, Icon::DELETE, "Delete (Del)").clicked() {
                self.do_delete(false);
            }
            if widgets::icon_button(ui, Icon::JUNK, "Junk (Ctrl+Shift+J)").clicked() {
                self.do_junk(true);
            }
            ui.add_space(10.0);
            let star = if s.flagged() { Icon::STAR_FILLED } else { Icon::STAR };
            if widgets::icon_button(ui, star, "Star (S)").clicked() {
                self.do_toggle_star();
            }
            if widgets::icon_button(ui, Icon::MARK_READ, if s.seen() { "Mark unread (U)" } else { "Mark read (U)" }).clicked() {
                self.do_toggle_read();
            }
            if widgets::icon_button(ui, Icon::SNOOZE, "Snooze (B)").clicked() {
                self.modal = Some(Modal::Snooze(self.action_ids()));
            }
            let more = ui.menu_button(RichText::new(Icon::MORE.glyph()).font(regular(16.0)), |ui| {
                self.overlay = true;
                self.row_menu(ui);
                ui.separator();
                if ui.button(Icon::PRINT.with("Print… (Ctrl+P)")).clicked() {
                    self.reader.print(&mut self.web);
                    ui.close_menu();
                }
                if ui.button(Icon::EXPORT.with("Save as PDF…")).clicked() {
                    let name = format!("{}.pdf", crate::util::safe_file_name(if s.subject.is_empty() { "message" } else { &s.subject }));
                    if let Some(path) = rfd::FileDialog::new().set_file_name(&name).add_filter("PDF", &["pdf"]).save_file() {
                        if !self.web.print_reader_pdf(&path) {
                            self.error("Saving as PDF needs the web viewer (WebView2).");
                        }
                    }
                    ui.close_menu();
                }
                let src = if self.reader.show_source { "Show the message" } else { "View source (Ctrl+U)" };
                if ui.button(Icon::DOCUMENT.with(src)).clicked() {
                    self.reader.show_source = !self.reader.show_source;
                    self.reader.dirty = true;
                    ui.close_menu();
                }
                let has_both = self.reader.shown.as_ref().is_some_and(|x| x.content.html.is_some() && x.content.text.is_some());
                if has_both && ui.button(if self.reader.plain { "Show formatted version" } else { "Show plain-text version" }).clicked() {
                    self.reader.plain = !self.reader.plain;
                    self.rebuild_reader();
                    ui.close_menu();
                }
                ui.horizontal(|ui| {
                    ui.label(Icon::ZOOM.with("Text size"));
                    for z in [0.9f32, 1.0, 1.15, 1.3] {
                        if ui.selectable_label((self.settings.zoom - z).abs() < 0.01, format!("{}%", (z * 100.0) as i32)).clicked() {
                            self.settings.zoom = z;
                            self.web.set_zoom(z);
                            self.save_settings();
                        }
                    }
                });
            });
            if more.inner.is_some() {
                self.overlay = true;
            }
        });
    }

    fn conversation_strip(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        let n = self.reader.thread.len();
        if n <= 1 {
            return;
        }
        ui.add_space(6.0);
        let label = format!("{}  {n} messages in this conversation", if self.reader.thread_open { Icon::CHEVRON_DOWN.glyph() } else { Icon::CHEVRON_RIGHT.glyph() });
        if ui.add(egui::Button::new(RichText::new(label).color(p.muted).font(regular(13.0))).frame(false)).clicked() {
            self.reader.thread_open = !self.reader.thread_open;
        }
        if !self.reader.thread_open {
            return;
        }
        let mut focus = None;
        egui::ScrollArea::vertical().id_salt("thread").max_height(170.0).show(ui, |ui| {
            for m in self.reader.thread.clone() {
                let active = self.reader.focused == Some(m.id);
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 26.0), Sense::click());
                if active || resp.hovered() {
                    ui.painter().rect_filled(rect, CornerRadius::same(6), if active { p.selected } else { p.hover });
                }
                let date = crate::util::short_date(m.date, crate::util::now(), crate::sys::utc_offset_at(m.date));
                ui.painter().text(egui::pos2(rect.right() - 8.0, rect.center().y), Align2::RIGHT_CENTER, &date, regular(12.0), p.faint);
                let who = Rect::from_min_max(egui::pos2(rect.left() + 8.0, rect.top()), egui::pos2(rect.left() + 170.0, rect.bottom()));
                let bold = !m.seen();
                if super::bidi::needs_native(m.sender()) {
                    super::bidi::paint(ui, who, m.sender(), 13.0, bold, p.text, false);
                } else {
                    widgets::text_in(ui, who, m.sender(), if bold { semibold(13.0) } else { regular(13.0) }, p.text);
                }
                let snip = Rect::from_min_max(egui::pos2(rect.left() + 178.0, rect.top()), egui::pos2(rect.right() - 90.0, rect.bottom()));
                let s = crate::util::squash_ws(&m.snippet);
                if super::bidi::needs_native(&s) {
                    super::bidi::paint(ui, snip, &s, 12.5, false, p.faint, false);
                } else {
                    widgets::text_in(ui, snip, &s, regular(12.5), p.faint);
                }
                if resp.clicked() {
                    focus = Some(m.id);
                }
            }
        });
        if let Some(id) = focus {
            super::reader::Reader::focus(self, id);
        }
    }

    fn message_header(&mut self, ui: &mut Ui, s: &Summary) {
        let p = pal(ui);
        let offset = crate::sys::utc_offset_at(s.date);
        let (from_name, from_addr, to, cc, trust) = match &self.reader.shown {
            Some(sh) => {
                let f = sh.outer.from.clone().unwrap_or_default();
                let domain = crate::util::domain_of(&f.email);
                let to = sh.outer.to.iter().map(|m| m.display().to_string()).collect::<Vec<_>>().join(", ");
                let cc = sh.outer.cc.iter().map(|m| m.display().to_string()).collect::<Vec<_>>().join(", ");
                let _ = domain;
                (f.name.clone(), f.email.clone(), to, cc, sh.trust)
            }
            None => (s.from_name.clone(), s.from_addr.clone(), s.to_text.clone(), String::new(), Trust::Unknown),
        };
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(40.0, 40.0), Sense::hover());
            ui.painter().circle_filled(rect.center(), 20.0, avatar_color(&from_addr));
            let ini = initials(if from_name.is_empty() { &from_addr } else { &from_name });
            if super::bidi::needs_native(&ini) {
                super::bidi::paint(ui, Rect::from_center_size(rect.center(), vec2(30.0, 20.0)), &ini, 14.0, true, Color32::WHITE, false);
            } else {
                ui.painter().text(rect.center(), Align2::CENTER_CENTER, ini, semibold(15.0), Color32::WHITE);
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.horizontal(|ui| {
                    if !from_name.is_empty() {
                        super::bidi::label(ui, &from_name, 14.5, true, p.text);
                    }
                    let addr = ui.add(egui::Label::new(RichText::new(format!("<{from_addr}>")).color(p.muted).font(regular(13.0))).sense(Sense::click()));
                    addr.context_menu(|ui| {
                        self.overlay = true;
                        if ui.button("Copy address").clicked() {
                            ui.ctx().copy_text(from_addr.clone());
                            ui.close_menu();
                        }
                        if ui.button("Write to this address").clicked() {
                            self.handle_mailto(&format!("mailto:{from_addr}"));
                            ui.close_menu();
                        }
                        if ui.button("Add to contacts").clicked() {
                            let c = crate::vcard::Contact { full_name: from_name.clone(), emails: vec![from_addr.clone()], ..Default::default() };
                            match crate::contacts::save(&self.store, 0, &c) {
                                Ok(_) => self.toast("Added to contacts"),
                                Err(e) => self.error(e),
                            }
                            ui.close_menu();
                        }
                        if ui.button("Block this sender…").clicked() {
                            self.modal = Some(Modal::Block { email: from_addr.clone() });
                            ui.close_menu();
                        }
                    });
                    trust_badge(ui, &p, trust);
                    if s.encrypted {
                        widgets::badge(ui, &Icon::LOCK.with("Encrypted"), p.info);
                    }
                });
                let when = crate::util::long_date(s.date, offset);
                let to_line = if cc.is_empty() { format!("{when}  ·  To: {to}") } else { format!("{when}  ·  To: {to}   Cc: {cc}") };
                if super::bidi::needs_native(&to_line) {
                    super::bidi::label(ui, &crate::util::ellipsize(&to_line, 300), 12.5, false, p.muted);
                } else {
                    ui.add(egui::Label::new(RichText::new(crate::util::ellipsize(&to_line, 300)).color(p.muted).font(regular(12.5))).truncate());
                }
            });
        });
    }

    fn bar(ui: &mut Ui, color: Color32, icon: Icon, text: &str, add: impl FnOnce(&mut Ui)) {
        Frame::new().fill(color.gamma_multiply(0.12)).stroke(Stroke::new(1.0f32, color.gamma_multiply(0.4))).corner_radius(CornerRadius::same(8)).inner_margin(Margin::symmetric(10, 6)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(icon.glyph()).color(color));
                ui.label(text);
                add(ui);
            });
        });
        ui.add_space(4.0);
    }

    fn safety_bars(&mut self, ui: &mut Ui, s: &Summary) {
        let p = pal(ui);
        ui.add_space(6.0);
        let Some(sh) = &self.reader.shown else { return };
        let from = sh.outer.from.clone().unwrap_or_default();
        let trust = sh.trust;
        let listed_but_unverified = sh.listed_but_unverified;
        let mismatched: Vec<(String, String)> = sh.prepared.as_ref().map(|p| p.links.iter().filter(|l| l.mismatch).map(|l| (l.text.clone(), l.href.clone())).collect()).unwrap_or_default();
        let name_is_other_address = crate::util::looks_like_email(from.name.trim()) && !from.name.trim().eq_ignore_ascii_case(&from.email);
        let remote_blocked = sh.prepared.as_ref().map(|p| p.remote_blocked).unwrap_or(0);
        let trackers = sh.prepared.as_ref().map(|p| p.trackers.len()).unwrap_or(0);
        let pgp = sh.pgp.clone();
        let needs_pass = sh.needs_passphrase;
        let invite = sh.invite.clone();
        let unsub = self.store.message(s.id).map(|r| r.list_unsubscribe).unwrap_or_default();

        if trust == Trust::Failed || !mismatched.is_empty() || name_is_other_address {
            let mut text = String::from("Be careful with this message.");
            if trust == Trust::Failed {
                text.push_str(" The sender's domain says it did not send it.");
            }
            if let Some((t, h)) = mismatched.first() {
                text.push_str(&format!(" A link shows \"{}\" but goes to {}.", crate::util::ellipsize(t, 50), crate::html::site_of(h).unwrap_or_else(|| crate::util::ellipsize(h, 60))));
            }
            if name_is_other_address {
                text.push_str(&format!(" The sender's name is a different address than the real one ({}).", from.email));
            }
            Self::bar(ui, p.danger, Icon::WARNING, &text, |_| {});
        }
        if let Some((good, text)) = pgp {
            let color = if good { p.ok } else { p.warn };
            let mut entered = None;
            Self::bar(ui, color, if good { Icon::LOCK } else { Icon::KEY }, &text, |ui| {
                if needs_pass {
                    let r = ui.add(egui::TextEdit::singleline(&mut self.reader.passphrase).password(true).hint_text("Passphrase").desired_width(160.0));
                    if ui.button("Decrypt").clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                        entered = Some(std::mem::take(&mut self.reader.passphrase));
                    }
                }
            });
            if let Some(pw) = entered {
                self.reader.passphrases.push(pw);
                self.rebuild_reader();
            }
        }
        if remote_blocked > 0 && !self.reader.show_source {
            let mut once = false;
            let mut always = false;
            let mut text = format!("{remote_blocked} picture{} from the internet {} blocked to protect your privacy.", if remote_blocked == 1 { "" } else { "s" }, if remote_blocked == 1 { "was" } else { "were" });
            if listed_but_unverified {
                text.push_str(" You allow pictures from this sender, but this message could not be confirmed to come from them, so you are asked again.");
            }
            Self::bar(ui, p.info, Icon::PICTURE, &text, |ui| {
                once = ui.link("Show pictures").clicked();
                if !listed_but_unverified {
                    always = ui.link(format!("Always show from {}", crate::util::ellipsize(&from.email, 40))).on_hover_text("Only messages whose sender is confirmed by your mail server (DMARC/DKIM) load pictures by themselves.").clicked();
                }
            });
            if always {
                self.store.allow_remote(&from.email, true);
            }
            if once || always {
                self.reader.allow_once = true;
                self.rebuild_reader();
            }
        }
        if trackers > 0 && !self.reader.show_source {
            ui.label(RichText::new(format!("{} {} tracker{} removed", Icon::SHIELD.glyph(), trackers, if trackers == 1 { "" } else { "s" })).color(p.faint).font(regular(12.0)))
                .on_hover_text("Invisible pictures that would tell the sender when and where you opened the message.");
        }
        if !unsub.is_empty() {
            let parts: Vec<&str> = unsub.split('|').collect();
            let mailto = parts.first().filter(|s| !s.is_empty()).map(|s| s.to_string());
            let https = parts.get(1).filter(|s| !s.is_empty()).map(|s| s.to_string());
            let one_click = parts.get(2) == Some(&"1");
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new(RichText::new(Icon::NEWSLETTER.with("Unsubscribe")).font(regular(12.5))).small()).on_hover_text("This is a mailing list. Stop receiving it.").clicked() {
                    self.modal = Some(Modal::Unsubscribe { id: s.id, sender: from.email.clone(), https, mailto, one_click });
                }
            });
        }
        if let Some(inv) = invite {
            self.invite_card(ui, s, &inv);
        }
    }

    fn invite_card(&mut self, ui: &mut Ui, s: &Summary, inv: &crate::ics::Invite) {
        let p = pal(ui);
        let account = self.account(s.account_id).cloned();
        let mine: Vec<String> = account.as_ref().map(|a| a.addresses()).unwrap_or_default();
        let current = crate::ics::my_partstat(inv, &mine);
        Frame::new().fill(p.hover).corner_radius(CornerRadius::same(10)).inner_margin(Margin::same(12)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(Icon::CALENDAR.glyph()).font(regular(22.0)).color(p.accent));
                ui.vertical(|ui| {
                    let title = if inv.method.eq_ignore_ascii_case("CANCEL") { format!("Cancelled: {}", inv.summary) } else { inv.summary.clone() };
                    super::bidi::label(ui, &title, 15.0, true, p.text);
                    ui.label(RichText::new(crate::ics::describe_time(inv, crate::sys::utc_offset_at(inv.start))).color(p.muted));
                    if !inv.location.is_empty() {
                        ui.label(RichText::new(&inv.location).color(p.muted));
                    }
                    if let Some((name, email)) = &inv.organizer {
                        ui.label(RichText::new(format!("Organizer: {} {}", name, email)).color(p.faint).font(regular(12.5)));
                    }
                    if let Some(r) = &inv.recurrence {
                        ui.label(RichText::new(format!("Repeats ({})", crate::util::ellipsize(r, 60))).color(p.faint).font(regular(12.5)));
                    }
                });
            });
            if inv.method.eq_ignore_ascii_case("REQUEST") && inv.organizer.is_some() && account.is_some() {
                ui.add_space(6.0);
                // A fixed-height row, not a right-to-left layout.
                ui.allocate_ui_with_layout(vec2(ui.available_width(), 34.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    use crate::ics::PartStat;
                    for (label, ps) in [("Accept", PartStat::Accepted), ("Maybe", PartStat::Tentative), ("Decline", PartStat::Declined)] {
                        let chosen = current == Some(ps);
                        let r = if chosen { widgets::primary_button(ui, &format!("✓ {label}"), true) } else { widgets::ghost_button(ui, label) };
                        if r.clicked() {
                            self.answer_invite(s, inv, ps);
                        }
                    }
                });
            }
        });
        ui.add_space(4.0);
    }

    fn answer_invite(&mut self, s: &Summary, inv: &crate::ics::Invite, ps: crate::ics::PartStat) {
        let Some(account) = self.account(s.account_id).cloned() else { return };
        let Some((_, organizer)) = inv.organizer.clone() else { return };
        let identity = account.identity_for(&inv.attendees.iter().map(|a| a.email.clone()).collect::<Vec<_>>());
        let id = account.identities.get(identity).cloned().unwrap_or_default();
        let now = crate::util::now();
        let ics = crate::ics::build_reply(inv, &id.email, &id.name, ps, now);
        let subject = crate::ics::reply_subject(inv, ps);
        match crate::compose::invite_reply(&account, identity, &organizer, &subject, &ics, &subject, now) {
            Ok(built) => match crate::sync::queue_send(&self.store, account.id, &built, &subject, now, 0, 0, "") {
                Ok(_) => {
                    if let Some(e) = &self.engine {
                        e.poke_outbox();
                    }
                    self.toast(format!("Answer sent: {subject}"));
                }
                Err(e) => self.error(e),
            },
            Err(e) => self.error(e),
        }
    }

    fn attachments_height(&self, _ui: &Ui) -> f32 {
        match &self.reader.shown {
            Some(s) if !s.content.listed_attachments().is_empty() && !self.reader.show_source => 64.0,
            _ => 0.0,
        }
    }

    fn attachments_bar(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        let Some(sh) = &self.reader.shown else { return };
        let list: Vec<crate::mime::Attachment> = sh.content.listed_attachments().into_iter().cloned().collect();
        // What was clicked: (attachment, save instead of open).
        let mut act: Option<(usize, bool)> = None;
        let mut save_all = false;
        Frame::new().fill(p.bg).inner_margin(Margin::symmetric(14, 8)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::ScrollArea::horizontal().id_salt("atts").show(ui, |ui| {
                ui.horizontal(|ui| {
                    for (i, a) in list.iter().enumerate() {
                        let risky = crate::mime::risky_extension(&a.name) || crate::mime::double_extension(&a.name);
                        let icon = if a.mime.starts_with("image/") { Icon::PICTURE } else if risky { Icon::WARNING } else { Icon::DOCUMENT };
                        let label = format!("{}  {}  ·  {}", icon.glyph(), crate::util::ellipsize(&a.name, 36), crate::util::human_size(a.size as u64));
                        let btn = egui::Button::new(RichText::new(label).color(if risky { p.warn } else { p.text })).corner_radius(CornerRadius::same(8));
                        let r = ui.add(btn).on_hover_text(if risky { "This kind of file can run programs. Open it only if you expected it." } else { "Open · right-click to save" });
                        if r.clicked() {
                            act = Some((i, false));
                        }
                        r.context_menu(|ui| {
                            self.overlay = true;
                            if ui.button("Open").clicked() {
                                act = Some((i, false));
                                ui.close_menu();
                            }
                            if ui.button("Save as…").clicked() {
                                act = Some((i, true));
                                ui.close_menu();
                            }
                        });
                    }
                    if list.len() > 1 && ui.add(egui::Button::new(Icon::SAVE.with("Save all…")).frame(false)).clicked() {
                        save_all = true;
                    }
                });
            });
        });
        if act.is_none() && !save_all {
            return;
        }
        let Some(raw) = self.reader.shown.as_ref().map(|s| s.content_raw.clone()) else { return };
        if let Some((a, save)) = act.and_then(|(i, save)| list.get(i).map(|a| (a, save))) {
            if save {
                self.save_attachment(&raw, a);
            } else {
                self.open_attachment(&raw, a, crate::mime::risky_extension(&a.name) || crate::mime::double_extension(&a.name));
            }
        }
        if save_all {
            let Some(dir) = rfd::FileDialog::new().pick_folder() else { return };
            let mut failed = Vec::new();
            for a in &list {
                let path = unique_path(&dir, &crate::util::safe_file_name(&a.name));
                let saved = crate::mime::attachment_bytes(&raw, a.part).is_some_and(|bytes| crate::sys::write_atomic(&path, &bytes).is_ok());
                if saved {
                    crate::sys::mark_of_the_web(&path);
                } else {
                    failed.push(a.name.clone());
                }
            }
            if failed.is_empty() {
                self.toast(format!("Saved {} files", list.len()));
            } else {
                self.error(format!("{} of {} files could not be saved: {}", failed.len(), list.len(), failed.join(", ")));
            }
        }
    }

    fn open_attachment(&mut self, raw: &[u8], a: &crate::mime::Attachment, risky: bool) {
        let Some(bytes) = crate::mime::attachment_bytes(raw, a.part) else {
            self.error("The attachment could not be read.");
            return;
        };
        let dir = opened_dir().join(crate::util::random_hex(6));
        let path = dir.join(crate::util::safe_file_name(&a.name));
        if let Err(e) = crate::sys::write_atomic(&path, &bytes) {
            self.error(format!("Could not save the attachment: {e}"));
            return;
        }
        crate::sys::mark_of_the_web(&path);
        if risky {
            self.modal = Some(Modal::Attachment { name: a.name.clone(), path, risky: "This file type can run programs on your computer.".into() });
        } else {
            if let Err(e) = crate::sys::open_file(&path) {
                self.error(e);
            }
        }
    }

    fn save_attachment(&mut self, raw: &[u8], a: &crate::mime::Attachment) {
        let Some(bytes) = crate::mime::attachment_bytes(raw, a.part) else {
            self.error("The attachment could not be read.");
            return;
        };
        if let Some(path) = rfd::FileDialog::new().set_file_name(crate::util::safe_file_name(&a.name)).save_file() {
            match crate::sys::write_atomic(&path, &bytes) {
                Ok(()) => {
                    crate::sys::mark_of_the_web(&path);
                    self.toast("Saved");
                }
                Err(e) => self.error(format!("Could not save: {e}")),
            }
        }
    }

    /// The simple viewer: paragraphs, quotes, lists and inline pictures,
    /// with right-to-left text shaped by Windows.
    fn native_body(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        let ctx = ui.ctx().clone();
        let zoom = self.settings.zoom;
        let source = self.reader.show_source;
        let Some(sh) = self.reader.shown.as_mut() else { return };
        let paper = sh.html;
        let fill = if paper { Color32::from_rgb(0xfb, 0xfc, 0xfd) } else { p.card };
        let text_color = if paper { Color32::from_rgb(0x1b, 0x1f, 0x24) } else { p.text };
        let link_color = if paper { Color32::from_rgb(0x0b, 0x5c, 0xad) } else { p.accent };
        let mut clicked_link: Option<String> = None;
        Frame::new().fill(fill).corner_radius(CornerRadius::same(8)).inner_margin(Margin::symmetric(18, 14)).show(ui, |ui| {
            egui::ScrollArea::vertical().id_salt("body").auto_shrink([false, false]).show(ui, |ui| {
                ui.set_width(ui.available_width());
                if source {
                    // Laying out megabytes of text every frame would stall the window.
                    let cut = sh.raw.len() > NATIVE_MAX_SOURCE;
                    let mut text = String::from_utf8_lossy(&sh.raw[..sh.raw.len().min(NATIVE_MAX_SOURCE)]).to_string();
                    if cut {
                        text.push_str("\n\n[… the rest is not shown here: use Save as .eml to see all of it]");
                    }
                    ui.add(egui::TextEdit::multiline(&mut text).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).interactive(true));
                    return;
                }
                let blocks = std::mem::take(&mut sh.blocks);
                if blocks.len() > NATIVE_MAX_BLOCKS {
                    ui.label(RichText::new("This message is very long; the simple viewer shows its beginning. Save it as .eml or open it in a browser to see all of it.").color(p.warn));
                }
                for b in blocks.iter().take(NATIVE_MAX_BLOCKS) {
                    let size = 14.5 * zoom;
                    if matches!(b.kind, BlockKind::Paragraph) && b.text().trim().is_empty() {
                        ui.add_space(6.0);
                        continue;
                    }
                    let indent = b.quote as f32 * 12.0 + b.indent as f32 * 16.0;
                    let rtl = b.rtl.unwrap_or_else(|| crate::util::starts_rtl(&b.text()));
                    ui.horizontal(|ui| {
                        if indent > 0.0 {
                            let (r, _) = ui.allocate_exact_size(vec2(indent, 18.0), Sense::hover());
                            for q in 0..b.quote {
                                let x = r.left() + q as f32 * 12.0 + 3.0;
                                ui.painter().vline(x, r.y_range(), Stroke::new(2.0f32, p.faint.gamma_multiply(0.6)));
                            }
                        }
                        ui.vertical(|ui| {
                            ui.style_mut().visuals.override_text_color = Some(if b.quote > 0 { text_color.gamma_multiply(0.75) } else { text_color });
                            match &b.kind {
                                BlockKind::Rule => {
                                    ui.separator();
                                }
                                BlockKind::Image(src, alt) => {
                                    if let Some(t) = sh.texture(&ctx, src) {
                                        let size = t.size_vec2();
                                        let w = size.x.min(ui.available_width());
                                        ui.add(egui::Image::new(&t).fit_to_exact_size(vec2(w, size.y * w / size.x.max(1.0))));
                                    } else if !alt.is_empty() {
                                        ui.label(RichText::new(format!("[{alt}]")).color(p.faint));
                                    }
                                }
                                kind => {
                                    let (fsize, bold) = match kind {
                                        BlockKind::Heading(1) => (size * 1.45, true),
                                        BlockKind::Heading(2) => (size * 1.25, true),
                                        BlockKind::Heading(_) => (size * 1.1, true),
                                        _ => (size, false),
                                    };
                                    let prefix = if let BlockKind::Item(bullet) = kind { format!("{bullet} ") } else { String::new() };
                                    let text = format!("{prefix}{}", b.text());
                                    if super::bidi::needs_native(&text) {
                                        bidi_paragraph(ui, &text, fsize, bold, text_color, rtl);
                                        for sp in b.spans.iter().filter(|s| s.link.is_some()) {
                                            if ui.add(egui::Label::new(RichText::new(format!("↗ {}", crate::util::ellipsize(&sp.text, 60))).color(link_color)).sense(Sense::click())).clicked() {
                                                clicked_link = sp.link.clone();
                                            }
                                        }
                                    } else {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.spacing_mut().item_spacing.x = 0.0;
                                            if !prefix.is_empty() {
                                                ui.label(RichText::new(&prefix).font(regular(fsize)));
                                            }
                                            for sp in &b.spans {
                                                let mut rt = RichText::new(&sp.text).font(if bold || sp.bold { semibold(fsize) } else { regular(fsize) });
                                                if sp.italic {
                                                    rt = rt.italics();
                                                }
                                                if sp.underline {
                                                    rt = rt.underline();
                                                }
                                                if sp.strike {
                                                    rt = rt.strikethrough();
                                                }
                                                if sp.mono || matches!(kind, BlockKind::Pre) {
                                                    rt = rt.monospace();
                                                }
                                                if let Some(link) = &sp.link {
                                                    let r = ui.add(egui::Label::new(rt.color(link_color).underline()).sense(Sense::click())).on_hover_text(link);
                                                    if r.clicked() {
                                                        clicked_link = Some(link.clone());
                                                    }
                                                } else {
                                                    ui.label(rt);
                                                }
                                            }
                                        });
                                    }
                                }
                            }
                        });
                    });
                    ui.add_space(if matches!(b.kind, BlockKind::Item(_)) { 1.0 } else { 6.0 });
                }
                sh.blocks = blocks;
            });
        });
        if let Some(l) = clicked_link {
            self.link_clicked(l);
        }
    }

    pub(crate) fn handle_args_public(&mut self, args: Vec<String>) {
        self.page = Page::Mail;
        self.handle_args(args);
    }
}

/// Where attachments are put to be opened by another program.
fn opened_dir() -> std::path::PathBuf {
    std::env::temp_dir().join("MailForge")
}

/// Removes copies of attachments opened more than a day ago. Files another
/// program still has open stay.
pub(crate) fn clean_opened_attachments(dir: &std::path::Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|a| a.as_secs() > 86400);
        if old && e.path().is_dir() {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

pub(crate) fn clean_opened_attachments_now() {
    clean_opened_attachments(&opened_dir());
}

fn unique_path(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    let mut p = dir.join(name);
    let mut n = 1;
    while p.exists() {
        let (stem, ext) = match name.rsplit_once('.') {
            Some((s, e)) => (s.to_string(), format!(".{e}")),
            None => (name.to_string(), String::new()),
        };
        p = dir.join(format!("{stem} ({n}){ext}"));
        n += 1;
    }
    p
}

#[cfg(test)]
mod tests {
    use super::{signer_text, BuildInput, RawSource, Shown};
    use crate::mime::{AuthTrust, Trust};
    use crate::pgp::Verification;
    use std::time::{Duration, Instant};

    fn trust() -> AuthTrust {
        let mut a = crate::account::Account::default();
        a.incoming.host = "imap.mail.example".into();
        AuthTrust::for_account(&a)
    }

    fn input(raw: Vec<u8>, remote_listed: bool, allow_once: bool) -> BuildInput {
        BuildInput { id: 1, raw: RawSource::Bytes(raw), dir: std::env::temp_dir(), auth: trust(), remote_listed, allow_once, prefer_html: true, passphrases: Vec::new() }
    }

    fn newsletter(headers: &str) -> Vec<u8> {
        format!("{headers}From: Shop <news@shop.example>\r\nTo: me@mail.example\r\nSubject: Sale\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Hello</p><img src=\"https://cdn.shop.example/banner.png\" width=600 height=200>\r\n").into_bytes()
    }

    #[test]
    fn listed_senders_get_pictures_only_when_verified() {
        let verified = "Authentication-Results: mx1.mail.example; dkim=pass header.d=shop.example; spf=pass; dmarc=pass header.from=shop.example\r\nReceived: from out.shop.example by mx1.mail.example; Sat, 05 Dec 2026 10:00:00 +0000\r\n";
        let sh = Shown::build(input(newsletter(verified), true, false)).unwrap();
        assert_eq!(sh.trust, Trust::Verified);
        assert!(sh.allow_remote);
        assert_eq!(sh.prepared.as_ref().unwrap().remote_blocked, 0);
        // Anyone can put the listed address into From: without the
        // server's confirmation the pictures stay blocked and the user is asked.
        let forged = "Received: from out.attacker.example by mx1.mail.example; Sat, 05 Dec 2026 10:00:00 +0000\r\nReceived: from pc by out.attacker.example; Sat, 05 Dec 2026 09:00:00 +0000\r\nAuthentication-Results: mx1.mail.example; dkim=pass header.d=shop.example; dmarc=pass\r\n";
        for headers in [forged, "", "Received: from out.shop.example by mx1.mail.example; Sat, 05 Dec 2026 10:00:00 +0000\r\nAuthentication-Results: mx1.mail.example; dkim=none; spf=pass; dmarc=none\r\n"] {
            let sh = Shown::build(input(newsletter(headers), true, false)).unwrap();
            assert_ne!(sh.trust, Trust::Verified);
            assert!(!sh.allow_remote, "{headers}");
            assert!(sh.listed_but_unverified);
            assert_eq!(sh.prepared.as_ref().unwrap().remote_blocked, 1);
            assert!(!sh.document(false, false).allow_remote);
        }
        // "Show pictures" for this message still works.
        let sh = Shown::build(input(newsletter(forged), true, true)).unwrap();
        assert!(sh.allow_remote && sh.document(false, false).allow_remote);
        // Not listed: blocked even when verified.
        assert!(!Shown::build(input(newsletter(verified), false, false)).unwrap().allow_remote);
    }

    /// A formatted message of about `mb` megabytes: tables, links, styles, pictures.
    fn big_html(mb: usize) -> Vec<u8> {
        let mut body = String::from("<html><head><style>td{padding:4px} .x{color:#333}</style></head><body><table>");
        let mut i = 0;
        while body.len() < mb * 1024 * 1024 {
            body.push_str(&format!("<tr><td class=\"x\"><a href=\"https://shop.example/item/{i}?utm_source=mail\">Item number {i}</a></td><td><img src=\"https://cdn.shop.example/{i}.png\" width=80 height=80></td><td style=\"font-weight:bold\">Price {i},00 &euro; <span>سڵاو {i}</span></td></tr>\n"));
            i += 1;
        }
        body.push_str("</table></body></html>");
        format!("From: Shop <news@shop.example>\r\nTo: me@mail.example\r\nSubject: Catalogue\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{body}").into_bytes()
    }

    #[test]
    fn a_huge_formatted_message_is_prepared_off_the_window_thread() {
        let raw = big_html(8);
        let ctx = eframe::egui::Context::default();
        let started = Instant::now();
        let building = Shown::spawn(input(raw, false, false), &ctx);
        let handed_off = started.elapsed();
        // What the window does each frame while it waits: try_recv only.
        let mut longest_poll = Duration::ZERO;
        let shown = loop {
            let t = Instant::now();
            let r = building.rx.try_recv();
            longest_poll = longest_poll.max(t.elapsed());
            match r {
                Ok(s) => break s.unwrap(),
                Err(std::sync::mpsc::TryRecvError::Empty) => std::thread::sleep(Duration::from_millis(5)),
                Err(e) => panic!("{e}"),
            }
        };
        let total = started.elapsed();
        // Then, once, on the window thread: the document for the web view.
        let t = Instant::now();
        let doc = shown.document(false, false);
        let document = t.elapsed();
        println!("8 MB HTML: handed off in {handed_off:?}, prepared in {total:?} on the worker, longest frame poll {longest_poll:?}, document {document:?} ({} bytes)", doc.html.len());
        assert!(handed_off < Duration::from_millis(50), "spawning took {handed_off:?}");
        assert!(longest_poll < Duration::from_millis(5));
        assert!(document < Duration::from_millis(250), "building the document took {document:?}");
        assert!(shown.prepared.as_ref().unwrap().remote_blocked > 1000);
    }

    #[test]
    fn signature_from_another_address_is_not_shown_as_good() {
        let v = Verification { valid: true, signer_key_id: Some("ABCD".into()), signer_fingerprint: None, signer_user: Some("Mallory <mallory@example.test>".into()) };
        let (ok, text) = signer_text(&v, "ceo@bank.example.test");
        assert!(!ok, "{text}");
        assert!(text.contains("not the sender"), "{text}");
        let (ok, _) = signer_text(&v, "Mallory@Example.test");
        assert!(ok);
        let bad = Verification { valid: false, ..v };
        assert!(!signer_text(&bad, "mallory@example.test").0);
    }

    #[test]
    fn a_similar_address_does_not_vouch_for_the_sender() {
        let v = Verification { valid: true, signer_key_id: None, signer_fingerprint: None, signer_user: Some("Bob <notbob@example.test>".into()) };
        assert!(!signer_text(&v, "bob@example.test").0);
        let v = Verification { valid: true, signer_user: Some("bob@example.test".into()), ..v };
        assert!(signer_text(&v, "Bob@example.test").0);
    }

    #[test]
    fn old_opened_attachments_are_removed() {
        let dir = std::env::temp_dir().join(format!("mf-opened-{}", crate::util::random_hex(6)));
        let (old, new) = (dir.join("old"), dir.join("new"));
        for d in [&old, &new] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("a.txt"), "x").unwrap();
        }
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_BACKUP_SEMANTICS: needed to open a folder.
        let f = std::fs::OpenOptions::new().write(true).custom_flags(0x0200_0000).open(&old).unwrap();
        f.set_modified(std::time::SystemTime::now() - Duration::from_secs(3 * 86400)).unwrap();
        drop(f);
        super::clean_opened_attachments(&dir);
        assert!(!old.exists() && new.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
