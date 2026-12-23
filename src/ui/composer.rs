//! Writing messages: new, reply, forward and redirect, with drafts saved as
//! you type, attachments, signatures, templates, OpenPGP, send later and undo.

use super::app::{App, Modal, Undo};
use super::theme::{pal, regular, semibold, Icon};
use super::widgets;
use crate::compose::{Draft, DraftAttachment, Kind};
use crate::webview::WebEvent;
use eframe::egui::{self, vec2, Key, Margin, RichText, Ui};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Field {
    To,
    Cc,
    Bcc,
}

pub(crate) struct Composer {
    pub draft: Draft,
    pub draft_id: i64,
    pub show_cc: bool,
    pub rich: bool,
    pub dirty: bool,
    last_edit: Instant,
    pub reload_editor: bool,
    editor_html: String,
    suggest: Vec<(String, String)>,
    suggest_field: Option<Field>,
    suggest_sel: usize,
    pub send_at: Option<i64>,
    /// Redirect: the message sent on unchanged.
    redirect_of: Option<i64>,
    pub error: Option<String>,
    pgp_pass: String,
    /// Waiting for the editor's final text before sending or closing.
    pending: Option<Pending>,
    /// The user confirmed the send checks.
    checks_ok: bool,
    focus_to: bool,
    pub save_as_template: bool,
    template_name: String,
}

/// What happens once the editor has handed over its final text.
struct Pending {
    id: u64,
    close: bool,
    since: Instant,
}

/// How long the editor may take to answer.
const EDITOR_PATIENCE: Duration = Duration::from_secs(4);

fn identities(app: &App) -> Vec<(i64, usize, String)> {
    let mut v = Vec::new();
    for a in &app.accounts {
        for (i, id) in a.identities.iter().enumerate() {
            v.push((a.id, i, format!("{}  ({})", id.mailbox(), a.name)));
        }
    }
    v
}

impl Composer {
    fn base(app: &App, draft: Draft, draft_id: i64) -> Composer {
        let rich = draft.html.is_some();
        Composer {
            show_cc: !draft.cc.is_empty() || !draft.bcc.is_empty(),
            draft,
            draft_id,
            rich,
            dirty: false,
            last_edit: Instant::now(),
            reload_editor: true,
            editor_html: String::new(),
            suggest: Vec::new(),
            suggest_field: None,
            suggest_sel: 0,
            send_at: None,
            redirect_of: None,
            error: None,
            pgp_pass: String::new(),
            pending: None,
            checks_ok: false,
            focus_to: true,
            save_as_template: false,
            template_name: String::new(),
        }
        .with_rich_default(app)
    }

    fn with_rich_default(mut self, app: &App) -> Composer {
        if self.draft.html.is_none() && app.settings.compose_rich && self.draft_id == 0 {
            self.draft.html = Some(text_to_rich(&self.draft.text));
            self.rich = true;
        }
        self
    }

    pub fn new(app: &App, account: i64) -> Composer {
        let a = app.account(account).cloned().unwrap_or_default();
        Composer::base(app, crate::compose::new_draft(&a, 0), 0)
    }

    pub fn from_draft(app: &App, draft: Draft, id: i64) -> Composer {
        let mut c = Composer::base(app, draft, id);
        c.focus_to = false;
        c
    }

    fn original(app: &App, id: i64) -> Option<(crate::account::Account, crate::mime::Parsed, Vec<u8>)> {
        let s = app.store.summary(id)?;
        let a = app.account(s.account_id)?.clone();
        let raw = app.store.raw(id)?;
        let p = crate::mime::parse(&raw)?;
        Some((a, p, raw))
    }

    pub fn reply(app: &mut App, id: i64, all: bool) -> Option<Composer> {
        let Some((a, p, _)) = Self::original(app, id) else {
            app.error("Wait until the message is downloaded, then reply.");
            return None;
        };
        let offset = crate::sys::utc_offset_at(p.date);
        let mut d = crate::compose::reply(&a, &p, id, all, offset);
        if app.settings.compose_rich {
            d.html = Some(quoted_html(&a, d.identity, &p, offset));
        }
        let mut c = Composer::base(app, d, 0);
        c.focus_to = false;
        Some(c)
    }

    pub fn forward(app: &mut App, id: i64) -> Option<Composer> {
        let Some((a, p, raw)) = Self::original(app, id) else {
            app.error("Wait until the message is downloaded, then forward it.");
            return None;
        };
        let dir = crate::sync::drafts_dir(&app.store);
        let _ = std::fs::create_dir_all(&dir);
        let d = crate::compose::forward(&a, &p, &raw, id, &dir, crate::sys::utc_offset_at(p.date));
        Some(Composer::base(app, d, 0))
    }

    pub fn redirect(app: &mut App, id: i64) -> Option<Composer> {
        let (a, p, _) = Self::original(app, id)?;
        let mut d = crate::compose::new_draft(&a, a.identity_for(&p.all_recipients()));
        d.kind = Kind::Redirect;
        d.source = id;
        d.subject = p.subject.clone();
        d.text = String::new();
        d.html = None;
        let mut c = Composer::base(app, d, 0);
        c.redirect_of = Some(id);
        c.rich = false;
        c.draft.html = None;
        Some(c)
    }

    pub fn save_now(&mut self, store: &crate::store::Store) -> Result<(), String> {
        if self.redirect_of.is_some() || !self.dirty {
            return Ok(());
        }
        self.draft_id = crate::sync::save_draft(store, self.draft_id, &self.draft)?;
        self.dirty = false;
        Ok(())
    }

    /// Saves and shows what went wrong, if anything. True when it is saved.
    fn save_or_tell(&mut self, store: &crate::store::Store) -> bool {
        match self.save_now(store) {
            Ok(()) => true,
            Err(e) => {
                self.error = Some(format!("The draft could not be saved: {e}"));
                self.last_edit = Instant::now();
                false
            }
        }
    }

    fn touch(&mut self) {
        self.dirty = true;
        self.last_edit = Instant::now();
    }
}

/// The signature as the formatted editor holds it.
fn signature_html(sig: &str) -> String {
    let sig = sig.trim();
    if sig.is_empty() {
        String::new()
    } else {
        format!("<div>-- </div>{}", text_to_rich(sig))
    }
}

/// Puts the signature of another sender in the place of the current one.
/// Nothing happens when the user changed the signature in the text.
fn swap_signature(draft: &mut Draft, old: &str, new: &str) {
    let (old, new) = (old.trim(), new.trim());
    if old == new {
        return;
    }
    let block = |s: &str| format!("-- \n{s}");
    if !old.is_empty() {
        if let Some(i) = draft.text.find(&block(old)) {
            let with = if new.is_empty() { String::new() } else { block(new) };
            draft.text.replace_range(i..i + block(old).len(), &with);
        }
    } else if !new.is_empty() {
        // Above the quoted text of a reply, else at the end.
        match draft.text.find("\n\nOn ").filter(|_| matches!(draft.kind, Kind::Reply | Kind::ReplyAll)) {
            Some(i) => draft.text.insert_str(i, &format!("\n\n{}", block(new))),
            None => draft.text.push_str(&format!("\n\n{}", block(new))),
        }
    }
    let Some(html) = &mut draft.html else { return };
    let new_html = signature_html(new);
    if old.is_empty() {
        match html.find("<blockquote").and_then(|q| html[..q].rfind("<div>")).filter(|_| matches!(draft.kind, Kind::Reply | Kind::ReplyAll)) {
            Some(i) => html.insert_str(i, &format!("{new_html}<div><br></div>")),
            None => html.push_str(&format!("<div><br></div>{new_html}")),
        }
        return;
    }
    // The editor writes quotes without escaping them, and may turn the space
    // after the dashes into a no-break space.
    let old_html = signature_html(old);
    let as_editor = old_html.replace("&quot;", "\"").replace("&#39;", "'");
    for h in [old_html, as_editor.replace("<div>-- </div>", "<div>--&nbsp;</div>"), as_editor] {
        if let Some(i) = html.find(&h) {
            html.replace_range(i..i + h.len(), &new_html);
            return;
        }
    }
}

/// Plain text as editor HTML.
fn text_to_rich(text: &str) -> String {
    if text.trim().is_empty() {
        return "<div><br></div>".into();
    }
    text.split('\n').map(|l| if l.is_empty() { "<div><br></div>".to_string() } else { format!("<div>{}</div>", crate::util::html_escape(l)) }).collect()
}

/// The formatted reply body: room to type, the signature, then the quote.
fn quoted_html(a: &crate::account::Account, identity: usize, p: &crate::mime::Parsed, offset: i64) -> String {
    let sig_html = signature_html(a.identities.get(identity).map(|i| i.signature.as_str()).unwrap_or_default());
    let who = p.from.as_ref().map(|f| f.full()).unwrap_or_else(|| "someone".into());
    let attribution = crate::util::html_escape(&format!("On {}, {who} wrote:", crate::util::long_date(p.date, offset)));
    let original = match &p.html {
        Some(h) => crate::html::prepare(h, &Default::default(), false).html,
        None => text_to_rich(p.text.as_deref().unwrap_or("")),
    };
    format!("<div><br></div><div><br></div>{sig_html}<div><br></div><div>{attribution}</div><blockquote>{original}</blockquote>")
}

impl App {
    pub(crate) fn editor_event(&mut self, e: WebEvent) {
        let Some(c) = &mut self.composer else { return };
        match e {
            WebEvent::Ready => {
                self.web.editor.ready = true;
                if c.focus_to {
                    // The address field gets the focus first.
                } else if let Some(v) = &self.web.editor.view {
                    v.focus();
                    v.exec("lf.focus()");
                }
            }
            WebEvent::Message(json) => {
                let v: serde_json::Value = serde_json::from_str(&json).unwrap_or_default();
                match v["type"].as_str() {
                    Some("change") => {
                        if c.rich {
                            c.draft.html = v["html"].as_str().map(|s| s.to_string());
                        }
                        c.draft.text = v["text"].as_str().unwrap_or("").replace("\r\n", "\n");
                        c.touch();
                    }
                    Some("files-dropped") => {
                        c.error = Some("To attach files, drop them on the attachment area or use Attach.".into());
                    }
                    _ => {}
                }
            }
            WebEvent::ScriptResult(id, json) => {
                if let Some(p) = c.pending.take_if(|p| p.id == id) {
                    // The result is a JSON string holding {html, text}.
                    let inner: String = serde_json::from_str(&json).unwrap_or_default();
                    let v: serde_json::Value = serde_json::from_str(&inner).unwrap_or_default();
                    if c.rich {
                        if let Some(h) = v["html"].as_str() {
                            c.draft.html = Some(h.to_string());
                        }
                    }
                    if let Some(t) = v["text"].as_str() {
                        c.draft.text = t.replace("\r\n", "\n");
                    }
                    if p.close {
                        self.close_composer(false);
                    } else {
                        self.send_now();
                    }
                }
            }
            WebEvent::Key { vk, ctrl, .. } => match (vk, ctrl) {
                (0x0D, true) => self.request_send(),
                (0x53, true) => {
                    c.dirty = true;
                    if c.save_or_tell(&self.store) {
                        self.toast("Draft saved");
                    }
                }
                _ => {}
            },
            WebEvent::LinkClicked(_) | WebEvent::Blocked(_) => {}
            WebEvent::Failed(e) => c.error = Some(e),
            WebEvent::Crashed => {
                // Started again with what the editor last reported.
                c.pending = None;
                c.reload_editor = true;
                c.error = Some("The editor stopped and was started again. Check the end of your text.".into());
                self.web.crashed(true);
            }
            _ => {}
        }
    }

    fn close_composer(&mut self, discard: bool) {
        if let Some(mut c) = self.composer.take() {
            if discard {
                if c.draft_id > 0 {
                    let _ = crate::sync::discard_draft(&self.store, c.draft_id);
                }
                self.toast("Draft discarded");
            } else if c.redirect_of.is_none() && (c.dirty || c.draft_id > 0) {
                c.dirty = true;
                if !c.save_or_tell(&self.store) {
                    // Stays open: closing it would lose the text.
                    self.composer = Some(c);
                    return;
                }
                self.toast("Saved to Drafts");
            }
        }
        if let Some(v) = &self.web.editor.view {
            v.focus_parent();
        }
        if let Some(e) = &self.engine {
            e.command_all(crate::sync::Command::Flush);
        }
    }

    /// Asks the editor for its final content, then sends.
    pub(crate) fn request_send(&mut self) {
        if !self.ask_editor(false) {
            self.send_now();
        }
    }

    /// Asks the editor for its final content, then saves and closes.
    fn request_close(&mut self) {
        if !self.ask_editor(true) {
            self.close_composer(false);
        }
    }

    /// The editor reports changes a moment after they are typed: before
    /// sending or closing, the text is read once more. False: no editor.
    fn ask_editor(&mut self, close: bool) -> bool {
        let Some(c) = &mut self.composer else { return false };
        let Some(v) = &self.web.editor.view else { return false };
        if c.redirect_of.is_some() || !self.web.editor.ready {
            return false;
        }
        if c.pending.is_none() {
            let id = crate::util::now_ms() as u64;
            c.pending = Some(Pending { id, close, since: Instant::now() });
            v.eval("JSON.stringify(lf.get())", id);
        }
        true
    }

    fn send_now(&mut self) {
        let Some(c) = &mut self.composer else { return };
        c.error = None;
        let Some(account) = self.accounts.iter().find(|a| a.id == c.draft.account_id).cloned() else {
            c.error = Some("Choose who the message is from.".into());
            return;
        };
        let now = crate::util::now();
        // Redirect: only recipients.
        if let Some(src) = c.redirect_of {
            let to = match crate::compose::parse_addresses(&c.draft.to) {
                Ok(v) if !v.is_empty() => v,
                Ok(_) => {
                    c.error = Some("Add at least one recipient.".into());
                    return;
                }
                Err(e) => {
                    c.error = Some(e);
                    return;
                }
            };
            let Some(raw) = self.store.raw(src) else { return };
            let id = account.identities.get(c.draft.identity).cloned().unwrap_or_default();
            let built = crate::compose::redirect(&raw, &id, &to, now);
            let subject = c.draft.subject.clone();
            match crate::sync::queue_send(&self.store, account.id, &built, &subject, now + self.settings.undo_send_seconds as i64, 0, 0, "") {
                Ok(ob) => {
                    self.composer = None;
                    self.after_queue(ob, &subject);
                }
                Err(e) => self.error(e),
            }
            return;
        }
        // Checks the user may wave through.
        if !c.checks_ok {
            let mut reasons = Vec::new();
            if self.settings.empty_subject_warning && c.draft.subject.trim().is_empty() {
                reasons.push("The message has no subject.".to_string());
            }
            if self.settings.attachment_reminder && c.draft.attachments.is_empty() && crate::compose::mentions_attachment(&c.draft.text) {
                reasons.push("The message mentions an attachment, but nothing is attached.".to_string());
            }
            let total: u64 = c.draft.attachments.iter().map(|a| a.size).sum();
            if total > crate::compose::LARGE_ATTACHMENTS {
                reasons.push(format!("The attachments are large ({}). Many servers refuse messages over 20–25 MB.", crate::util::human_size(total)));
            }
            if !reasons.is_empty() {
                self.modal = Some(Modal::SendChecks { reasons });
                return;
            }
        }
        c.checks_ok = false;
        // OpenPGP.
        let from = account.identities.get(c.draft.identity).map(|i| i.email.clone()).unwrap_or_default();
        let mut secret = None;
        let mut publics: Vec<String> = Vec::new();
        if c.draft.pgp_sign || c.draft.pgp_encrypt {
            if c.draft.pgp_sign {
                match crate::keyring::secret_for(&self.store, &from) {
                    Some((_, s)) => {
                        if !crate::pgp::check_passphrase(&s, &c.pgp_pass) {
                            c.error = Some("Enter the passphrase of your OpenPGP key to sign.".into());
                            return;
                        }
                        secret = Some(s);
                    }
                    None => {
                        c.error = Some(format!("There is no OpenPGP key for {from}. Create or import one in Settings → Security, or turn off signing."));
                        return;
                    }
                }
            }
            if c.draft.pgp_encrypt {
                let mut missing = Vec::new();
                let all = [c.draft.to.as_str(), c.draft.cc.as_str(), c.draft.bcc.as_str()].join(",");
                for m in crate::compose::parse_addresses(&all).unwrap_or_default() {
                    match crate::keyring::public_for(&self.store, &m.email) {
                        Some(k) => publics.push(k.public),
                        None => missing.push(m.email),
                    }
                }
                match crate::keyring::public_for(&self.store, &from) {
                    Some(k) => publics.push(k.public),
                    None => missing.push(from.clone()),
                }
                if !missing.is_empty() {
                    c.error = Some(format!("No OpenPGP key is known for: {}. Import their keys, or turn off encryption.", missing.join(", ")));
                    return;
                }
            }
        }
        let pgp = if c.draft.pgp_sign || c.draft.pgp_encrypt {
            Some(crate::compose::PgpParts { signer: secret.as_deref().map(|s| (s, c.pgp_pass.as_str())), recipients: publics.iter().map(|s| s.as_str()).collect() })
        } else {
            None
        };
        let draft = if c.rich { c.draft.clone() } else { Draft { html: None, ..c.draft.clone() } };
        // A message sent later carries the date it is sent.
        let built = match crate::compose::build(&draft, &account, c.send_at.unwrap_or(now).max(now), pgp) {
            Ok(b) => b,
            Err(e) => {
                c.error = Some(e);
                return;
            }
        };
        // Keep the draft so "Undo" can bring it back.
        c.dirty = true;
        c.save_or_tell(&self.store);
        let draft_id = c.draft_id;
        let send_at = c.send_at.unwrap_or(now + self.settings.undo_send_seconds as i64);
        let kind = format!("{:?}", c.draft.kind);
        let source = if matches!(c.draft.kind, Kind::Reply | Kind::ReplyAll | Kind::Forward) { c.draft.source } else { 0 };
        let subject = c.draft.subject.clone();
        let later = c.send_at.is_some();
        match crate::sync::queue_send(&self.store, account.id, &built, &subject, send_at, draft_id, source, &kind) {
            Ok(ob) => {
                self.composer = None;
                if let Some(v) = &self.web.editor.view {
                    v.focus_parent();
                }
                if later {
                    self.toast_undo(format!("Will be sent {}", crate::util::long_date(send_at, crate::sys::utc_offset_at(send_at))), Undo::Send(ob));
                } else {
                    self.after_queue(ob, &subject);
                }
            }
            Err(e) => self.error(e),
        }
    }

    fn after_queue(&mut self, ob: i64, subject: &str) {
        if let Some(e) = &self.engine {
            e.poke_outbox();
        }
        let _ = subject;
        if self.settings.undo_send_seconds > 0 {
            self.toast_undo("Sending…", Undo::Send(ob));
        } else {
            self.toast("Sending…");
        }
        if self.demo {
            self.toast("This is the demo: nothing is really sent.");
        }
    }

    fn address_field(&mut self, ui: &mut Ui, field: Field, label: &str) {
        let p = pal(ui);
        let id = egui::Id::new(("addr", label));
        ui.horizontal(|ui| {
            ui.add_sized(vec2(56.0, 30.0), egui::Label::new(RichText::new(label).color(p.muted)));
            let Some(c) = &mut self.composer else { return };
            let text = match field {
                Field::To => &mut c.draft.to,
                Field::Cc => &mut c.draft.cc,
                Field::Bcc => &mut c.draft.bcc,
            };
            let popup_open = c.suggest_field == Some(field) && !c.suggest.is_empty();
            if popup_open {
                // Arrow keys move in the suggestions, Enter/Tab picks one.
                let (down, up, pick) = ui.input_mut(|i| {
                    (i.consume_key(egui::Modifiers::NONE, Key::ArrowDown), i.consume_key(egui::Modifiers::NONE, Key::ArrowUp), i.consume_key(egui::Modifiers::NONE, Key::Enter) || i.consume_key(egui::Modifiers::NONE, Key::Tab))
                });
                if down {
                    c.suggest_sel = (c.suggest_sel + 1).min(c.suggest.len() - 1);
                }
                if up {
                    c.suggest_sel = c.suggest_sel.saturating_sub(1);
                }
                if pick {
                    let (name, email) = c.suggest[c.suggest_sel].clone();
                    replace_last_token(text, &name, &email);
                    c.suggest.clear();
                    c.dirty = true;
                }
            }
            let r = ui.add(egui::TextEdit::singleline(text).id(id).desired_width(f32::INFINITY).hint_text("Name or address, separated by commas"));
            if field == Field::To && c.focus_to {
                r.request_focus();
                c.focus_to = false;
            }
            if r.changed() {
                c.dirty = true;
                c.last_edit = Instant::now();
                let token = text.rsplit([',', ';']).next().unwrap_or("").trim().to_string();
                c.suggest = if token.chars().count() >= 1 { self.store.suggest(&token, 8) } else { Vec::new() };
                c.suggest_field = Some(field);
                c.suggest_sel = 0;
            }
            if !r.has_focus() && c.suggest_field == Some(field) && !ui.ctx().memory(|m| m.is_popup_open(id.with("pop"))) {
                // Lost focus: close the list a moment later (a click on it still counts).
                if !r.lost_focus() {
                    c.suggest.clear();
                }
            }
            if c.suggest_field == Some(field) && !c.suggest.is_empty() && r.has_focus() {
                self.overlay = true;
                let mut chosen = None;
                egui::Area::new(id.with("pop")).fixed_pos(r.rect.left_bottom() + vec2(0.0, 2.0)).order(egui::Order::Foreground).show(ui.ctx(), |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.set_min_width(r.rect.width().min(460.0));
                        for (i, (name, email)) in c.suggest.iter().enumerate() {
                            let txt = if name.is_empty() { email.clone() } else { format!("{name}  <{email}>") };
                            if ui.selectable_label(i == c.suggest_sel, txt).clicked() {
                                chosen = Some((name.clone(), email.clone()));
                            }
                        }
                    });
                });
                if let Some((n, e)) = chosen {
                    replace_last_token(text, &n, &e);
                    c.suggest.clear();
                    c.dirty = true;
                    r.request_focus();
                }
            }
        });
    }

    pub(crate) fn composer_ui(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        // Autosave a couple of seconds after the last change.
        if let Some(c) = &mut self.composer {
            if c.dirty && c.last_edit.elapsed() > Duration::from_secs(3) && c.redirect_of.is_none() {
                c.save_or_tell(&self.store);
            }
            if let Some(p) = c.pending.take_if(|p| p.since.elapsed() > EDITOR_PATIENCE) {
                if p.close {
                    self.close_composer(false);
                    return;
                }
                c.error = Some("The editor did not answer, so nothing was sent. Try again.".into());
            } else if c.pending.is_some() {
                ui.ctx().request_repaint_after(Duration::from_millis(500));
            }
        }
        // Files dropped on the window are attached.
        let dropped: Vec<std::path::PathBuf> = ui.ctx().input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        if !dropped.is_empty() {
            self.attach_files(dropped);
        }
        let ids = identities(self);
        let Some(c) = self.composer.as_mut() else { return };
        let redirect = c.redirect_of.is_some();
        let title = match c.draft.kind {
            Kind::New => "New message",
            Kind::Reply => "Reply",
            Kind::ReplyAll => "Reply all",
            Kind::Forward => "Forward",
            Kind::Redirect => "Redirect",
        };
        let mut close: Option<bool> = None;
        let mut send = false;
        egui::Frame::new().inner_margin(Margin { left: 18, right: 16, top: 12, bottom: 8 }).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(title).font(semibold(18.0)));
                if c.dirty {
                    ui.label(RichText::new("editing").color(p.faint).font(regular(12.0)));
                } else if c.draft_id > 0 {
                    ui.label(RichText::new("saved").color(p.faint).font(regular(12.0)));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::icon_button(ui, Icon::CLOSE, "Close and keep the draft (Esc)").clicked() {
                        close = Some(false);
                    }
                    if !redirect && widgets::icon_button(ui, Icon::DELETE, "Discard the draft").clicked() {
                        close = Some(true);
                    }
                });
            });
            if redirect {
                ui.label(RichText::new("The message is sent on unchanged, with you shown as the one who redirected it.").color(p.muted));
            }
            // From.
            ui.horizontal(|ui| {
                ui.add_sized(vec2(56.0, 30.0), egui::Label::new(RichText::new("From").color(p.muted)));
                let current = ids.iter().find(|(a, i, _)| *a == c.draft.account_id && *i == c.draft.identity).map(|x| x.2.clone()).unwrap_or_default();
                let combo = egui::ComboBox::from_id_salt("from").selected_text(current).width(ui.available_width().min(520.0)).show_ui(ui, |ui| {
                    for (a, i, label) in &ids {
                        if ui.selectable_label(*a == c.draft.account_id && *i == c.draft.identity, label).clicked() {
                            let sig = |a: i64, i: usize| self.accounts.iter().find(|x| x.id == a).and_then(|x| x.identities.get(i)).map(|x| x.signature.clone()).unwrap_or_default();
                            if c.redirect_of.is_none() {
                                let html = c.draft.html.clone();
                                let text = c.draft.text.clone();
                                let old = sig(c.draft.account_id, c.draft.identity);
                                swap_signature(&mut c.draft, &old, &sig(*a, *i));
                                c.reload_editor |= html != c.draft.html || text != c.draft.text;
                            }
                            c.draft.account_id = *a;
                            c.draft.identity = *i;
                            c.dirty = true;
                        }
                    }
                });
                if combo.inner.is_some() {
                    // The list overlaps the editor.
                }
            });
        });
        if ui.ctx().memory(|m| m.any_popup_open()) {
            self.overlay = true;
        }
        egui::Frame::new().inner_margin(Margin { left: 18, right: 16, top: 0, bottom: 0 }).show(ui, |ui| {
            self.address_field(ui, Field::To, "To");
            let show_cc = self.composer.as_ref().is_some_and(|c| c.show_cc);
            if show_cc && !redirect {
                self.address_field(ui, Field::Cc, "Cc");
                self.address_field(ui, Field::Bcc, "Bcc");
            }
            let Some(c) = self.composer.as_mut() else { return };
            if !redirect {
                ui.horizontal(|ui| {
                    ui.add_sized(vec2(56.0, 30.0), egui::Label::new(RichText::new("Subject").color(p.muted)));
                    let r = super::bidi::show_edit(ui, &mut c.draft.subject, 14.0, p.text, |e| e.desired_width(f32::INFINITY).hint_text("What is it about?"));
                    if r.response.changed() {
                        c.touch();
                    }
                });
                if !c.show_cc && ui.add(egui::Button::new(RichText::new("Cc / Bcc").color(p.muted).font(regular(12.5))).frame(false)).clicked() {
                    c.show_cc = true;
                }
            }
        });
        let Some(rich) = self.composer.as_ref().map(|c| c.rich) else { return };
        if !redirect {
            // Toolbar.
            egui::Frame::new().inner_margin(Margin::symmetric(14, 4)).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    let cmd = |ui: &mut Ui, icon: Icon, tip: &str, js: &str| {
                        if widgets::icon_button(ui, icon, tip).clicked() {
                            self.web.editor_exec(js);
                        }
                    };
                    if rich {
                        cmd(ui, Icon::BOLD, "Bold (Ctrl+B)", "lf.cmd('bold')");
                        cmd(ui, Icon::ITALIC, "Italic (Ctrl+I)", "lf.cmd('italic')");
                        cmd(ui, Icon::UNDERLINE, "Underline (Ctrl+U)", "lf.cmd('underline')");
                        cmd(ui, Icon::BULLETS, "Bulleted list", "lf.cmd('insertUnorderedList')");
                        cmd(ui, Icon::LIST, "Numbered list", "lf.cmd('insertOrderedList')");
                        cmd(ui, Icon::QUOTE, "Quote", "lf.cmd('formatBlock','blockquote')");
                        cmd(ui, Icon::FONT, "Heading", "lf.cmd('formatBlock','h3')");
                        cmd(ui, Icon::CLOSE, "Clear formatting", "lf.cmd('removeFormat')");
                    }
                    cmd(ui, Icon::RTL, "Right to left (Kurdish, Arabic…)", "lf.setDir('rtl')");
                    cmd(ui, Icon::LTR, "Left to right", "lf.setDir('ltr')");
                    ui.add_space(8.0);
                    if widgets::icon_button(ui, Icon::ATTACH, "Attach files").clicked() {
                        if let Some(files) = rfd::FileDialog::new().pick_files() {
                            self.pending_attach = files;
                        }
                    }
                    let tmpl = ui.menu_button(RichText::new(Icon::TEMPLATE.glyph()).font(regular(15.0)), |ui| {
                        self.overlay = true;
                        let list = self.store.templates();
                        if list.is_empty() {
                            ui.label(RichText::new("No templates yet").color(p.faint));
                        }
                        for (_, name, subject, body) in list {
                            if ui.button(&name).clicked() {
                                self.pending_template = Some((subject, body));
                                ui.close_menu();
                            }
                        }
                        ui.separator();
                        if ui.button("Save this message as a template…").clicked() {
                            if let Some(c) = &mut self.composer {
                                c.save_as_template = true;
                            }
                            ui.close_menu();
                        }
                    });
                    tmpl.response.on_hover_text("Templates");
                    ui.add_space(8.0);
                    let Some(c) = self.composer.as_mut() else { return };
                    let mut rich_now = c.rich;
                    if ui.toggle_value(&mut rich_now, "Formatted").on_hover_text("Write with formatting, or plain text only").changed() {
                        c.rich = rich_now;
                        if rich_now {
                            c.draft.html = Some(text_to_rich(&c.draft.text));
                        } else {
                            c.draft.html = None;
                        }
                        c.reload_editor = true;
                        c.touch();
                    }
                    if ui.toggle_value(&mut c.draft.pgp_sign, Icon::KEY.with("Sign")).on_hover_text("Sign with your OpenPGP key").changed() {
                        c.touch();
                    }
                    if ui.toggle_value(&mut c.draft.pgp_encrypt, Icon::LOCK.with("Encrypt")).on_hover_text("Encrypt with OpenPGP (needs the keys of every recipient)").changed() {
                        c.touch();
                    }
                    if ui.toggle_value(&mut c.draft.receipt, "Receipt").on_hover_text("Ask for a read receipt").changed() {
                        c.touch();
                    }
                });
            });
            let Some(c) = self.composer.as_mut() else { return };
            if c.draft.pgp_sign {
                egui::Frame::new().inner_margin(Margin::symmetric(18, 2)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Key passphrase").color(p.muted));
                        ui.add(egui::TextEdit::singleline(&mut c.pgp_pass).password(true).desired_width(200.0).hint_text("(empty if none)"));
                    });
                });
            }
            if c.save_as_template {
                egui::Frame::new().inner_margin(Margin::symmetric(18, 2)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Template name");
                        ui.add(egui::TextEdit::singleline(&mut c.template_name).desired_width(220.0));
                        if ui.button("Save").clicked() && !c.template_name.trim().is_empty() {
                            let _ = self.store.save_template(0, c.template_name.trim(), &c.draft.subject, &c.draft.text);
                            c.save_as_template = false;
                            c.template_name.clear();
                        }
                        if ui.button("Cancel").clicked() {
                            c.save_as_template = false;
                        }
                    });
                });
            }
        }
        // Attachments.
        let Some(c) = self.composer.as_mut() else { return };
        if !c.draft.attachments.is_empty() {
            let mut remove = None;
            egui::Frame::new().inner_margin(Margin::symmetric(18, 4)).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for (i, a) in c.draft.attachments.iter().enumerate() {
                        let r = ui.add(egui::Button::new(format!("{}  {}  ·  {}   ✕", Icon::ATTACH.glyph(), crate::util::ellipsize(&a.name, 32), crate::util::human_size(a.size))));
                        if r.on_hover_text("Remove").clicked() {
                            remove = Some(i);
                        }
                    }
                });
            });
            if let Some(i) = remove {
                c.draft.attachments.remove(i);
                c.touch();
            }
        }
        if let Some(e) = c.error.clone() {
            egui::Frame::new().inner_margin(Margin::symmetric(18, 4)).show(ui, |ui| {
                ui.label(RichText::new(e).color(p.danger));
            });
        }
        // Footer (reserved first so the editor takes what is left).
        let footer_h = 52.0;
        let avail = ui.available_rect_before_wrap();
        let editor_rect = egui::Rect::from_min_max(avail.min + vec2(14.0, 4.0), egui::pos2(avail.max.x - 12.0, avail.max.y - footer_h));
        if !redirect {
            let use_web = !self.screenshot_mode && self.web.place_editor(editor_rect);
            let Some(c) = self.composer.as_mut() else { return };
            if use_web {
                if c.reload_editor {
                    c.reload_editor = false;
                    let dark = ui.visuals().dark_mode;
                    let html = if c.rich { c.draft.html.clone().unwrap_or_default() } else { c.draft.text.clone() };
                    c.editor_html = crate::webview::editor_html(&html, c.draft.rtl, !c.rich, dark);
                    self.web.load_editor(c.editor_html.clone());
                }
                ui.allocate_rect(editor_rect, egui::Sense::hover());
            } else {
                let mut child = ui.new_child(egui::UiBuilder::new().max_rect(editor_rect));
                egui::ScrollArea::vertical().id_salt("plain-editor").show(&mut child, |ui| {
                    let r = ui.add(egui::TextEdit::multiline(&mut c.draft.text).desired_width(f32::INFINITY).desired_rows(18).hint_text("Write your message…").frame(true));
                    if r.changed() {
                        if c.rich {
                            c.draft.html = Some(text_to_rich(&c.draft.text));
                        }
                        c.touch();
                    }
                });
                ui.allocate_rect(editor_rect, egui::Sense::hover());
            }
        }
        let Some((scheduled, pending)) = self.composer.as_ref().map(|c| (c.send_at.is_some(), c.pending.is_some())) else { return };
        egui::Frame::new().inner_margin(Margin::symmetric(16, 8)).show(ui, |ui| {
            ui.allocate_ui_with_layout(vec2(ui.available_width(), 36.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                let label = if scheduled { Icon::CLOCK_SEND.with("Schedule") } else { Icon::SEND.with("Send") };
                if widgets::primary_button(ui, &label, !pending).on_hover_text("Ctrl+Enter").clicked() {
                    send = true;
                }
                let later = ui.menu_button(RichText::new(format!("{}  Send later", Icon::CLOCK.glyph())).color(p.muted), |ui| {
                    self.overlay = true;
                    let off = crate::sys::local_utc_offset();
                    let now = crate::util::now();
                    let today = (now + off) - (now + off).rem_euclid(86400);
                    let at = |wall: i64| crate::sys::local_to_utc(today + wall);
                    let choices: [(&str, i64); 4] = [("In 1 hour", now + 3600), ("This evening, 18:00", at(18 * 3600)), ("Tomorrow morning, 08:00", at(86400 + 8 * 3600)), ("Monday morning, 08:00", {
                        at(crate::util::days_until(crate::util::civil(now, off).weekday, MONDAY) * 86400 + 8 * 3600)
                    })];
                    for (label, t) in choices {
                        if t > now + 60 && ui.button(format!("{label}  ({})", crate::util::short_date(t, now, crate::sys::utc_offset_at(t)))).clicked() {
                            if let Some(c) = &mut self.composer {
                                c.send_at = Some(t);
                            }
                            ui.close_menu();
                        }
                    }
                    if ui.button("Choose a date and time…").clicked() {
                        self.pages.when = default_when(now);
                        self.modal = Some(Modal::SendAt);
                        ui.close_menu();
                    }
                    if let Some(c) = &mut self.composer {
                        if c.send_at.is_some() && ui.button("Send now instead").clicked() {
                            c.send_at = None;
                            ui.close_menu();
                        }
                    }
                });
                let _ = later;
                if let Some(c) = &self.composer {
                    if let Some(t) = c.send_at {
                        ui.label(RichText::new(format!("Sends {}", crate::util::long_date(t, crate::sys::utc_offset_at(t)))).color(p.accent));
                    }
                }
            });
        });
        if ui.input(|i| i.key_pressed(Key::Enter) && i.modifiers.command) {
            send = true;
        }
        if ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, Key::S)) {
            if let Some(c) = &mut self.composer {
                c.dirty = true;
                if c.save_or_tell(&self.store) {
                    self.toast("Draft saved");
                }
            }
        }
        if ui.input(|i| i.key_pressed(Key::Escape)) && !self.overlay {
            close = Some(false);
        }
        // Deferred work that needs `self`.
        let files = std::mem::take(&mut self.pending_attach);
        if !files.is_empty() {
            self.attach_files(files);
        }
        if let Some((subject, body)) = self.pending_template.take() {
            if let Some(c) = &mut self.composer {
                if c.draft.subject.trim().is_empty() {
                    c.draft.subject = subject;
                }
                c.draft.text = format!("{body}\n{}", c.draft.text);
                if c.rich {
                    c.draft.html = Some(format!("{}{}", text_to_rich(&body), c.draft.html.clone().unwrap_or_default()));
                }
                c.reload_editor = true;
                c.touch();
            }
        }
        if send {
            self.request_send();
        }
        match close {
            Some(true) => self.close_composer(true),
            Some(false) => self.request_close(),
            None => {}
        }
    }

    pub(crate) fn attach_files(&mut self, files: Vec<std::path::PathBuf>) {
        let Some(c) = &mut self.composer else { return };
        for f in files {
            let Ok(meta) = std::fs::metadata(&f) else { continue };
            if meta.is_dir() {
                c.error = Some("Folders cannot be attached; zip them first.".into());
                continue;
            }
            let name = f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "file".into());
            let mime = crate::compose::mime_for(&name).to_string();
            c.draft.attachments.push(DraftAttachment { name, mime, path: f, size: meta.len() });
        }
        let total: u64 = c.draft.attachments.iter().map(|a| a.size).sum();
        if total > crate::compose::LARGE_ATTACHMENTS {
            c.error = Some(format!("The attachments add up to {}. Many servers refuse messages over 20–25 MB; consider a sharing link instead.", crate::util::human_size(total)));
        }
        c.touch();
    }

    pub(crate) fn send_checks_confirmed(&mut self) {
        if let Some(c) = &mut self.composer {
            c.checks_ok = true;
        }
        self.request_send();
    }
}

/// Monday and Saturday, counted from Thursday (see `util::WEEKDAYS`).
pub(crate) const MONDAY: usize = 4;
pub(crate) const SATURDAY: usize = 2;

/// The time the "choose" fields start with: tomorrow morning.
pub(crate) fn default_when(now: i64) -> String {
    let c = crate::util::civil(now + 86400, crate::sys::utc_offset_at(now + 86400));
    format!("{}-{:02}-{:02} 08:00", c.year, c.month, c.day)
}

/// What the user typed as a UTC time, if it is a time still to come.
pub(crate) fn typed_when(text: &str, now: i64) -> Option<i64> {
    let wall = crate::util::parse_when(text, now + crate::sys::utc_offset_at(now))?;
    Some(crate::sys::local_to_utc(wall)).filter(|t| *t > now)
}

/// Replaces the word being typed with the chosen address.
fn replace_last_token(text: &mut String, name: &str, email: &str) {
    let cut = text.rfind([',', ';']).map(|i| i + 1).unwrap_or(0);
    text.truncate(cut);
    if cut > 0 {
        text.push(' ');
    }
    text.push_str(&crate::account::format_mailbox(name, email));
    text.push_str(", ");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_replacement() {
        let mut s = "Alice <a@example.test>, bo".to_string();
        replace_last_token(&mut s, "Bob", "bob@example.test");
        assert_eq!(s, "Alice <a@example.test>, Bob <bob@example.test>, ");
        let mut s = "ca".to_string();
        replace_last_token(&mut s, "", "carol@example.test");
        assert_eq!(s, "carol@example.test, ");
    }

    #[test]
    fn rich_text() {
        assert_eq!(text_to_rich("a\n\nb<"), "<div>a</div><div><br></div><div>b&lt;</div>");
    }

    #[test]
    fn the_signature_follows_the_sender() {
        let (old, new) = ("Alice\nWork & \"Co\"", "Alice at home");
        let draft = || Draft {
            text: format!("Hi\n\n-- \n{old}\n\nOn Monday Bob wrote:\n> x"),
            html: Some(format!("<div>Hi</div>{}<div><br></div><blockquote>x</blockquote>", signature_html(old))),
            kind: Kind::Reply,
            ..Default::default()
        };
        let mut d = draft();
        swap_signature(&mut d, old, new);
        assert_eq!(d.text, "Hi\n\n-- \nAlice at home\n\nOn Monday Bob wrote:\n> x");
        assert_eq!(d.html.as_deref(), Some("<div>Hi</div><div>-- </div><div>Alice at home</div><div><br></div><blockquote>x</blockquote>"));
        // And back again.
        swap_signature(&mut d, new, old);
        assert_eq!((d.text, d.html), (draft().text, draft().html));
        // As the editor gives it back.
        let mut d = draft();
        d.html = d.html.map(|h| h.replace("&quot;", "\"").replace("-- <", "--&nbsp;<"));
        swap_signature(&mut d, old, "");
        assert_eq!(d.html.as_deref(), Some("<div>Hi</div><div><br></div><blockquote>x</blockquote>"));
        // Changed by the user: left alone.
        let mut d = draft();
        d.text = "Hi\n\n-- \nA.".into();
        d.html = None;
        swap_signature(&mut d, old, new);
        assert_eq!(d.text, "Hi\n\n-- \nA.");
        // From a sender without one.
        let mut d = Draft { text: "Hi".into(), html: Some("<div>Hi</div>".into()), ..Default::default() };
        swap_signature(&mut d, "", new);
        assert_eq!(d.text, "Hi\n\n-- \nAlice at home");
        assert_eq!(d.html.as_deref(), Some("<div>Hi</div><div><br></div><div>-- </div><div>Alice at home</div>"));
    }

    #[test]
    fn a_time_in_the_past_is_not_taken() {
        let now = crate::util::now();
        assert!(typed_when("2020-01-01 10:00", now).is_none());
        assert!(typed_when(&default_when(now), now).is_some_and(|t| t > now && t < now + 2 * 86400));
    }
}
