//! Settings, contacts and the dialogs (modals).

use super::app::{plural, tag_color, App, Modal, Page, SettingsTab};
use super::theme::{pal, pal_ctx, regular, semibold, Icon};
use super::widgets;
use super::wizard::Wizard;
use crate::rules::{Action, Condition, Field, Op, Rule};
use crate::settings::{Density, Layout, MarkRead, ThemeChoice};
use crate::store::{Role, Store};
use crate::vcard::Contact;
use eframe::egui::{self, vec2, Frame, Margin, RichText, Ui};
use std::sync::mpsc::{channel, Receiver};

/// Work that runs off the UI thread (imports, backups, address book sync).
pub(crate) struct Job {
    pub label: String,
    rx: Receiver<Result<String, String>>,
}

#[derive(Default)]
pub(crate) struct PagesState {
    pub edit_account: Option<i64>,
    pub show_drafts: bool,
    pub rule_from: Option<i64>,
    pub rule: Option<Rule>,
    pub contact_query: String,
    pub contact: Option<(i64, Contact, String, String)>,
    pub carddav: Option<(String, String, String)>,
    pub key_name: String,
    pub key_email: String,
    pub key_pass: String,
    pub lock_pw: String,
    pub lock_pw2: String,
    pub job: Option<Job>,
    pub job_result: Option<Result<String, String>>,
    pub remove_account: Option<i64>,
    pub identity_account: Option<i64>,
    /// Date and time typed for "send later" and "snooze".
    pub when: String,
}

fn start_job(app: &mut App, label: &str, f: impl FnOnce(&Store) -> Result<String, String> + Send + 'static) {
    if app.pages.job.is_some() {
        app.error("Wait until the current task is finished.");
        return;
    }
    let dir = app.store.dir.clone();
    let (tx, rx) = channel();
    let ctx_wake = app.web.ctx.clone();
    std::thread::spawn(move || {
        let r = Store::open(&dir).and_then(|s| f(&s));
        let _ = tx.send(r);
        ctx_wake.request_repaint();
    });
    app.pages.job = Some(Job { label: label.into(), rx });
    app.pages.job_result = None;
}

fn row_buttons(ui: &mut Ui, add: impl FnOnce(&mut Ui)) {
    ui.allocate_ui_with_layout(vec2(ui.available_width(), 34.0), egui::Layout::left_to_right(egui::Align::Center), add);
}

impl App {
    pub(crate) fn poll_job(&mut self) {
        let Some(job) = &self.pages.job else { return };
        if let Ok(r) = job.rx.try_recv() {
            self.pages.job = None;
            // These pages show the result in place; elsewhere it is a message.
            match (self.page, r) {
                (Page::Settings | Page::Contacts, r) => self.pages.job_result = Some(r),
                (_, Ok(t)) => self.toast(t),
                (_, Err(e)) => self.error(e),
            }
            self.refresh_folders();
            self.list_dirty = true;
        }
    }

    fn job_status(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        if let Some(j) = &self.pages.job {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(&j.label);
            });
        } else if let Some(r) = &self.pages.job_result {
            match r {
                Ok(t) => ui.label(RichText::new(format!("{}  {t}", Icon::CHECK.glyph())).color(p.ok)),
                Err(e) => ui.label(RichText::new(format!("{}  {e}", Icon::WARNING.glyph())).color(p.danger)),
            };
        }
    }

    // ================================================================ settings

    pub(crate) fn settings_page(&mut self, ctx: &egui::Context) {
        if let Some(id) = self.pages.edit_account.take() {
            if let Some(w) = Wizard::edit(self, id) {
                self.wizard = Some(w);
                self.page = Page::Setup;
                return;
            }
        }
        if self.pages.rule_from.is_some() && self.pages.rule.is_none() {
            self.rule_from_message();
        }
        let p = pal_ctx(ctx);
        egui::SidePanel::left("settings-nav").exact_width(200.0).frame(Frame::new().fill(p.rail).inner_margin(Margin::symmetric(8, 12))).show(ctx, |ui| {
            if ui.add(egui::Button::new(Icon::BACK.with("Back to mail")).frame(false)).clicked() {
                self.page = Page::Mail;
            }
            ui.add_space(10.0);
            for (tab, icon, label) in [
                (SettingsTab::General, Icon::SETTINGS, "General"),
                (SettingsTab::Accounts, Icon::MAIL, "Accounts"),
                (SettingsTab::Reading, Icon::PREVIEW, "Reading"),
                (SettingsTab::Writing, Icon::EDIT, "Writing"),
                (SettingsTab::Rules, Icon::FILTER, "Rules and junk"),
                (SettingsTab::Security, Icon::LOCK, "Security"),
                (SettingsTab::Data, Icon::DATABASE, "Import and backup"),
            ] {
                let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 34.0), egui::Sense::click());
                let active = self.settings_tab == tab;
                if active || r.hovered() {
                    ui.painter().rect_filled(rect, 8.0, if active { p.selected } else { p.hover });
                }
                ui.painter().text(rect.left_center() + vec2(12.0, 0.0), egui::Align2::LEFT_CENTER, icon.with(label), regular(14.0), if active { p.text } else { p.muted });
                if r.clicked() {
                    self.settings_tab = tab;
                }
            }
            ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                if ui.add(egui::Button::new(Icon::INFO.with("About MailForge")).frame(false)).clicked() {
                    self.modal = Some(Modal::About);
                }
            });
        });
        egui::CentralPanel::default().frame(Frame::new().fill(p.bg).inner_margin(Margin::symmetric(28, 18))).show(ctx, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.set_max_width(760.0);
                let before = self.settings.clone();
                match self.settings_tab {
                    SettingsTab::General => self.tab_general(ui),
                    SettingsTab::Accounts => self.tab_accounts(ui),
                    SettingsTab::Reading => self.tab_reading(ui),
                    SettingsTab::Writing => self.tab_writing(ui),
                    SettingsTab::Rules => self.tab_rules(ui),
                    SettingsTab::Security => self.tab_security(ui),
                    SettingsTab::Data => self.tab_data(ui),
                }
                if self.settings != before {
                    if self.settings.theme != before.theme {
                        super::theme::apply_choice(ui.ctx(), self.settings.theme);
                        self.reader.dirty = true;
                    }
                    if self.settings.tray != before.tray {
                        if let Some(d) = &self.desktop {
                            d.set_tray(self.settings.tray);
                        }
                    }
                    if self.settings.threads != before.threads || self.settings.snippets != before.snippets {
                        self.list_dirty = true;
                    }
                    if self.settings.start_with_windows != before.start_with_windows && !self.demo {
                        if let Err(e) = crate::desktop::set_autostart(self.settings.start_with_windows) {
                            self.error(e);
                        }
                    }
                    self.save_settings();
                }
            });
        });
    }

    fn tab_general(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        ui.label(RichText::new("General").font(semibold(22.0)));
        ui.add_space(8.0);
        widgets::section(ui, "Look");
        ui.horizontal(|ui| {
            ui.label("Theme");
            let cur = match self.settings.theme {
                ThemeChoice::System => 0,
                ThemeChoice::Light => 1,
                ThemeChoice::Dark => 2,
            };
            if let Some(i) = widgets::segmented(ui, &["Like Windows", "Light", "Dark"], cur) {
                self.settings.theme = [ThemeChoice::System, ThemeChoice::Light, ThemeChoice::Dark][i];
            }
        });
        ui.horizontal(|ui| {
            ui.label("Layout");
            let cur = match self.settings.layout {
                Layout::ThreePane => 0,
                Layout::Stacked => 1,
                Layout::ListOnly => 2,
            };
            if let Some(i) = widgets::segmented(ui, &["Side by side", "List above message", "List only"], cur) {
                self.settings.layout = [Layout::ThreePane, Layout::Stacked, Layout::ListOnly][i];
            }
        });
        ui.horizontal(|ui| {
            ui.label("Message list");
            let cur = if self.settings.density == Density::Compact { 1 } else { 0 };
            if let Some(i) = widgets::segmented(ui, &["Comfortable", "Compact"], cur) {
                self.settings.density = if i == 1 { Density::Compact } else { Density::Comfortable };
            }
        });
        widgets::checkbox(ui, &mut self.settings.threads, "Group messages into conversations");
        widgets::checkbox(ui, &mut self.settings.snippets, "Show the first line of each message in the list");
        ui.add_space(10.0);
        widgets::section(ui, "Notifications and Windows");
        widgets::checkbox(ui, &mut self.settings.notifications, "Show a notification for new mail");
        ui.add_enabled_ui(self.settings.notifications, |ui| {
            widgets::checkbox(ui, &mut self.settings.notify_contacts_only, "Only for senders in my contacts");
        });
        widgets::checkbox(ui, &mut self.settings.tray, "Show MailForge in the notification area (tray)");
        ui.add_enabled_ui(self.settings.tray, |ui| {
            widgets::checkbox(ui, &mut self.settings.close_to_tray, "Closing the window keeps MailForge running in the tray");
        });
        widgets::checkbox(ui, &mut self.settings.start_with_windows, "Start with Windows (in the tray)");
        ui.add_space(10.0);
        widgets::section(ui, "Default mail program");
        let registered = !self.demo && crate::mailto::is_registered();
        ui.label(RichText::new(if registered {
            "MailForge can open \"mailto:\" links. To make it the default, choose it in Windows Settings → Default apps."
        } else {
            "MailForge can open email links (\"mailto:\") from web pages and other programs. This is off until you turn it on."
        })
        .color(p.muted));
        row_buttons(ui, |ui| {
            if !registered && widgets::ghost_button(ui, "Let MailForge open email links").clicked() {
                if self.demo {
                    self.toast("Not available in the demo.");
                } else {
                    let exe = std::env::current_exe().unwrap_or_default();
                    match crate::mailto::register(&exe) {
                        Ok(()) => {
                            if let Err(e) = crate::mailto::open_default_apps_settings() {
                                self.error(e);
                            }
                            self.toast("Done. Pick MailForge for email in the Windows settings that just opened.");
                        }
                        Err(e) => self.error(e),
                    }
                }
            }
            if registered {
                if widgets::ghost_button(ui, "Open Default apps").clicked() {
                    if let Err(e) = crate::mailto::open_default_apps_settings() {
                        self.error(e);
                    }
                }
                if widgets::ghost_button(ui, "Stop opening email links").clicked() {
                    if let Err(e) = crate::mailto::unregister() {
                        self.error(e);
                    }
                }
            }
        });
    }

    fn tab_accounts(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        ui.label(RichText::new("Accounts").font(semibold(22.0)));
        ui.add_space(8.0);
        let accounts = self.accounts.clone();
        for a in &accounts {
            widgets::card(ui, |ui| {
                ui.horizontal(|ui| {
                    let [r, g, b] = a.color;
                    let (rect, _) = ui.allocate_exact_size(vec2(12.0, 12.0), egui::Sense::hover());
                    ui.painter().circle_filled(rect.center(), 6.0, egui::Color32::from_rgb(r, g, b));
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&a.name).font(semibold(16.0)));
                        let kind = match a.kind {
                            crate::account::Kind::Imap => format!("IMAP · {}", a.incoming.describe()),
                            crate::account::Kind::Pop3 => format!("POP3 · {}", a.incoming.describe()),
                            crate::account::Kind::Local => "On this computer only".into(),
                        };
                        ui.label(RichText::new(format!("{}   {kind}", a.email())).color(p.muted));
                        if !a.enabled {
                            ui.label(RichText::new("Turned off").color(p.warn));
                        }
                    });
                });
                row_buttons(ui, |ui| {
                    if a.kind != crate::account::Kind::Local && widgets::ghost_button(ui, "Server settings…").clicked() {
                        self.pages.edit_account = Some(a.id);
                    }
                    if widgets::ghost_button(ui, "Names and signatures…").clicked() {
                        self.pages.identity_account = if self.pages.identity_account == Some(a.id) { None } else { Some(a.id) };
                    }
                    if widgets::ghost_button(ui, "Remove…").clicked() {
                        self.pages.remove_account = Some(a.id);
                    }
                });
                if self.pages.remove_account == Some(a.id) {
                    ui.label(RichText::new("Remove this account from MailForge? Its mail stays on the server, but the copies on this computer are deleted.").color(p.danger));
                    row_buttons(ui, |ui| {
                        if widgets::danger_button(ui, "Remove the account", true).clicked() {
                            if let Some(e) = &self.engine {
                                e.stop_account(a.id);
                            }
                            for k in ["password", "smtp_password", "oauth"] {
                                self.store.delete_secret(&a.secret_key(k));
                            }
                            match self.store.delete_account(a.id) {
                                Ok(()) => self.toast(format!("{} removed", a.name)),
                                Err(e) => self.error(e),
                            }
                            self.pages.remove_account = None;
                            self.view = crate::store::View::Unified(Role::Inbox);
                            self.reader.clear();
                            self.refresh_folders();
                            self.list_dirty = true;
                        }
                        if widgets::ghost_button(ui, "Keep it").clicked() {
                            self.pages.remove_account = None;
                        }
                    });
                }
                if self.pages.identity_account == Some(a.id) {
                    self.identities_editor(ui, a.id);
                }
            });
            ui.add_space(8.0);
        }
        if widgets::primary_button(ui, &Icon::ADD.with("Add an account"), true).clicked() {
            self.wizard = Some(Wizard::default());
            self.page = Page::Setup;
        }
    }

    fn identities_editor(&mut self, ui: &mut Ui, account: i64) {
        let p = pal(ui);
        let Some(mut a) = self.account(account).cloned() else { return };
        let before = a.clone();
        ui.separator();
        ui.horizontal(|ui| {
            ui.label("Account name");
            ui.text_edit_singleline(&mut a.name);
        });
        ui.horizontal(|ui| {
            ui.label("Colour");
            for c in crate::account::ACCOUNT_COLORS {
                let (rect, r) = ui.allocate_exact_size(vec2(20.0, 20.0), egui::Sense::click());
                ui.painter().circle_filled(rect.center(), if a.color == c { 9.0 } else { 7.0 }, egui::Color32::from_rgb(c[0], c[1], c[2]));
                if r.clicked() {
                    a.color = c;
                }
            }
        });
        let mut remove = None;
        let n = a.identities.len();
        for (i, id) in a.identities.iter_mut().enumerate() {
            Frame::new().fill(p.hover).corner_radius(8).inner_margin(Margin::same(10)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                egui::Grid::new(("ident", account, i)).num_columns(2).spacing(vec2(10.0, 6.0)).show(ui, |ui| {
                    ui.label("Name");
                    ui.add(egui::TextEdit::singleline(&mut id.name).desired_width(300.0));
                    ui.end_row();
                    ui.label("Email");
                    ui.add(egui::TextEdit::singleline(&mut id.email).desired_width(300.0));
                    ui.end_row();
                    ui.label("Reply-To");
                    ui.add(egui::TextEdit::singleline(&mut id.reply_to).desired_width(300.0).hint_text("(optional)"));
                    ui.end_row();
                    ui.label("Signature");
                    ui.add(egui::TextEdit::multiline(&mut id.signature).desired_rows(4).desired_width(300.0));
                    ui.end_row();
                });
                widgets::checkbox(ui, &mut id.rtl, "Write new messages right to left (Kurdish, Arabic…)");
                widgets::checkbox(ui, &mut id.bcc_self, "Send me a copy (Bcc) of every message");
                widgets::checkbox(ui, &mut id.pgp_sign, "Sign with OpenPGP by default");
                widgets::checkbox(ui, &mut id.pgp_encrypt, "Encrypt with OpenPGP by default");
                if n > 1 && ui.link("Remove this address").clicked() {
                    remove = Some(i);
                }
            });
            ui.add_space(4.0);
        }
        if let Some(i) = remove {
            a.identities.remove(i);
        }
        if ui.link("Add another address (alias) for this account").clicked() {
            let first = a.identities.first().cloned().unwrap_or_default();
            a.identities.push(crate::account::Identity { name: first.name, ..Default::default() });
        }
        if a != before {
            if let Err(e) = self.store.save_account(&mut a) {
                self.error(e);
            } else if let Some(x) = self.accounts.iter_mut().find(|x| x.id == a.id) {
                *x = a;
            }
        }
    }

    fn tab_reading(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        ui.label(RichText::new("Reading").font(semibold(22.0)));
        ui.add_space(8.0);
        widgets::section(ui, "Marking as read");
        ui.horizontal(|ui| {
            let cur = match self.settings.mark_read {
                MarkRead::Immediately => 0,
                MarkRead::AfterSeconds(_) => 1,
                MarkRead::Manually => 2,
            };
            if let Some(i) = widgets::segmented(ui, &["When opened", "After a few seconds", "Only when I say so"], cur) {
                self.settings.mark_read = [MarkRead::Immediately, MarkRead::AfterSeconds(3), MarkRead::Manually][i];
            }
            if let MarkRead::AfterSeconds(n) = &mut self.settings.mark_read {
                ui.add(egui::DragValue::new(n).range(1..=60).suffix(" s"));
            }
        });
        ui.add_space(8.0);
        widgets::section(ui, "Messages");
        widgets::checkbox(ui, &mut self.settings.prefer_html, "Show formatted (HTML) messages; turn off to prefer plain text");
        widgets::checkbox(ui, &mut self.settings.confirm_links, "Ask before opening every link");
        widgets::checkbox(ui, &mut self.settings.confirm_delete, "Ask before deleting");
        ui.label(RichText::new("Links whose text shows a different site than where they go always ask first.").color(p.faint).font(regular(12.5)));
        ui.add_space(8.0);
        widgets::section(ui, "Pictures from the internet");
        ui.label(RichText::new("Remote pictures are blocked so senders cannot see when you read their mail. Senders you allowed:").color(p.muted));
        let allowed = self.store.remote_allowed_list();
        if allowed.is_empty() {
            ui.label(RichText::new("None").color(p.faint));
        }
        for a in allowed {
            ui.horizontal(|ui| {
                ui.label(&a);
                if ui.link("Remove").clicked() {
                    self.store.allow_remote(&a, false);
                }
            });
        }
        ui.add_space(8.0);
        widgets::section(ui, "Blocked senders");
        let blocked = self.store.blocked_list();
        if blocked.is_empty() {
            ui.label(RichText::new("None. Right-click a message and choose Block to add one.").color(p.faint));
        }
        for b in blocked {
            ui.horizontal(|ui| {
                ui.label(&b);
                if ui.link("Unblock").clicked() {
                    self.store.block(&b, false);
                }
            });
        }
    }

    fn tab_writing(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        ui.label(RichText::new("Writing").font(semibold(22.0)));
        ui.add_space(8.0);
        widgets::checkbox(ui, &mut self.settings.compose_rich, "Write formatted messages (bold, lists, links); off for plain text");
        widgets::checkbox(ui, &mut self.settings.attachment_reminder, "Remind me when I mention an attachment but none is attached");
        widgets::checkbox(ui, &mut self.settings.empty_subject_warning, "Warn me about an empty subject");
        ui.horizontal(|ui| {
            ui.label("Undo send: wait");
            ui.add(egui::DragValue::new(&mut self.settings.undo_send_seconds).range(0..=30).suffix(" s"));
            ui.label(RichText::new("before sending (0 = send at once)").color(p.faint));
        });
        ui.label(RichText::new("Signatures are set per address in Accounts → Names and signatures.").color(p.faint).font(regular(12.5)));
        ui.add_space(10.0);
        widgets::section(ui, "Templates");
        let templates = self.store.templates();
        if templates.is_empty() {
            ui.label(RichText::new("No templates. In a new message, use the template button and \"Save this message as a template\".").color(p.faint));
        }
        for (id, name, subject, _) in templates {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&name).font(semibold(14.0)));
                ui.label(RichText::new(&subject).color(p.muted));
                if ui.link("Delete").clicked() {
                    self.store.delete_template(id);
                }
            });
        }
        ui.add_space(10.0);
        widgets::section(ui, "Tags");
        for (kw, label, color) in self.store.tags() {
            ui.horizontal(|ui| {
                widgets::badge(ui, &label, tag_color(color));
                if ui.link("Delete").on_hover_text("Removes the tag from the list; messages keep it on the server").clicked() {
                    self.store.delete_tag(&kw);
                }
            });
        }
        if ui.link("New tag…").clicked() {
            self.modal = Some(Modal::NewTag { ids: Vec::new(), name: String::new() });
        }
        ui.add_space(10.0);
        widgets::section(ui, "Saved searches");
        let saved = self.store.saved_searches();
        if saved.is_empty() {
            ui.label(RichText::new("None. Search, then press the pin next to the search box.").color(p.faint));
        }
        for (id, name, q) in saved {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&name).font(semibold(14.0)));
                ui.label(RichText::new(&q).color(p.muted));
                if ui.link("Delete").clicked() {
                    self.store.delete_saved_search(id);
                }
            });
        }
    }

    fn rule_from_message(&mut self) {
        let Some(id) = self.pages.rule_from.take() else { return };
        let Some(s) = self.store.summary(id) else { return };
        let list_id = self.store.raw(id).and_then(|r| crate::mime::parse(&r)).and_then(|p| p.list_id).unwrap_or_default();
        let mut r = Rule { name: format!("Mail from {}", if s.from_name.is_empty() { &s.from_addr } else { &s.from_name }), account: Some(s.account_id), ..Default::default() };
        if !list_id.is_empty() {
            r.conditions.push(Condition { field: Field::ListId, op: Op::Contains, value: list_id });
        } else {
            r.conditions.push(Condition { field: Field::From, op: Op::Contains, value: s.from_addr.clone() });
        }
        self.pages.rule = Some(r);
    }

    fn tab_rules(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        ui.label(RichText::new("Rules").font(semibold(22.0)));
        ui.label(RichText::new("Rules sort new mail as it arrives. They run in order, after blocked senders and the junk filter.").color(p.muted));
        ui.add_space(8.0);
        if self.pages.rule.is_some() {
            self.rule_editor(ui);
            return;
        }
        let rules = crate::rules::rules(&self.store);
        if rules.is_empty() {
            ui.label(RichText::new("No rules yet.").color(p.faint));
        }
        for r in &rules {
            widgets::card(ui, |ui| {
                ui.horizontal(|ui| {
                    let mut on = r.enabled;
                    if widgets::toggle(ui, on, true).clicked() {
                        on = !on;
                        let mut x = r.clone();
                        x.enabled = on;
                        let _ = crate::rules::save_rule(&self.store, &mut x);
                    }
                    ui.label(RichText::new(&r.name).font(semibold(15.0)));
                });
                let cond: Vec<String> = r.conditions.iter().map(|c| format!("{} {} \"{}\"", c.field.label(), c.op.label(), c.value)).collect();
                let acts: Vec<String> = r.actions.iter().map(|a| a.label(&self.store)).collect();
                ui.label(RichText::new(format!("If {} {}  →  {}", if r.match_all { "all of:" } else { "any of:" }, cond.join("; "), acts.join(", "))).color(p.muted).font(regular(12.5)));
                row_buttons(ui, |ui| {
                    if widgets::ghost_button(ui, "Edit").clicked() {
                        self.pages.rule = Some(r.clone());
                    }
                    if widgets::ghost_button(ui, "Up").clicked() {
                        crate::rules::move_rule(&self.store, r.id, -1);
                    }
                    if widgets::ghost_button(ui, "Down").clicked() {
                        crate::rules::move_rule(&self.store, r.id, 1);
                    }
                    if let crate::store::View::Folder(f) = self.view {
                        let name = self.folder(f).map(|f| f.name()).unwrap_or_default();
                        if widgets::ghost_button(ui, &format!("Run on {name} now")).clicked() {
                            let n = crate::rules::run_on_folder(&self.store, r, f);
                            self.toast(plural(n, "message matched", "messages matched"));
                            self.after_change(false);
                        }
                    }
                    if widgets::ghost_button(ui, "Delete").clicked() {
                        crate::rules::delete_rule(&self.store, r.id);
                    }
                });
            });
            ui.add_space(6.0);
        }
        if widgets::primary_button(ui, &Icon::ADD.with("New rule"), true).clicked() {
            self.pages.rule = Some(Rule { conditions: vec![Condition { field: Field::From, op: Op::Contains, value: String::new() }], ..Default::default() });
        }
        ui.add_space(16.0);
        widgets::section(ui, "Junk filter");
        ui.label(RichText::new(
            "Messages your server puts in Junk stay there. MailForge also learns from you: mark messages as junk or not junk, \
             and after a few of each it starts moving likely junk by itself. Mail from your contacts is never treated as junk.",
        )
        .color(p.muted));
    }

    fn rule_editor(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        let accounts = self.accounts.clone();
        let folders: Vec<(i64, String)> = self.folders.values().flatten().filter(|f| !f.noselect).map(|f| (f.id, format!("{} · {}", self.account(f.account_id).map(|a| a.name.as_str()).unwrap_or(""), f.path))).collect();
        let tags = self.store.tags();
        let Some(r) = self.pages.rule.as_mut() else { return };
        let mut save = false;
        let mut cancel = false;
        widgets::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Name");
                ui.add(egui::TextEdit::singleline(&mut r.name).desired_width(320.0));
            });
            ui.horizontal(|ui| {
                ui.label("For");
                let cur = r.account.and_then(|id| accounts.iter().find(|a| a.id == id)).map(|a| a.name.clone()).unwrap_or_else(|| "every account".into());
                egui::ComboBox::from_id_salt("rule-acct").selected_text(cur).show_ui(ui, |ui| {
                    ui.selectable_value(&mut r.account, None, "every account");
                    for a in &accounts {
                        ui.selectable_value(&mut r.account, Some(a.id), &a.name);
                    }
                });
            });
            ui.horizontal(|ui| {
                ui.label("When a new message matches");
                ui.selectable_value(&mut r.match_all, true, "all");
                ui.selectable_value(&mut r.match_all, false, "any");
                ui.label("of these:");
            });
            let mut remove = None;
            for (i, c) in r.conditions.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt(("f", i)).selected_text(c.field.label()).width(140.0).show_ui(ui, |ui| {
                        for f in Field::ALL {
                            ui.selectable_value(&mut c.field, f, f.label());
                        }
                    });
                    if !matches!(c.field, Field::HasAttachment | Field::SizeOverKb) {
                        egui::ComboBox::from_id_salt(("o", i)).selected_text(c.op.label()).width(140.0).show_ui(ui, |ui| {
                            for o in Op::ALL {
                                ui.selectable_value(&mut c.op, o, o.label());
                            }
                        });
                    }
                    if c.field != Field::HasAttachment {
                        let hint = match c.field {
                            Field::Header => "X-Header: value",
                            Field::SizeOverKb => "1024",
                            _ => "text",
                        };
                        ui.add(egui::TextEdit::singleline(&mut c.value).desired_width(220.0).hint_text(hint));
                    }
                    if ui.small_button("✕").clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                r.conditions.remove(i);
            }
            if ui.link("+ condition").clicked() {
                r.conditions.push(Condition { field: Field::Subject, op: Op::Contains, value: String::new() });
            }
            ui.add_space(6.0);
            ui.label("Then:");
            let mut remove = None;
            for (i, a) in r.actions.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    match a {
                        Action::MoveTo(f) => {
                            ui.label("Move to");
                            let cur = folders.iter().find(|x| x.0 == *f).map(|x| x.1.clone()).unwrap_or_else(|| "(choose)".into());
                            egui::ComboBox::from_id_salt(("mv", i)).selected_text(cur).width(300.0).show_ui(ui, |ui| {
                                for (id, name) in &folders {
                                    ui.selectable_value(f, *id, name);
                                }
                            });
                        }
                        Action::Tag(t) => {
                            ui.label("Tag");
                            let cur = tags.iter().find(|x| &x.0 == t).map(|x| x.1.clone()).unwrap_or_else(|| "(choose)".into());
                            egui::ComboBox::from_id_salt(("tg", i)).selected_text(cur).show_ui(ui, |ui| {
                                for (kw, label, _) in &tags {
                                    ui.selectable_value(t, kw.clone(), label);
                                }
                            });
                        }
                        Action::MarkRead => {
                            ui.label("Mark as read");
                        }
                        Action::Star => {
                            ui.label("Star");
                        }
                        Action::Delete => {
                            ui.label("Delete");
                        }
                        Action::Junk => {
                            ui.label("Mark as junk");
                        }
                        Action::Archive => {
                            ui.label("Archive");
                        }
                    }
                    if ui.small_button("✕").clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                r.actions.remove(i);
            }
            ui.menu_button("+ action", |ui| {
                for (label, a) in [
                    ("Move to a folder", Action::MoveTo(folders.first().map(|f| f.0).unwrap_or(0))),
                    ("Mark as read", Action::MarkRead),
                    ("Star", Action::Star),
                    ("Tag", Action::Tag(tags.first().map(|t| t.0.clone()).unwrap_or_default())),
                    ("Archive", Action::Archive),
                    ("Mark as junk", Action::Junk),
                    ("Delete", Action::Delete),
                ] {
                    if ui.button(label).clicked() {
                        r.actions.push(a);
                        ui.close_menu();
                    }
                }
            });
            widgets::checkbox(ui, &mut r.stop, "Do not run later rules on matching messages");
            ui.add_space(6.0);
            row_buttons(ui, |ui| {
                if widgets::primary_button(ui, "Save rule", true).clicked() {
                    save = true;
                }
                if widgets::ghost_button(ui, "Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        let _ = p;
        if save {
            if let Some(mut r) = self.pages.rule.take() {
                match crate::rules::save_rule(&self.store, &mut r) {
                    Ok(()) => self.toast("Rule saved"),
                    Err(e) => {
                        self.error(e);
                        self.pages.rule = Some(r);
                    }
                }
            }
        }
        if cancel {
            self.pages.rule = None;
        }
    }

    fn tab_security(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        ui.label(RichText::new("Security").font(semibold(22.0)));
        ui.add_space(8.0);
        widgets::section(ui, "OpenPGP keys");
        ui.label(RichText::new("Sign and encrypt mail with OpenPGP. Your secret keys are stored encrypted for your Windows account.").color(p.muted));
        let keys = crate::keyring::list(&self.store);
        for k in &keys {
            Frame::new().fill(p.hover).corner_radius(8).inner_margin(Margin::same(10)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(if k.has_secret { Icon::KEY.glyph() } else { Icon::CONTACT.glyph() });
                    ui.label(RichText::new(k.info.user_ids.first().cloned().unwrap_or_default()).font(semibold(14.0)));
                    if k.has_secret {
                        widgets::badge(ui, "your key", p.accent);
                    }
                });
                let fp: String = k.info.fingerprint.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).to_string()).collect::<Vec<_>>().join(" ");
                ui.label(RichText::new(fp).monospace().color(p.muted).font(regular(12.0)));
                if let Some(e) = k.info.expires {
                    ui.label(RichText::new(format!("Expires {}", crate::util::short_date(e, crate::util::now(), crate::sys::utc_offset_at(e)))).color(p.faint).font(regular(12.0)));
                }
                row_buttons(ui, |ui| {
                    if widgets::ghost_button(ui, "Copy public key").clicked() {
                        ui.ctx().copy_text(k.public.clone());
                        self.toast("Public key copied");
                    }
                    if widgets::ghost_button(ui, "Save public key…").clicked() {
                        if let Some(path) = rfd::FileDialog::new().set_file_name(format!("{}.asc", k.info.key_id)).save_file() {
                            let _ = crate::sys::write_atomic(&path, k.public.as_bytes());
                        }
                    }
                    if k.has_secret && widgets::ghost_button(ui, "Back up secret key…").on_hover_text("Still protected by its passphrase, if it has one").clicked() {
                        if let (Some(s), Some(path)) = (crate::keyring::secret(&self.store, &k.info.fingerprint), rfd::FileDialog::new().set_file_name(format!("{}-secret.asc", k.info.key_id)).save_file()) {
                            let _ = crate::sys::write_atomic(&path, s.as_bytes());
                        }
                    }
                    if widgets::ghost_button(ui, "Delete").clicked() {
                        crate::keyring::delete(&self.store, &k.info.fingerprint);
                    }
                });
            });
            ui.add_space(4.0);
        }
        ui.add_space(6.0);
        ui.label(RichText::new("Create a key for one of your addresses").font(semibold(14.0)));
        if self.pages.key_email.is_empty() {
            if let Some(i) = self.accounts.first().and_then(|a| a.primary().cloned()) {
                self.pages.key_name = i.name;
                self.pages.key_email = i.email;
            }
        }
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.pages.key_name).hint_text("Name").desired_width(160.0));
            ui.add(egui::TextEdit::singleline(&mut self.pages.key_email).hint_text("Email").desired_width(200.0));
            ui.add(egui::TextEdit::singleline(&mut self.pages.key_pass).hint_text("Passphrase (recommended)").password(true).desired_width(180.0));
        });
        row_buttons(ui, |ui| {
            if widgets::ghost_button(ui, "Create key").clicked() {
                match crate::keyring::generate(&self.store, &self.pages.key_name, &self.pages.key_email, Some(&self.pages.key_pass)) {
                    Ok(_) => {
                        self.pages.key_pass.clear();
                        self.toast("Key created");
                    }
                    Err(e) => self.error(e),
                }
            }
            if widgets::ghost_button(ui, "Import keys from a file…").clicked() {
                if let Some(path) = rfd::FileDialog::new().add_filter("OpenPGP key", &["asc", "gpg", "pgp", "key"]).pick_file() {
                    match std::fs::read(&path).map_err(|e| e.to_string()).and_then(|d| crate::keyring::import(&self.store, &d)) {
                        Ok(n) => self.toast(plural(n, "key imported", "keys imported")),
                        Err(e) => self.error(e),
                    }
                }
            }
            if widgets::ghost_button(ui, "Paste a key").clicked() {
                if let Some(text) = crate::sys::clipboard_text() {
                    match crate::keyring::import(&self.store, text.as_bytes()) {
                        Ok(n) => self.toast(plural(n, "key imported", "keys imported")),
                        Err(e) => self.error(e),
                    }
                }
            }
        });
        ui.add_space(12.0);
        widgets::section(ui, "Lock MailForge");
        ui.label(RichText::new("Ask for a password when MailForge starts and after it has not been used for a while.").color(p.muted));
        if self.settings.lock_hash.is_empty() {
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.pages.lock_pw).password(true).hint_text("New password").desired_width(180.0));
                ui.add(egui::TextEdit::singleline(&mut self.pages.lock_pw2).password(true).hint_text("Again").desired_width(180.0));
                if widgets::ghost_button(ui, "Turn on").clicked() {
                    if self.pages.lock_pw.chars().count() < 4 {
                        self.error("Use at least 4 characters.");
                    } else if self.pages.lock_pw != self.pages.lock_pw2 {
                        self.error("The two passwords are different.");
                    } else {
                        match crate::applock::hash_password(&self.pages.lock_pw) {
                            Ok(h) => {
                                self.settings.lock_hash = h;
                                if self.settings.lock_minutes == 0 {
                                    self.settings.lock_minutes = 15;
                                }
                                self.toast("MailForge will ask for this password");
                            }
                            Err(e) => self.error(e),
                        }
                    }
                    self.pages.lock_pw.clear();
                    self.pages.lock_pw2.clear();
                }
            });
            ui.label(RichText::new("If you forget it, MailForge cannot be opened; you would have to delete its data folder and add your accounts again.").color(p.faint).font(regular(12.5)));
        } else {
            ui.horizontal(|ui| {
                ui.label("Lock after");
                ui.add(egui::DragValue::new(&mut self.settings.lock_minutes).range(0..=600).suffix(" minutes idle"));
                ui.label(RichText::new("(0 = only at start)").color(p.faint));
            });
            row_buttons(ui, |ui| {
                if widgets::ghost_button(ui, "Lock now").clicked() {
                    self.locked = true;
                }
                if widgets::ghost_button(ui, "Turn off the lock").clicked() {
                    self.settings.lock_hash.clear();
                }
            });
        }
        ui.add_space(12.0);
        widgets::section(ui, "Sender checks");
        ui.label(RichText::new(
            "MailForge reads the results of the sender checks (DKIM, SPF, DMARC) your mail server records. \
             A green badge means the sender's domain confirmed the message; a red one means it says the message is not from it.",
        )
        .color(p.muted));
    }

    fn tab_data(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        ui.label(RichText::new("Import and backup").font(semibold(22.0)));
        ui.add_space(8.0);
        self.job_status(ui);
        widgets::section(ui, "Import old mail");
        ui.label(RichText::new("Imported mail goes to \"Local folders\", on this computer only.").color(p.muted));
        row_buttons(ui, |ui| {
            if widgets::ghost_button(ui, "Mailbox file (.mbox)…").clicked() {
                if let Some(files) = rfd::FileDialog::new().add_filter("Mailbox", &["mbox", "mbx", ""]).pick_files() {
                    start_job(self, "Importing…", move |s| {
                        let mut total = 0;
                        for f in files {
                            let name = f.file_stem().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                            let mut imp = crate::local::Importer::new(s, &name)?;
                            crate::import::read_mbox(&f, Vec::new(), &mut |m| imp.add(m))?;
                            total += imp.count;
                        }
                        Ok(plural(total, "message imported", "messages imported"))
                    });
                }
            }
            if widgets::ghost_button(ui, "Folder of .eml files…").clicked() {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    start_job(self, "Importing…", move |s| {
                        let name = dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                        let mut imp = crate::local::Importer::new(s, &name)?;
                        let (_, unread) = crate::import::read_eml_folder(&dir, &mut |m| imp.add(m))?;
                        let mut text = plural(imp.count, "message imported", "messages imported");
                        if unread > 0 {
                            text.push_str(&format!(", {} skipped", plural(unread, "empty or unreadable file", "empty or unreadable files")));
                        }
                        Ok(text)
                    });
                }
            }
            if widgets::ghost_button(ui, "Maildir folder…").clicked() {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    start_job(self, "Importing…", move |s| {
                        let name = dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                        let mut imp = crate::local::Importer::new(s, &name)?;
                        crate::import::read_maildir(&dir, Vec::new(), &mut |m| imp.add(m))?;
                        Ok(plural(imp.count, "message imported", "messages imported"))
                    });
                }
            }
            if widgets::ghost_button(ui, "Profile folder of another mail program…").on_hover_text("A folder with mbox files and .msf indexes").clicked() {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    start_job(self, "Importing…", move |s| {
                        let mut imp = crate::local::Importer::new(s, "Imported profile")?;
                        let failed = imp.add_profile(&dir)?;
                        let mut text = plural(imp.count, "message imported", "messages imported");
                        if !failed.is_empty() {
                            text.push_str(&format!(". Not read: {}", failed.join("; ")));
                        }
                        Ok(text)
                    });
                }
            }
        });
        ui.add_space(10.0);
        widgets::section(ui, "Export");
        if let crate::store::View::Folder(f) = self.view {
            let name = self.folder(f).map(|f| f.name()).unwrap_or_default();
            if widgets::ghost_button(ui, &format!("Save \"{name}\" as an mbox file…")).clicked() {
                if let Some(path) = rfd::FileDialog::new().set_file_name(format!("{}.mbox", crate::util::safe_file_name(&name))).save_file() {
                    start_job(self, "Saving the folder…", move |s| {
                        let (n, missing) = crate::local::export_mbox(s, f, &path)?;
                        let mut text = plural(n, "message saved", "messages saved");
                        if missing > 0 {
                            text.push_str(&format!(". {} not downloaded yet and left out", plural(missing, "message is", "messages are")));
                        }
                        Ok(text)
                    });
                }
            }
        } else {
            ui.label(RichText::new("Open a folder first to save it as an mbox file. Single messages: right-click → Save as .eml.").color(p.faint));
        }
        ui.add_space(10.0);
        widgets::section(ui, "Backup");
        ui.label(RichText::new("A backup holds your settings, accounts, contacts, keys and downloaded mail in one zip file. Passwords are not included: Windows protects them for this computer only.").color(p.muted));
        row_buttons(ui, |ui| {
            if widgets::ghost_button(ui, "Create a backup…").clicked() {
                let now = crate::util::now();
                let c = crate::util::civil(now, crate::sys::utc_offset_at(now));
                let name = format!("MailForge backup {}-{:02}-{:02}.zip", c.year, c.month, c.day);
                if let Some(dest) = rfd::FileDialog::new().set_file_name(name).save_file() {
                    let snap = self.store.dir.join("backup-snapshot.db");
                    let _ = std::fs::remove_file(&snap);
                    match self.store.snapshot(&snap) {
                        Ok(()) => start_job(self, "Creating the backup…", move |s| {
                            let dir = s.dir.clone();
                            let r = crate::backup::create_backup(&dir, &dest, env!("CARGO_PKG_VERSION"), &["mail.db", "mail.db-wal", "mail.db-shm", "webview", "logs"], &mut |_, _| {});
                            let _ = std::fs::remove_file(dir.join("backup-snapshot.db"));
                            r.map(|i| format!("Backup saved ({} files)", i.files))
                        }),
                        Err(e) => self.error(e),
                    }
                }
            }
            if widgets::ghost_button(ui, "Restore a backup…").clicked() {
                if let Some(zip) = rfd::FileDialog::new().add_filter("Backup", &["zip"]).pick_file() {
                    if self.demo {
                        self.toast("Not available in the demo.");
                    } else {
                        match crate::backup::stage_restore(&zip, &self.store.dir) {
                            Ok(i) => self.modal = Some(Modal::Info { title: "Restart to finish".into(), text: format!("The backup from {} will be restored the next time MailForge starts. Your current data is kept in a \"before-restore\" folder.", crate::util::long_date(i.created, crate::sys::utc_offset_at(i.created))) }),
                            Err(e) => self.error(e),
                        }
                    }
                }
            }
        });
        ui.add_space(10.0);
        widgets::section(ui, "Storage");
        ui.label(RichText::new(format!("Data folder: {}", self.store.dir.display())).color(p.muted));
        row_buttons(ui, |ui| {
            if widgets::ghost_button(ui, "Open the data folder").clicked() {
                let _ = crate::sys::open_file(&self.store.dir);
            }
            if widgets::ghost_button(ui, "Free up space").on_hover_text("Removes stored message files nothing refers to any more").clicked() {
                let n = self.store.collect_garbage();
                self.toast(plural(n, "unused file removed", "unused files removed"));
            }
        });
    }

    // ================================================================ contacts

    pub(crate) fn contacts_page(&mut self, ctx: &egui::Context) {
        let p = pal_ctx(ctx);
        let all = crate::contacts::list(&self.store);
        egui::SidePanel::left("contacts-list").default_width(360.0).frame(Frame::new().fill(p.rail).inner_margin(Margin::symmetric(10, 12))).show(ctx, |ui| {
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new(Icon::BACK.with("Mail")).frame(false)).clicked() {
                    self.page = Page::Mail;
                }
                ui.label(RichText::new("Contacts").font(semibold(18.0)));
            });
            ui.add_space(6.0);
            ui.add(egui::TextEdit::singleline(&mut self.pages.contact_query).hint_text("Find a contact").desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            row_buttons(ui, |ui| {
                if widgets::ghost_button(ui, &Icon::ADD.with("New")).clicked() {
                    self.pages.contact = Some((0, Contact::default(), String::new(), String::new()));
                }
                ui.menu_button("Import / export", |ui| {
                    if ui.button("Import vCard (.vcf)…").clicked() {
                        self.import_contacts(false);
                        ui.close_menu();
                    }
                    if ui.button("Import CSV…").clicked() {
                        self.import_contacts(true);
                        ui.close_menu();
                    }
                    if ui.button("Export as vCard…").clicked() {
                        self.export_contacts(false);
                        ui.close_menu();
                    }
                    if ui.button("Export as CSV…").clicked() {
                        self.export_contacts(true);
                        ui.close_menu();
                    }
                    if ui.button("Address book on a server (CardDAV)…").clicked() {
                        let c = crate::contacts::carddav_config(&self.store).unwrap_or_default();
                        self.pages.carddav = Some((c.url, c.username, String::new()));
                        ui.close_menu();
                    }
                });
            });
            self.job_status(ui);
            ui.separator();
            let q = self.pages.contact_query.to_lowercase();
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                for e in all.iter().filter(|e| q.is_empty() || e.contact.display_name().to_lowercase().contains(&q) || e.contact.emails.iter().any(|m| m.to_lowercase().contains(&q))) {
                    let active = self.pages.contact.as_ref().is_some_and(|c| c.0 == e.id);
                    let (rect, r) = ui.allocate_exact_size(vec2(ui.available_width(), 48.0), egui::Sense::click());
                    if active || r.hovered() {
                        ui.painter().rect_filled(rect, 8.0, if active { p.selected } else { p.hover });
                    }
                    let name = e.contact.display_name();
                    let top = egui::Rect::from_min_max(rect.min + vec2(12.0, 4.0), egui::pos2(rect.right() - 8.0, rect.center().y + 1.0));
                    let bottom = egui::Rect::from_min_max(egui::pos2(rect.left() + 12.0, rect.center().y), rect.max - vec2(8.0, 4.0));
                    if super::bidi::needs_native(&name) {
                        super::bidi::paint(ui, top, &name, 14.0, true, p.text, false);
                    } else {
                        widgets::text_in(ui, top, &name, semibold(14.0), p.text);
                    }
                    widgets::text_in(ui, bottom, &e.contact.emails.first().cloned().unwrap_or_default(), regular(12.5), p.muted);
                    if r.clicked() {
                        self.pages.contact = Some((e.id, e.contact.clone(), e.contact.emails.join(", "), e.contact.phones.join(", ")));
                    }
                }
                if all.is_empty() {
                    ui.label(RichText::new("No contacts yet. People you write to are suggested automatically; add them here to keep them.").color(p.faint));
                }
            });
        });
        egui::CentralPanel::default().frame(Frame::new().fill(p.bg).inner_margin(Margin::symmetric(28, 18))).show(ctx, |ui| {
            if let Some((url, user, pass)) = self.pages.carddav.as_mut() {
                ui.label(RichText::new("Address book on a server (CardDAV)").font(semibold(20.0)));
                ui.label(RichText::new("Contacts are copied from the server; changes on the server win.").color(p.muted));
                egui::Grid::new("dav").num_columns(2).spacing(vec2(10.0, 6.0)).show(ui, |ui| {
                    ui.label("Address book URL");
                    ui.add(egui::TextEdit::singleline(url).desired_width(380.0).hint_text("https://dav.example.com/addressbooks/me/contacts/"));
                    ui.end_row();
                    ui.label("User name");
                    ui.add(egui::TextEdit::singleline(user).desired_width(380.0));
                    ui.end_row();
                    ui.label("Password");
                    ui.add(egui::TextEdit::singleline(pass).password(true).desired_width(380.0).hint_text("(unchanged if empty)"));
                    ui.end_row();
                });
                let (u, n, pw) = (url.clone(), user.clone(), pass.clone());
                row_buttons(ui, |ui| {
                    if widgets::primary_button(ui, "Save and sync", !u.trim().is_empty()).clicked() {
                        let cfg = crate::contacts::CardDavConfig { url: u.trim().to_string(), username: n.trim().to_string() };
                        match crate::contacts::set_carddav_config(&self.store, Some(&cfg), &pw) {
                            Ok(()) => {
                                self.pages.carddav = None;
                                start_job(self, "Syncing the address book…", |s| crate::contacts::sync_carddav(s).map(|(a, b)| format!("{a} contacts copied, {b} removed")));
                            }
                            Err(e) => self.error(e),
                        }
                    }
                    if widgets::ghost_button(ui, "Stop syncing").clicked() {
                        let _ = crate::contacts::set_carddav_config(&self.store, None, "");
                        self.pages.carddav = None;
                    }
                    if widgets::ghost_button(ui, "Cancel").clicked() {
                        self.pages.carddav = None;
                    }
                });
                return;
            }
            let Some((id, c, emails, phones)) = self.pages.contact.as_mut() else {
                ui.add_space(ui.available_height() * 0.3);
                widgets::empty_state(ui, Icon::PEOPLE, p.accent, "Your address book", "Pick a contact on the left, or add a new one.");
                return;
            };
            let id = *id;
            ui.label(RichText::new(if id == 0 { "New contact".to_string() } else { c.display_name() }).font(semibold(22.0)));
            ui.add_space(8.0);
            egui::Grid::new("contact").num_columns(2).spacing(vec2(12.0, 8.0)).show(ui, |ui| {
                ui.label("Name");
                super::bidi::show_edit(ui, &mut c.full_name, 14.0, p.text, |e| e.desired_width(380.0));
                ui.end_row();
                ui.label("Email addresses");
                ui.add(egui::TextEdit::singleline(emails).desired_width(380.0).hint_text("Separated by commas"));
                ui.end_row();
                ui.label("Phone numbers");
                ui.add(egui::TextEdit::singleline(phones).desired_width(380.0));
                ui.end_row();
                ui.label("Organisation");
                ui.add(egui::TextEdit::singleline(&mut c.org).desired_width(380.0));
                ui.end_row();
                ui.label("Job title");
                ui.add(egui::TextEdit::singleline(&mut c.title).desired_width(380.0));
                ui.end_row();
                ui.label("Birthday");
                ui.add(egui::TextEdit::singleline(&mut c.birthday).desired_width(160.0).hint_text("YYYY-MM-DD"));
                ui.end_row();
                ui.label("Notes");
                ui.add(egui::TextEdit::multiline(&mut c.note).desired_rows(4).desired_width(380.0));
                ui.end_row();
            });
            let mut save = false;
            let mut delete = false;
            let mut write = None;
            row_buttons(ui, |ui| {
                if widgets::primary_button(ui, "Save", true).clicked() {
                    save = true;
                }
                if let Some(e) = emails.split(',').map(|s| s.trim()).find(|s| !s.is_empty()) {
                    if widgets::ghost_button(ui, &Icon::EDIT.with("Write")).clicked() {
                        write = Some(crate::account::format_mailbox(&c.full_name, e));
                    }
                }
                if id > 0 && widgets::ghost_button(ui, "Delete").clicked() {
                    delete = true;
                }
            });
            if save {
                c.emails = emails.split([',', ';']).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                c.phones = phones.split([',', ';']).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                let contact = c.clone();
                match crate::contacts::save(&self.store, id, &contact) {
                    Ok(new_id) => {
                        if let Some(x) = self.pages.contact.as_mut() {
                            x.0 = new_id;
                        }
                        self.toast("Contact saved");
                    }
                    Err(e) => self.error(e),
                }
            }
            if delete {
                crate::contacts::delete(&self.store, id);
                self.pages.contact = None;
            }
            if let Some(to) = write {
                self.compose_new();
                if let Some(c) = &mut self.composer {
                    c.draft.to = to;
                }
            }
        });
    }

    fn import_contacts(&mut self, csv: bool) {
        let f = rfd::FileDialog::new();
        let f = if csv { f.add_filter("CSV", &["csv"]) } else { f.add_filter("vCard", &["vcf", "vcard"]) };
        if let Some(path) = f.pick_file() {
            match std::fs::read(&path) {
                Ok(bytes) => {
                    let text = String::from_utf8_lossy(&bytes).to_string();
                    match crate::contacts::import(&self.store, &text, csv) {
                        Ok(n) => self.toast(plural(n, "contact imported", "contacts imported")),
                        Err(e) => self.error(e),
                    }
                }
                Err(e) => self.error(e.to_string()),
            }
        }
    }

    fn export_contacts(&mut self, csv: bool) {
        let name = if csv { "contacts.csv" } else { "contacts.vcf" };
        if let Some(path) = rfd::FileDialog::new().set_file_name(name).save_file() {
            let text = crate::contacts::export(&self.store, csv);
            match crate::sys::write_atomic(&path, text.as_bytes()) {
                Ok(()) => self.toast("Contacts saved"),
                Err(e) => self.error(e.to_string()),
            }
        }
    }

    // ================================================================ modals

    pub(crate) fn modals(&mut self, ctx: &egui::Context) {
        if self.pages.show_drafts {
            self.drafts_window(ctx);
        }
        let Some(modal) = self.modal.take() else { return };
        let mut keep = true;
        let mut next: Option<Modal> = None;
        let p = pal_ctx(ctx);
        // Dim the window behind.
        egui::Area::new(egui::Id::new("modal-dim")).fixed_pos(egui::pos2(0.0, 0.0)).order(egui::Order::Middle).show(ctx, |ui| {
            let r = ctx.screen_rect();
            ui.painter().rect_filled(r, 0.0, egui::Color32::from_black_alpha(110));
            ui.allocate_rect(r, egui::Sense::click());
        });
        let title = match &modal {
            Modal::Link { .. } => "Open this link?",
            Modal::ConfirmDelete(_) => "Delete?",
            Modal::ConfirmPermanentDelete(_) => "Delete for good?",
            Modal::MaybeSent { .. } => "Send again?",
            Modal::Shortcuts => "Keyboard shortcuts",
            Modal::About => "About MailForge",
            Modal::NewFolder { .. } => "New folder",
            Modal::RenameFolder { .. } => "Rename folder",
            Modal::DeleteFolder(_) => "Delete folder?",
            Modal::EmptyFolder(_) => "Empty folder?",
            Modal::Snooze(_) => "Snooze until…",
            Modal::SendAt => "Send later",
            Modal::NewTag { .. } => "New tag",
            Modal::SaveSearch { .. } => "Save search",
            Modal::Info { title, .. } => title.as_str(),
            Modal::Unsubscribe { .. } => "Unsubscribe",
            Modal::Block { .. } => "Block sender",
            Modal::Attachment { .. } => "Open this file?",
            Modal::SendChecks { .. } => "Send anyway?",
            Modal::Outbox => "Outbox",
        }
        .to_string();
        let width = if matches!(modal, Modal::Shortcuts | Modal::Outbox) { 600.0 } else { 440.0 };
        let mut modal = modal;
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, vec2(0.0, 0.0))
            .fixed_size(vec2(width, 0.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                ui.set_width(width);
                match &mut modal {
                    Modal::Link { url, mismatch } => {
                        if let Some(t) = mismatch {
                            ui.label(RichText::new(format!("{}  The link shows \"{}\", but it goes somewhere else:", Icon::WARNING.glyph(), crate::util::ellipsize(t, 60))).color(p.danger));
                        }
                        ui.label(RichText::new(crate::util::ellipsize(url, 400)).monospace());
                        if let Some(site) = crate::html::site_of(url) {
                            ui.label(RichText::new(format!("Site: {site}")).font(semibold(14.0)));
                        }
                        row_buttons(ui, |ui| {
                            if widgets::primary_button(ui, "Open in the browser", true).clicked() {
                                self.open_link(url);
                                keep = false;
                            }
                            if widgets::ghost_button(ui, "Copy link").clicked() {
                                ui.ctx().copy_text(url.clone());
                                keep = false;
                            }
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::ConfirmDelete(ids) => {
                        ui.label(format!("Delete {}?", plural(ids.len(), "message", "messages")));
                        row_buttons(ui, |ui| {
                            if widgets::danger_button(ui, "Delete", true).clicked() || ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                let ids = ids.clone();
                                self.delete_ids(&ids);
                                keep = false;
                            }
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::ConfirmPermanentDelete(ids) => {
                        ui.label(format!("{} will be deleted for good. This cannot be undone.", plural(ids.len(), "message", "messages")));
                        row_buttons(ui, |ui| {
                            if widgets::danger_button(ui, "Delete for good", true).clicked() {
                                let ids = ids.clone();
                                self.delete_permanently(&ids);
                                keep = false;
                            }
                            if widgets::ghost_button(ui, "Cancel").clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                keep = false;
                            }
                        });
                    }
                    Modal::MaybeSent { outbox, subject } => {
                        let subject = if subject.is_empty() { "(no subject)".to_string() } else { subject.clone() };
                        ui.label(format!("\"{subject}\" may already have been sent: the connection to the server ended (or MailForge stopped) just as it was being sent, and it was not found in your Sent folder."));
                        ui.label(RichText::new("If you send it again, the recipients may get it twice.").color(p.muted));
                        row_buttons(ui, |ui| {
                            if widgets::primary_button(ui, "Send again", true).clicked() {
                                crate::sync::retry_send(&self.store, *outbox);
                                if let Some(e) = &self.engine {
                                    e.poke_outbox();
                                }
                                keep = false;
                            }
                            if widgets::ghost_button(ui, "It was sent, don't send").clicked() {
                                crate::sync::confirm_sent(&self.store, *outbox);
                                if let Some(e) = &self.engine {
                                    e.command_all(crate::sync::Command::Flush);
                                }
                                keep = false;
                            }
                            if widgets::ghost_button(ui, "Decide later").on_hover_text("It stays in the Outbox").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::Shortcuts => {
                        shortcuts_table(ui);
                        row_buttons(ui, |ui| {
                            if widgets::primary_button(ui, "Close", true).clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::About => {
                        ui.horizontal(|ui| {
                            if let Some(logo) = &self.logo {
                                ui.add(egui::Image::new(logo).fit_to_exact_size(vec2(56.0, 56.0)));
                            }
                            ui.vertical(|ui| {
                                ui.label(RichText::new(format!("MailForge {}", env!("CARGO_PKG_VERSION"))).font(semibold(18.0)));
                                ui.label(RichText::new("A private, fast email program for Windows.").color(p.muted));
                                ui.label(RichText::new("By Zheer Khalid · MIT license").color(p.faint));
                            });
                        });
                        row_buttons(ui, |ui| {
                            if widgets::ghost_button(ui, "zheer.dev").clicked() {
                                let _ = crate::sys::open_url("https://zheer.dev");
                            }
                            if widgets::ghost_button(ui, "Source code").clicked() {
                                let _ = crate::sys::open_url("https://github.com/zheerkhalid/mailforge");
                            }
                            if widgets::primary_button(ui, "Close", true).clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::NewFolder { account, parent, name } => {
                        let enter = widgets::dialog_field(ui, egui::TextEdit::singleline(name).hint_text("Folder name").desired_width(f32::INFINITY));
                        row_buttons(ui, |ui| {
                            if (widgets::primary_button(ui, "Create", !name.trim().is_empty()).clicked() || enter) && !name.trim().is_empty() {
                                match crate::actions::create_folder(&self.store, *account, *parent, name.trim()) {
                                    Ok(_) => keep = false,
                                    Err(e) => self.error(e),
                                }
                                self.after_change(false);
                            }
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::RenameFolder { id, name } => {
                        let enter = widgets::dialog_field(ui, egui::TextEdit::singleline(name).desired_width(f32::INFINITY));
                        row_buttons(ui, |ui| {
                            if (widgets::primary_button(ui, "Rename", !name.trim().is_empty()).clicked() || enter) && !name.trim().is_empty() {
                                match crate::actions::rename_folder(&self.store, *id, name.trim()) {
                                    Ok(()) => keep = false,
                                    Err(e) => self.error(e),
                                }
                                self.after_change(false);
                            }
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::DeleteFolder(id) => {
                        let name = self.folder(*id).map(|f| f.name()).unwrap_or_default();
                        ui.label(format!("Delete the folder \"{name}\" and all messages in it, also on the server?"));
                        row_buttons(ui, |ui| {
                            if widgets::danger_button(ui, "Delete folder", true).clicked() {
                                if let Err(e) = crate::actions::delete_folder(&self.store, *id) {
                                    self.error(e);
                                }
                                if self.view == crate::store::View::Folder(*id) {
                                    self.set_view(crate::store::View::Unified(Role::Inbox));
                                }
                                self.after_change(false);
                                keep = false;
                            }
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::EmptyFolder(id) => {
                        let name = self.folder(*id).map(|f| f.name()).unwrap_or_default();
                        ui.label(format!("Delete every message in \"{name}\" for good? This cannot be undone."));
                        row_buttons(ui, |ui| {
                            if widgets::danger_button(ui, "Empty", true).clicked() {
                                match crate::actions::empty_folder(&self.store, *id) {
                                    Ok(n) => self.toast(plural(n, "message deleted", "messages deleted")),
                                    Err(e) => self.error(e),
                                }
                                self.reader.clear();
                                self.after_change(false);
                                keep = false;
                            }
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::Snooze(ids) => {
                        ui.label(RichText::new("The message leaves the list and comes back to the top at the chosen time.").color(p.muted));
                        let off = crate::sys::local_utc_offset();
                        let now = crate::util::now();
                        let today = (now + off) - (now + off).rem_euclid(86400);
                        let at = |wall: i64| crate::sys::local_to_utc(today + wall);
                        let wd = crate::util::civil(now, off).weekday;
                        let to_sat = crate::util::days_until(wd, super::composer::SATURDAY);
                        let to_mon = crate::util::days_until(wd, super::composer::MONDAY);
                        for (label, t) in [
                            ("In 3 hours", now + 3 * 3600),
                            ("This evening (18:00)", at(18 * 3600)),
                            ("Tomorrow morning (08:00)", at(86400 + 8 * 3600)),
                            ("This weekend (Saturday 09:00)", at(to_sat * 86400 + 9 * 3600)),
                            ("Next week (Monday 08:00)", at(to_mon * 86400 + 8 * 3600)),
                        ] {
                            if t > now + 60 && ui.add_sized(vec2(ui.available_width(), 30.0), egui::Button::new(format!("{label}   ·   {}", crate::util::short_date(t, now, crate::sys::utc_offset_at(t))))).clicked() {
                                let ids = ids.clone();
                                self.do_snooze(&ids, t);
                                keep = false;
                            }
                        }
                        if let Some(t) = self.when_field(ui, "Snooze") {
                            let ids = ids.clone();
                            self.do_snooze(&ids, t);
                            keep = false;
                        }
                        row_buttons(ui, |ui| {
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::SendAt => {
                        ui.label(RichText::new("The message waits in the Outbox until then. MailForge must be running at that time.").color(p.muted));
                        if let Some(t) = self.when_field(ui, "Choose") {
                            if let Some(c) = &mut self.composer {
                                c.send_at = Some(t);
                            }
                            keep = false;
                        }
                        row_buttons(ui, |ui| {
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::NewTag { ids, name } => {
                        let enter = widgets::dialog_field(ui, egui::TextEdit::singleline(name).hint_text("Tag name, e.g. Waiting").desired_width(f32::INFINITY));
                        row_buttons(ui, |ui| {
                            if (widgets::primary_button(ui, "Create", !name.trim().is_empty()).clicked() || enter) && !name.trim().is_empty() {
                                let kw = crate::actions::keyword_for_tag(name);
                                let n = self.store.tags().len();
                                let colors = [0x14b8a6u32, 0x3b82f6, 0xf59e0b, 0xec4899, 0x8b5cf6, 0x22c55e, 0xef4444];
                                match self.store.save_tag(&kw, name.trim(), colors[n % colors.len()]) {
                                    Ok(()) => {
                                        if !ids.is_empty() {
                                            if let Err(e) = crate::actions::set_tag(&self.store, ids, &kw, true) {
                                                self.error(e);
                                            }
                                            self.after_change(false);
                                        }
                                        keep = false;
                                    }
                                    Err(e) => self.error(e),
                                }
                            }
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::SaveSearch { name, query } => {
                        ui.label(RichText::new(format!("Search: {query}")).color(p.muted));
                        let enter = widgets::dialog_field(ui, egui::TextEdit::singleline(name).hint_text("Name").desired_width(f32::INFINITY));
                        row_buttons(ui, |ui| {
                            if (widgets::primary_button(ui, "Save", !name.trim().is_empty()).clicked() || enter) && !name.trim().is_empty() {
                                match self.store.save_search(name.trim(), query) {
                                    Ok(_) => keep = false,
                                    Err(e) => self.error(e),
                                }
                            }
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::Info { text, .. } => {
                        ui.label(text.as_str());
                        row_buttons(ui, |ui| {
                            if widgets::primary_button(ui, "OK", true).clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::Unsubscribe { id, sender, https, mailto, one_click } => {
                        ui.label(format!("Stop getting mail from this list ({sender})?"));
                        let how = if *one_click && https.is_some() {
                            "MailForge asks the list to remove you. Nothing opens in your browser."
                        } else if mailto.is_some() {
                            "MailForge sends a short unsubscribe message to the list for you."
                        } else {
                            "The list's unsubscribe page opens in your browser."
                        };
                        ui.label(RichText::new(how).color(p.muted));
                        let mut also_block = false;
                        row_buttons(ui, |ui| {
                            if widgets::primary_button(ui, "Unsubscribe", true).clicked() {
                                let r = self.unsubscribe(*id, https.clone(), mailto.clone(), *one_click);
                                match r {
                                    Ok(t) => self.toast(t),
                                    Err(e) => self.error(e),
                                }
                                keep = false;
                            }
                            if widgets::ghost_button(ui, "Block the sender instead").clicked() {
                                also_block = true;
                            }
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                keep = false;
                            }
                        });
                        if also_block {
                            next = Some(Modal::Block { email: sender.clone() });
                        }
                    }
                    Modal::Block { email } => {
                        ui.label(format!("Mail from {email} will go straight to Trash."));
                        row_buttons(ui, |ui| {
                            if widgets::danger_button(ui, "Block and move existing mail", true).clicked() {
                                match crate::actions::block_sender(&self.store, email, true) {
                                    Ok(n) => self.toast(format!("Blocked. {} moved to Trash.", plural(n, "message", "messages"))),
                                    Err(e) => self.error(e),
                                }
                                self.after_change(true);
                                keep = false;
                            }
                            if widgets::ghost_button(ui, "Only new mail").clicked() {
                                let _ = crate::actions::block_sender(&self.store, email, false);
                                self.toast("Blocked");
                                keep = false;
                            }
                            if widgets::ghost_button(ui, "Cancel").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::Attachment { name, path, risky } => {
                        ui.label(RichText::new(format!("{}  {name}", Icon::WARNING.glyph())).font(semibold(15.0)).color(p.warn));
                        ui.label(risky.as_str());
                        ui.label(RichText::new("Open it only if you expected this file from someone you trust.").color(p.muted));
                        row_buttons(ui, |ui| {
                            if widgets::danger_button(ui, "Open anyway", true).clicked() {
                                if let Err(e) = crate::sys::open_file(path) {
                                    self.error(e);
                                }
                                keep = false;
                            }
                            if widgets::ghost_button(ui, "Show in folder").clicked() {
                                let _ = crate::sys::reveal_in_explorer(path);
                                keep = false;
                            }
                            if widgets::primary_button(ui, "Don't open", true).clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::SendChecks { reasons } => {
                        for r in reasons.iter() {
                            ui.label(format!("•  {r}"));
                        }
                        row_buttons(ui, |ui| {
                            if widgets::primary_button(ui, "Send anyway", true).clicked() {
                                keep = false;
                                next = Some(Modal::Info { title: String::new(), text: String::new() });
                            }
                            if widgets::ghost_button(ui, "Go back").clicked() {
                                keep = false;
                            }
                        });
                    }
                    Modal::Outbox => {
                        let items = crate::sync::outbox(&self.store);
                        if items.is_empty() {
                            ui.label(RichText::new("Nothing is waiting to be sent.").color(p.muted));
                        }
                        for o in items {
                            Frame::new().fill(p.hover).corner_radius(8).inner_margin(Margin::same(8)).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(RichText::new(if o.subject.is_empty() { "(no subject)" } else { &o.subject }).font(semibold(14.0)));
                                ui.label(RichText::new(format!("To {}", o.recipients.join(", "))).color(p.muted));
                                if o.status == "failed" {
                                    ui.label(RichText::new(format!("Not sent: {}", o.error)).color(p.danger));
                                } else if o.status == "ask" {
                                    ui.label(RichText::new("May already have been sent (not found in Sent). Send it again?").color(p.warn));
                                } else if o.status == "unsure" {
                                    ui.label(RichText::new("May already have been sent: checking your Sent folder…").color(p.warn));
                                } else if o.status == "sending" || o.status == "data" {
                                    ui.label(RichText::new("Sending…").color(p.faint));
                                } else {
                                    ui.label(RichText::new(format!("Sends {}", crate::util::long_date(o.send_at, crate::sys::utc_offset_at(o.send_at)))).color(p.faint));
                                    if !o.error.is_empty() {
                                        ui.label(RichText::new(format!("The last try failed: {}", o.error)).color(p.warn));
                                    }
                                }
                                row_buttons(ui, |ui| {
                                    if o.status == "ask" && widgets::ghost_button(ui, "It was sent").clicked() {
                                        crate::sync::confirm_sent(&self.store, o.id);
                                    }
                                    if matches!(o.status.as_str(), "failed" | "ask") && widgets::ghost_button(ui, if o.status == "ask" { "Send again" } else { "Try again" }).clicked() {
                                        crate::sync::retry_send(&self.store, o.id);
                                        if let Some(e) = &self.engine {
                                            e.poke_outbox();
                                        }
                                    }
                                    // Redirects and answers to invitations have no draft to go back to.
                                    let editable = o.draft_id > 0;
                                    if widgets::ghost_button(ui, if editable { "Cancel and edit" } else { "Do not send" }).clicked() {
                                        match crate::sync::cancel_send(&self.store, o.id) {
                                            Some(d) => match crate::sync::load_draft(&self.store, d) {
                                                Some(draft) => {
                                                    let c = super::composer::Composer::from_draft(self, draft, d);
                                                    self.open_composer(c);
                                                    keep = false;
                                                }
                                                None => self.toast("Sending cancelled."),
                                            },
                                            None => self.error("Too late: the message is being sent or was sent already."),
                                        }
                                    }
                                });
                            });
                        }
                        row_buttons(ui, |ui| {
                            if widgets::primary_button(ui, "Close", true).clicked() {
                                keep = false;
                            }
                        });
                    }
                }
            });
        if matches!(next, Some(Modal::Info { ref title, .. }) if title.is_empty()) {
            // "Send anyway" from the send checks.
            self.modal = None;
            self.send_checks_confirmed();
            return;
        }
        if let Some(n) = next {
            self.modal = Some(n);
        } else if keep && self.modal.is_none() {
            self.modal = Some(modal);
        }
    }

    /// A field for a date and time; Some when the user confirmed one that is
    /// still to come.
    fn when_field(&mut self, ui: &mut Ui, button: &str) -> Option<i64> {
        let p = pal(ui);
        let now = crate::util::now();
        if self.pages.when.is_empty() {
            self.pages.when = super::composer::default_when(now);
        }
        ui.add_space(6.0);
        ui.label(RichText::new(if button == "Snooze" { "Or a date and time of your own" } else { "Date and time" }).color(p.muted));
        let mut done = false;
        ui.horizontal(|ui| {
            let r = ui.add(egui::TextEdit::singleline(&mut self.pages.when).desired_width(180.0).hint_text("2026-12-31 08:00"));
            done = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            done |= ui.button(button).clicked();
        });
        let t = super::composer::typed_when(&self.pages.when, now);
        match t {
            Some(t) => ui.label(RichText::new(crate::util::long_date(t, crate::sys::utc_offset_at(t))).color(p.accent)),
            None => ui.label(RichText::new("Write a time still to come, such as 2026-12-31 08:00 or 18:30.").color(p.warn)),
        };
        let t = t.filter(|_| done)?;
        self.pages.when.clear();
        Some(t)
    }

    fn unsubscribe(&mut self, id: i64, https: Option<String>, mailto: Option<String>, one_click: bool) -> Result<String, String> {
        if self.demo {
            return Ok("This is the demo: nothing was sent.".into());
        }
        if one_click {
            if let Some(u) = https {
                if self.pages.job.is_some() {
                    return Err("Wait until the current task is finished.".into());
                }
                // A slow server must not freeze the window.
                start_job(self, "Unsubscribing…", move |_| crate::unsubscribe::one_click(&u).map(|_| "Unsubscribed".into()));
                return Ok("Asking the list to remove you…".into());
            }
        }
        if let Some(m) = mailto {
            let s = self.store.summary(id).ok_or("The message is gone.")?;
            let a = self.account(s.account_id).cloned().ok_or("The account is gone.")?;
            let to: Vec<String> = vec![s.to_text.clone()];
            let identity = a.identity_for(&to);
            let now = crate::util::now();
            let built = crate::unsubscribe::request_message(&a, identity, &m, now)?;
            crate::sync::queue_send(&self.store, a.id, &built, "unsubscribe", now, 0, 0, "")?;
            if let Some(e) = &self.engine {
                e.poke_outbox();
            }
            return Ok("Unsubscribe message sent".into());
        }
        if let Some(u) = https {
            crate::sys::open_url(&u)?;
            return Ok("The unsubscribe page is open in your browser".into());
        }
        Err("This list gives no way to unsubscribe.".into())
    }

    fn drafts_window(&mut self, ctx: &egui::Context) {
        let p = pal_ctx(ctx);
        let drafts = crate::sync::drafts(&self.store);
        let mut open = true;
        let mut edit = None;
        let mut discard = None;
        egui::Window::new("Unsent drafts").open(&mut open).collapsible(false).default_width(520.0).anchor(egui::Align2::CENTER_CENTER, vec2(0.0, 0.0)).show(ctx, |ui| {
            self.overlay = true;
            if drafts.is_empty() {
                ui.label(RichText::new("No drafts.").color(p.muted));
            }
            egui::ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
                for (id, d, updated) in &drafts {
                    Frame::new().fill(p.hover).corner_radius(8).inner_margin(Margin::same(8)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(RichText::new(if d.subject.is_empty() { "(no subject)" } else { &d.subject }).font(semibold(14.0)));
                        ui.label(RichText::new(format!("To {} · {}", if d.to.is_empty() { "(nobody yet)" } else { &d.to }, crate::util::long_date(*updated, crate::sys::utc_offset_at(*updated)))).color(p.muted));
                        row_buttons(ui, |ui| {
                            if widgets::ghost_button(ui, "Continue writing").clicked() {
                                edit = Some((*id, d.clone()));
                            }
                            if widgets::ghost_button(ui, "Discard").clicked() {
                                discard = Some(*id);
                            }
                        });
                    });
                    ui.add_space(4.0);
                }
            });
        });
        if let Some((id, d)) = edit {
            // Already open: only show it, or the text typed since would go.
            if self.composer.as_ref().is_some_and(|c| c.draft_id == id) {
                self.page = Page::Mail;
            } else {
                let c = super::composer::Composer::from_draft(self, d, id);
                self.open_composer(c);
            }
            open = false;
        }
        if let Some(id) = discard {
            if let Err(e) = crate::sync::discard_draft(&self.store, id) {
                self.error(e);
            }
            // The open message is that draft: it is gone as well.
            if self.composer.as_ref().is_some_and(|c| c.draft_id == id) {
                self.composer = None;
            }
            self.refresh_folders();
        }
        if !open {
            self.pages.show_drafts = false;
        }
    }
}

fn shortcuts_table(ui: &mut Ui) {
    let p = pal(ui);
    let groups: [(&str, &[(&str, &str)]); 3] = [
        ("Messages", &[("N / Ctrl+N", "New message"), ("R / Ctrl+R", "Reply"), ("Shift+R", "Reply all"), ("F / Ctrl+L", "Forward"), ("E", "Archive"), ("Del, D", "Delete"), ("Shift+Del", "Delete for good"), ("Ctrl+Shift+J", "Junk"), ("S", "Star"), ("U / Ctrl+Q", "Read / unread"), ("B", "Snooze"), ("T", "Tag"), ("Ctrl+Z", "Undo")]),
        ("Moving around", &[("J / ↓", "Next"), ("K / ↑", "Previous"), ("Home / End", "First / last"), ("/ or Ctrl+F", "Search"), ("Esc", "Back / clear"), ("Ctrl+A", "Select all"), ("F5", "Check mail")]),
        ("Other", &[("Ctrl+Enter", "Send"), ("Ctrl+S", "Save draft"), ("Ctrl+P", "Print"), ("Ctrl+U", "Message source"), ("Ctrl+,", "Settings"), ("F1 or ?", "This list")]),
    ];
    ui.columns(3, |cols| {
        for (i, (title, items)) in groups.iter().enumerate() {
            let ui = &mut cols[i];
            ui.label(RichText::new(*title).font(semibold(14.0)));
            for (k, v) in items.iter() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(*k).monospace().color(p.accent));
                    ui.label(RichText::new(*v).color(p.muted).font(regular(12.5)));
                });
            }
        }
    });
}
