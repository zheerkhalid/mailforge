//! Adding an account: the address first, settings found automatically,
//! a manual form when that fails, then a real test of both servers.

use super::app::{App, Page};
use super::theme::{pal, regular, semibold, Icon};
use super::widgets;
use crate::account::{Account, AuthStyle, Identity, Kind, OAuthProvider, Security, Server};
use crate::autoconfig::{Discovered, Protocol, Source};
use eframe::egui::{self, vec2, Frame, Margin, RichText, Ui};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Address,
    Looking,
    Review,
    Manual,
    SigningIn,
    Testing,
}

enum Msg {
    Found(Result<Discovered, String>),
    SignedIn(Result<crate::oauth::Tokens, String>),
    Tested(Result<(), String>),
}

pub(crate) struct Wizard {
    pub step: Step,
    pub name: String,
    pub email: String,
    pub password: String,
    pub smtp_password: String,
    pub separate_smtp_password: bool,
    pub account: Account,
    pub found: Option<Discovered>,
    pub error: Option<String>,
    pub hint: Option<String>,
    pub use_oauth: bool,
    pub client_id: String,
    pub client_secret: String,
    tokens: Option<crate::oauth::Tokens>,
    rx: Option<Receiver<Msg>>,
    cancel: Arc<AtomicBool>,
    /// Editing an existing account (its id).
    pub editing: Option<i64>,
    /// The receiving server names for sender checks, comma separated
    /// (empty: learned from the server names).
    pub authserv: String,
}

impl Default for Wizard {
    fn default() -> Self {
        Wizard {
            step: Step::Address,
            name: String::new(),
            email: String::new(),
            password: String::new(),
            smtp_password: String::new(),
            separate_smtp_password: false,
            account: Account::default(),
            found: None,
            error: None,
            hint: None,
            use_oauth: false,
            client_id: String::new(),
            client_secret: String::new(),
            tokens: None,
            rx: None,
            cancel: Arc::new(AtomicBool::new(false)),
            editing: None,
            authserv: String::new(),
        }
    }
}

fn to_account_server(s: &crate::autoconfig::Server) -> Server {
    Server { host: s.host.clone(), port: s.port, security: s.security, username: s.username.clone(), auth: s.auth, accept_invalid_certs: false }
}

fn source_text(s: Source) -> &'static str {
    match s {
        Source::Builtin => "MailForge knows this provider",
        Source::Provider => "from your provider's settings file",
        Source::WellKnown => "from your domain's settings file",
        Source::Ispdb => "from the public database of mail providers",
        Source::Autodiscover => "from your provider's automatic setup service",
        Source::Srv => "from your domain's DNS records",
        Source::Guess => "by trying common server names (please check them)",
    }
}

/// Logs in to both servers with the given credentials.
fn test_servers(a: &Account, password: &str, smtp_password: &str, token: Option<&str>) -> Result<(), String> {
    let user_in = if a.incoming.username.is_empty() { a.email() } else { a.incoming.username.clone() };
    match a.kind {
        Kind::Imap => {
            let mut c = crate::imap::Client::connect(&a.incoming, Duration::from_secs(20)).map_err(|e| format!("Incoming server ({}): {e}", a.incoming.describe()))?;
            let r = match token {
                Some(t) => c.login_oauth(&user_in, t),
                None => c.login(&user_in, password),
            };
            r.map_err(|e| format!("Signing in to the incoming server failed: {e}"))?;
            c.logout();
        }
        Kind::Pop3 => {
            let mut c = crate::pop3::Client::connect(&a.incoming).map_err(|e| format!("Incoming server ({}): {}", a.incoming.describe(), e.message))?;
            c.login(&user_in, password).map_err(|e| format!("Signing in to the incoming server failed: {}", e.message))?;
        }
        Kind::Local => return Ok(()),
    }
    let user_out = if a.outgoing.username.is_empty() { a.email() } else { a.outgoing.username.clone() };
    let creds = match token {
        Some(t) => crate::smtp::Credentials::OAuth { user: user_out, token: t.to_string() },
        None if smtp_password.is_empty() && a.outgoing.plain_allowed() => crate::smtp::Credentials::None,
        None => crate::smtp::Credentials::Password { user: user_out, password: smtp_password.to_string() },
    };
    crate::smtp::check(&a.outgoing, &creds).map_err(|e| format!("Outgoing server ({}): {}", a.outgoing.describe(), e.message))
}

impl Wizard {
    /// The screenshot version: invented data, no network.
    pub fn demo() -> Wizard {
        let mut w = Wizard { name: "Alex Rivera".into(), email: "alex@home.example".into(), password: "app-password".into(), step: Step::Review, ..Default::default() };
        w.found = Some(Discovered {
            incoming: vec![crate::autoconfig::Server { protocol: Protocol::Imap, host: "imap.home.example".into(), port: 993, security: Security::Tls, username: "alex@home.example".into(), auth: AuthStyle::Password }],
            outgoing: vec![crate::autoconfig::Server { protocol: Protocol::Smtp, host: "smtp.home.example".into(), port: 465, security: Security::Tls, username: "alex@home.example".into(), auth: AuthStyle::Password }],
            source: Source::Provider,
            provider_name: Some("Home Example Mail".into()),
            oauth: None,
            password_hint: Some("If you use two-step sign-in, create an app password on your provider's website and use it here.".into()),
        });
        w.apply_found();
        w
    }

    /// Opens an existing account for editing.
    pub fn edit(app: &App, id: i64) -> Option<Wizard> {
        let a = app.account(id)?.clone();
        let p = a.primary().cloned().unwrap_or_default();
        let mut w = Wizard { name: p.name, email: p.email, step: Step::Manual, editing: Some(id), use_oauth: a.incoming.auth == AuthStyle::OAuth2, ..Default::default() };
        w.password = app.store.secret(&a.secret_key("password")).unwrap_or_default();
        if let Some(s) = app.store.secret(&a.secret_key("smtp_password")) {
            w.smtp_password = s;
            w.separate_smtp_password = true;
        }
        if let Some(p) = a.oauth {
            if let Some((id, secret)) = crate::sync::oauth_client(&app.store, p) {
                w.client_id = id;
                w.client_secret = secret.unwrap_or_default();
            }
        }
        w.authserv = a.authserv_ids.join(", ");
        w.account = a;
        Some(w)
    }

    fn apply_found(&mut self) {
        let Some(d) = &self.found else { return };
        let mut a = std::mem::take(&mut self.account);
        if let Some(i) = d.incoming.first() {
            a.incoming = to_account_server(i);
            a.kind = if i.protocol == Protocol::Pop3 { Kind::Pop3 } else { Kind::Imap };
        }
        if let Some(o) = d.outgoing.first() {
            a.outgoing = to_account_server(o);
        }
        a.oauth = d.oauth;
        self.use_oauth = d.oauth.is_some() && a.incoming.auth == AuthStyle::OAuth2;
        self.hint = d.password_hint.clone();
        self.account = a;
    }

    fn start_lookup(&mut self) {
        let email = self.email.trim().to_string();
        let (tx, rx) = channel();
        self.rx = Some(rx);
        self.step = Step::Looking;
        self.error = None;
        std::thread::spawn(move || {
            let r = crate::autoconfig::discover(&email, &crate::autoconfig::RealNet);
            let _ = tx.send(Msg::Found(r));
        });
    }

    fn finish_account(&mut self, store: &crate::store::Store) -> Account {
        let mut a = self.account.clone();
        let domain = crate::util::domain_of(&self.email);
        if a.name.trim().is_empty() {
            a.name = self.found.as_ref().and_then(|d| d.provider_name.clone()).filter(|n| !n.is_empty()).map(|_| domain.clone()).unwrap_or(domain);
        }
        if a.identities.is_empty() {
            a.identities.push(Identity::default());
        }
        a.identities[0].name = self.name.trim().to_string();
        a.identities[0].email = self.email.trim().to_string();
        if a.incoming.username.is_empty() {
            a.incoming.username = self.email.trim().to_string();
        }
        if a.outgoing.username.is_empty() {
            a.outgoing.username = self.email.trim().to_string();
        }
        let auth = if self.use_oauth { AuthStyle::OAuth2 } else { AuthStyle::Password };
        a.incoming.auth = auth;
        a.outgoing.auth = auth;
        if !self.use_oauth {
            a.oauth = a.oauth.filter(|_| false);
        }
        a.authserv_ids = self.authserv.split([',', ' ', ';']).map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()).collect();
        if self.editing.is_none() {
            let n = store.accounts().len();
            a.color = crate::account::ACCOUNT_COLORS[n % crate::account::ACCOUNT_COLORS.len()];
        }
        a
    }

    fn start_test(&mut self, store: &crate::store::Store) {
        let a = self.finish_account(store);
        if let Err(e) = a.validate() {
            self.error = Some(e);
            return;
        }
        let (tx, rx) = channel();
        self.rx = Some(rx);
        self.error = None;
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel.clone();
        if self.use_oauth {
            let Some(provider) = a.oauth else {
                self.error = Some("This provider does not support browser sign-in here. Use a password or an app password.".into());
                return;
            };
            if self.client_id.trim().is_empty() {
                self.error = Some("Enter the client ID of your own app registration first (see the explanation below).".into());
                return;
            }
            self.step = Step::SigningIn;
            let id = self.client_id.trim().to_string();
            let secret = self.client_secret.trim().to_string();
            let hint = self.email.trim().to_string();
            std::thread::spawn(move || {
                let r = crate::oauth::sign_in(provider, &id, (!secret.is_empty()).then_some(secret.as_str()), Some(&hint), &|url| crate::sys::open_url(url), &cancel);
                let r = r.and_then(|t| test_servers(&a, "", "", Some(&t.access_token)).map(|_| t));
                let _ = tx.send(Msg::SignedIn(r));
            });
        } else {
            self.step = Step::Testing;
            let pw = self.password.clone();
            let spw = if self.separate_smtp_password { self.smtp_password.clone() } else { pw.clone() };
            std::thread::spawn(move || {
                let _ = tx.send(Msg::Tested(test_servers(&a, &pw, &spw, None)));
            });
        }
    }
}

impl App {
    fn wizard_poll(&mut self) {
        let Some(w) = &mut self.wizard else { return };
        let Some(rx) = &w.rx else { return };
        let Ok(msg) = rx.try_recv() else { return };
        w.rx = None;
        match msg {
            Msg::Found(Ok(d)) => {
                w.found = Some(d);
                w.apply_found();
                w.step = Step::Review;
            }
            Msg::Found(Err(e)) => {
                w.error = Some(format!("{e} Enter the server settings below; your provider's help pages list them."));
                let domain = crate::util::domain_of(&w.email);
                w.account.incoming = Server { host: format!("imap.{domain}"), port: 993, ..Default::default() };
                w.account.outgoing = Server { host: format!("smtp.{domain}"), port: 465, ..Default::default() };
                w.step = Step::Manual;
            }
            Msg::Tested(Ok(())) => self.wizard_save(None),
            Msg::SignedIn(Ok(t)) => self.wizard_save(Some(t)),
            Msg::Tested(Err(e)) | Msg::SignedIn(Err(e)) => {
                w.error = Some(e);
                w.step = if w.found.is_some() && w.editing.is_none() { Step::Review } else { Step::Manual };
            }
        }
    }

    fn wizard_save(&mut self, tokens: Option<crate::oauth::Tokens>) {
        let Some(mut w) = self.wizard.take() else { return };
        let mut a = w.finish_account(&self.store);
        let was_new = a.id == 0;
        if let Err(e) = self.store.save_account(&mut a) {
            w.error = Some(e);
            w.step = Step::Manual;
            self.wizard = Some(w);
            return;
        }
        let r = (|| -> Result<(), String> {
            if let Some(t) = tokens.or(w.tokens.take()) {
                self.store.set_secret(&a.secret_key("oauth"), &serde_json::to_string(&t).map_err(|e| e.to_string())?)?;
                if let Some(p) = a.oauth {
                    let key = crate::sync::provider_key(p);
                    let _ = self.store.set_meta(&format!("oauth:{key}:client_id"), w.client_id.trim());
                    if w.client_secret.trim().is_empty() {
                        self.store.delete_secret(&format!("oauth:{key}:client_secret"));
                    } else {
                        self.store.set_secret(&format!("oauth:{key}:client_secret"), w.client_secret.trim())?;
                    }
                }
            } else {
                self.store.set_secret(&a.secret_key("password"), &w.password)?;
                if w.separate_smtp_password && !w.smtp_password.is_empty() {
                    self.store.set_secret(&a.secret_key("smtp_password"), &w.smtp_password)?;
                } else {
                    self.store.delete_secret(&a.secret_key("smtp_password"));
                }
            }
            Ok(())
        })();
        if let Err(e) = r {
            self.error(format!("The password could not be stored: {e}"));
        }
        if let Some(e) = &self.engine {
            e.restart_account(&a);
        }
        self.status.remove(&a.id);
        self.refresh_folders();
        self.page = Page::Mail;
        self.list_dirty = true;
        self.toast(if was_new { format!("{} is ready. Your mail is being downloaded.", a.email()) } else { "Account saved".to_string() });
    }

    pub(crate) fn setup_page(&mut self, ctx: &egui::Context) {
        self.wizard_poll();
        if self.wizard.as_ref().is_some_and(|w| w.rx.is_some()) {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        let p = super::theme::pal_ctx(ctx);
        egui::CentralPanel::default().frame(Frame::new().fill(p.bg)).show(ctx, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(28.0);
                    Frame::new().fill(p.card).corner_radius(14).stroke(egui::Stroke::new(1.0f32, p.border)).inner_margin(Margin::same(28)).show(ui, |ui| {
                        ui.set_width(560.0f32.min(ui.available_width()));
                        ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| self.wizard_body(ui));
                    });
                    ui.add_space(28.0);
                });
            });
        });
    }

    fn wizard_body(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        if self.wizard.is_none() {
            self.wizard = Some(Wizard::default());
        }
        let has_accounts = !self.accounts.is_empty();
        let editing = self.wizard.as_ref().and_then(|w| w.editing).is_some();
        ui.horizontal(|ui| {
            if let Some(logo) = &self.logo {
                ui.add(egui::Image::new(logo).fit_to_exact_size(vec2(40.0, 40.0)));
            }
            ui.vertical(|ui| {
                let title = if editing { "Account settings" } else if has_accounts { "Add another account" } else { "Welcome to MailForge" };
                ui.label(RichText::new(title).font(semibold(22.0)));
                if !editing {
                    ui.label(RichText::new("Your mail stays on this computer and on your mail server. Nothing goes anywhere else.").color(p.muted));
                }
            });
        });
        ui.add_space(14.0);
        let step = self.wizard.as_ref().map(|w| w.step).unwrap_or(Step::Address);
        let mut cancel = false;
        let mut next = false;
        let mut manual = false;
        {
            let w = self.wizard.as_mut().unwrap();
            match step {
                Step::Address => {
                    ui.label("Your name, as people will see it");
                    ui.add(egui::TextEdit::singleline(&mut w.name).desired_width(f32::INFINITY).hint_text("Alex Rivera"));
                    ui.add_space(6.0);
                    ui.label("Email address");
                    let r = ui.add(egui::TextEdit::singleline(&mut w.email).desired_width(f32::INFINITY).hint_text("you@example.com"));
                    if w.email.is_empty() && w.name.is_empty() {
                        r.request_focus();
                    }
                    ui.add_space(6.0);
                    ui.label("Password");
                    let r2 = ui.add(egui::TextEdit::singleline(&mut w.password).password(true).desired_width(f32::INFINITY).hint_text("Leave empty if you sign in through your browser"));
                    ui.add_space(4.0);
                    ui.label(RichText::new("Passwords are kept in this computer's protected storage, encrypted for your Windows account.").color(p.faint).font(regular(12.5)));
                    if (r.lost_focus() || r2.lost_focus()) && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        next = true;
                    }
                }
                Step::Looking => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(format!("Looking up the settings for {}…", crate::util::domain_of(&w.email)));
                    });
                }
                Step::Review => {
                    if let Some(d) = &w.found {
                        let who = d.provider_name.clone().unwrap_or_else(|| crate::util::domain_of(&w.email));
                        ui.label(RichText::new(format!("Settings found for {who}")).font(semibold(16.0)));
                        ui.label(RichText::new(source_text(d.source)).color(p.muted));
                        ui.add_space(8.0);
                        egui::Grid::new("found").num_columns(2).spacing(vec2(14.0, 6.0)).show(ui, |ui| {
                            ui.label(RichText::new(if w.account.kind == Kind::Pop3 { "Incoming (POP3)" } else { "Incoming (IMAP)" }).color(p.muted));
                            ui.label(w.account.incoming.describe());
                            ui.end_row();
                            ui.label(RichText::new("Outgoing (SMTP)").color(p.muted));
                            ui.label(w.account.outgoing.describe());
                            ui.end_row();
                        });
                    }
                    ui.add_space(8.0);
                    if w.account.oauth.is_some() {
                        oauth_choice(ui, w);
                    }
                    if !w.use_oauth {
                        ui.label("Password");
                        ui.add(egui::TextEdit::singleline(&mut w.password).password(true).desired_width(f32::INFINITY));
                        if let Some(h) = &w.hint {
                            ui.label(RichText::new(h).color(p.faint).font(regular(12.5)));
                        }
                        app_password_help(ui);
                    }
                }
                Step::Manual => {
                    manual_form(ui, w);
                }
                Step::SigningIn => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Finish signing in in your browser. MailForge waits here.");
                    });
                    if ui.button("Cancel sign-in").clicked() {
                        w.cancel.store(true, Ordering::Relaxed);
                    }
                }
                Step::Testing => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Signing in to the incoming and outgoing servers…");
                    });
                }
            }
            if let Some(e) = &w.error {
                ui.add_space(8.0);
                Frame::new().fill(p.danger.gamma_multiply(0.12)).corner_radius(8).inner_margin(Margin::same(10)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(e).color(p.danger));
                });
            }
        }
        ui.add_space(16.0);
        // Buttons: a fixed-height row.
        let busy = matches!(step, Step::Looking | Step::Testing | Step::SigningIn);
        ui.allocate_ui_with_layout(vec2(ui.available_width(), 38.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
            let label = match step {
                Step::Address => "Continue",
                _ if self.wizard.as_ref().is_some_and(|w| w.use_oauth) => "Sign in with the browser",
                _ if editing => "Test and save",
                _ => "Connect",
            };
            if widgets::primary_button(ui, label, !busy).clicked() {
                next = true;
            }
            if matches!(step, Step::Address | Step::Review) && ui.add(egui::Button::new(RichText::new("Set up manually").color(p.muted)).frame(false)).clicked() {
                manual = true;
            }
            if (has_accounts || editing) && ui.add(egui::Button::new(RichText::new("Cancel").color(p.muted)).frame(false)).clicked() {
                cancel = true;
            }
            if !has_accounts && !editing && step == Step::Address && ui.add(egui::Button::new(RichText::new(Icon::FOLDER.with("Only import old mail")).color(p.muted)).frame(false)).on_hover_text("Use MailForge without an account, for mail you import").clicked() {
                if let Err(e) = crate::local::account(&self.store) {
                    self.error(e);
                }
                self.refresh_folders();
                self.page = Page::Settings;
                self.settings_tab = super::app::SettingsTab::Data;
                self.wizard = None;
                return;
            }
        });
        if cancel {
            if let Some(w) = &self.wizard {
                w.cancel.store(true, Ordering::Relaxed);
            }
            self.wizard = None;
            self.page = if editing { Page::Settings } else { Page::Mail };
            return;
        }
        let Some(w) = self.wizard.as_mut() else { return };
        if manual {
            if w.account.incoming.host.is_empty() {
                let domain = crate::util::domain_of(&w.email);
                w.account.incoming = Server { host: if domain.is_empty() { String::new() } else { format!("imap.{domain}") }, port: 993, ..Default::default() };
                w.account.outgoing = Server { host: if domain.is_empty() { String::new() } else { format!("smtp.{domain}") }, port: 465, ..Default::default() };
            }
            w.step = Step::Manual;
            w.error = None;
        }
        if next && !busy {
            if step == Step::Address {
                if !crate::util::looks_like_email(w.email.trim()) {
                    w.error = Some("Enter a full email address, like name@example.com.".into());
                } else if self.demo {
                    *w = Wizard::demo();
                } else {
                    w.start_lookup();
                }
            } else if self.demo {
                w.error = Some("This is the demo: accounts cannot be added. Start MailForge without --demo.".into());
            } else {
                w.start_test(&self.store);
            }
        }
    }
}

fn oauth_choice(ui: &mut Ui, w: &mut Wizard) {
    let p = pal(ui);
    let Some(provider) = w.account.oauth else { return };
    ui.horizontal(|ui| {
        ui.radio_value(&mut w.use_oauth, false, "Password or app password");
        ui.radio_value(&mut w.use_oauth, true, format!("Sign in with {} in the browser", provider.label()));
    });
    if w.use_oauth {
        ui.add_space(4.0);
        ui.label(RichText::new(format!(
            "Browser sign-in needs an app registration of your own at {}. MailForge does not include one. \
             Create a \"desktop app\" registration there, then paste its client ID here (and the client secret, if the provider gave you one).",
            match provider {
                OAuthProvider::Google => "Google Cloud Console",
                OAuthProvider::Microsoft => "the Microsoft Entra admin center",
            }
        ))
        .color(p.muted)
        .font(regular(12.5)));
        ui.add(egui::TextEdit::singleline(&mut w.client_id).hint_text("Client ID").desired_width(f32::INFINITY));
        ui.add(egui::TextEdit::singleline(&mut w.client_secret).hint_text("Client secret (optional)").password(true).desired_width(f32::INFINITY));
        ui.label(RichText::new("Easier: turn on two-step sign-in with your provider, create an app password there, and choose \"Password or app password\" above.").color(p.faint).font(regular(12.5)));
    }
}

fn app_password_help(ui: &mut Ui) {
    let p = pal(ui);
    ui.collapsing(RichText::new("What is an app password?").color(p.muted).font(regular(12.5)), |ui| {
        ui.label(RichText::new(
            "Many providers no longer accept your normal password in mail programs once two-step sign-in is on. \
             Instead you create an \"app password\" on the provider's website (usually under security settings) \
             and type that here. It only works for mail and you can withdraw it at any time.",
        )
        .color(p.muted)
        .font(regular(12.5)));
    });
}

fn server_rows(ui: &mut Ui, id: &str, s: &mut Server, default_ports: [u16; 3]) {
    let p = pal(ui);
    egui::Grid::new(id).num_columns(2).spacing(vec2(10.0, 6.0)).show(ui, |ui| {
        ui.label(RichText::new("Server").color(p.muted));
        ui.add(egui::TextEdit::singleline(&mut s.host).desired_width(300.0).hint_text("mail.example.com"));
        ui.end_row();
        ui.label(RichText::new("Security").color(p.muted));
        ui.horizontal(|ui| {
            let before = s.security;
            ui.selectable_value(&mut s.security, Security::Tls, "SSL/TLS");
            ui.selectable_value(&mut s.security, Security::StartTls, "STARTTLS");
            ui.selectable_value(&mut s.security, Security::Plain, "None").on_hover_text("Only for a server on this computer");
            if s.security != before {
                let old = match before {
                    Security::Tls => default_ports[0],
                    Security::StartTls => default_ports[1],
                    Security::Plain => default_ports[2],
                };
                if s.port == old || s.port == 0 {
                    s.port = match s.security {
                        Security::Tls => default_ports[0],
                        Security::StartTls => default_ports[1],
                        Security::Plain => default_ports[2],
                    };
                }
            }
        });
        ui.end_row();
        ui.label(RichText::new("Port").color(p.muted));
        ui.add(egui::DragValue::new(&mut s.port).range(1..=65535));
        ui.end_row();
        ui.label(RichText::new("User name").color(p.muted));
        ui.add(egui::TextEdit::singleline(&mut s.username).desired_width(300.0).hint_text("Usually your email address"));
        ui.end_row();
        ui.label("");
        ui.checkbox(&mut s.accept_invalid_certs, "Accept a certificate Windows does not trust").on_hover_text("Only for your own server with a self-made certificate");
        ui.end_row();
    });
    if s.security == Security::Plain && !s.plain_allowed() {
        ui.label(RichText::new("Unencrypted connections are only allowed to this computer (localhost).").color(p.warn));
    }
}

fn manual_form(ui: &mut Ui, w: &mut Wizard) {
    let p = pal(ui);
    egui::Grid::new("who").num_columns(2).spacing(vec2(10.0, 6.0)).show(ui, |ui| {
        ui.label(RichText::new("Your name").color(p.muted));
        ui.add(egui::TextEdit::singleline(&mut w.name).desired_width(300.0));
        ui.end_row();
        ui.label(RichText::new("Email").color(p.muted));
        ui.add(egui::TextEdit::singleline(&mut w.email).desired_width(300.0));
        ui.end_row();
        ui.label(RichText::new("Account name").color(p.muted));
        ui.add(egui::TextEdit::singleline(&mut w.account.name).desired_width(300.0).hint_text("For example Work or Personal"));
        ui.end_row();
    });
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Incoming mail").font(semibold(15.0)));
        let before = w.account.kind;
        ui.selectable_value(&mut w.account.kind, Kind::Imap, "IMAP").on_hover_text("Recommended: folders stay the same on every device");
        ui.selectable_value(&mut w.account.kind, Kind::Pop3, "POP3").on_hover_text("Downloads the Inbox to this computer only");
        if before != w.account.kind {
            let imap = w.account.kind == Kind::Imap;
            let s = &mut w.account.incoming;
            s.port = match (imap, s.security) {
                (true, Security::Tls) => 993,
                (true, _) => 143,
                (false, Security::Tls) => 995,
                (false, _) => 110,
            };
            if let Some(rest) = s.host.strip_prefix(if imap { "pop." } else { "imap." }) {
                s.host = format!("{}{rest}", if imap { "imap." } else { "pop." });
            }
        }
    });
    let ports = if w.account.kind == Kind::Pop3 { [995, 110, 110] } else { [993, 143, 143] };
    server_rows(ui, "in", &mut w.account.incoming, ports);
    if w.account.kind == Kind::Pop3 {
        ui.checkbox(&mut w.account.sync.leave_on_server, "Leave messages on the server");
    }
    ui.add_space(10.0);
    ui.label(RichText::new("Outgoing mail (SMTP)").font(semibold(15.0)));
    server_rows(ui, "out", &mut w.account.outgoing, [465, 587, 25]);
    ui.add_space(10.0);
    if w.account.oauth.is_some() {
        oauth_choice(ui, w);
    } else {
        w.use_oauth = false;
    }
    if !w.use_oauth {
        ui.label("Password");
        ui.add(egui::TextEdit::singleline(&mut w.password).password(true).desired_width(300.0));
        ui.checkbox(&mut w.separate_smtp_password, "The outgoing server has a different password");
        if w.separate_smtp_password {
            ui.add(egui::TextEdit::singleline(&mut w.smtp_password).password(true).desired_width(300.0).hint_text("Outgoing password"));
        }
        app_password_help(ui);
    }
    if w.editing.is_some() {
        ui.add_space(10.0);
        ui.label(RichText::new("Downloading").font(semibold(15.0)));
        ui.horizontal(|ui| {
            ui.label("Check other folders every");
            ui.add(egui::DragValue::new(&mut w.account.sync.interval_minutes).range(1..=240).suffix(" min"));
        });
        ui.checkbox(&mut w.account.sync.idle, "Get new Inbox mail instantly (push), when the server supports it");
        ui.horizontal(|ui| {
            ui.label("Keep messages from the last");
            ui.add(egui::DragValue::new(&mut w.account.sync.days).range(0..=3650).suffix(" days"));
            ui.label(RichText::new("(0 = all)").color(p.faint));
        });
        ui.horizontal(|ui| {
            use crate::account::Download;
            ui.label("Download");
            let all = matches!(w.account.sync.download, Download::All);
            let upto = matches!(w.account.sync.download, Download::UpTo(_));
            if ui.selectable_label(all, "everything").clicked() {
                w.account.sync.download = Download::All;
            }
            if ui.selectable_label(upto, "messages up to 4 MB").clicked() {
                w.account.sync.download = Download::UpTo(4096);
            }
            if ui.selectable_label(matches!(w.account.sync.download, Download::HeadersOnly), "headers only").clicked() {
                w.account.sync.download = Download::HeadersOnly;
            }
        });
        ui.checkbox(&mut w.account.enabled, "Account turned on");
        ui.add_space(10.0);
        ui.label(RichText::new("Sender checks").font(semibold(15.0)));
        ui.label(RichText::new("The badge next to the sender only believes checks (Authentication-Results) written by your own mail server, which names itself in them. Leave this empty to use the server names above.").color(p.muted));
        let learned = crate::mime::AuthTrust::for_account(&Account { authserv_ids: Vec::new(), ..w.account.clone() });
        let hint = if learned.ids.is_empty() { "For example mx.example.com".to_string() } else { format!("Now: {}", learned.ids.join(", ")) };
        ui.horizontal(|ui| {
            ui.label("Receiving server name");
            ui.add(egui::TextEdit::singleline(&mut w.authserv).desired_width(300.0).hint_text(hint));
        });
    }
}
