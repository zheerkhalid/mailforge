//! The main window: state, events, layout, keyboard shortcuts.

use super::composer::Composer;
use super::reader::Reader;
use super::theme::{self, pal, semibold, Icon};
use super::web::Web;
use super::widgets;
use super::wizard::Wizard;
use crate::account::Account;
use crate::settings::{Layout, Settings, ThemeChoice};
use crate::store::{Folder, QuickFilter, Role, Store, Summary, View};
use crate::sync::{Command, Engine, Event, Notifier};
use eframe::egui::{self, vec2, Color32, CornerRadius, Frame, Key, Margin, Modifiers, RichText, Stroke};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub struct Options {
    pub demo: bool,
    pub screenshot: Option<PathBuf>,
    /// For screenshots: which view to show (reader, compose, settings, setup, contacts, dark list…).
    pub view: Option<String>,
    pub light: bool,
    pub start_hidden: bool,
    /// Command-line arguments to act on (mailto: URL or --compose fields).
    pub args: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Page {
    Mail,
    Settings,
    Contacts,
    Setup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SettingsTab {
    General,
    Accounts,
    Reading,
    Writing,
    Rules,
    Security,
    Data,
}

/// Things that need an answer before anything else happens.
pub(crate) enum Modal {
    Link { url: String, mismatch: Option<String> },
    ConfirmDelete(Vec<i64>),
    /// Shift+Delete, or Delete where the account has no Trash: gone for good.
    ConfirmPermanentDelete(Vec<i64>),
    /// A message may already have been sent: send it again?
    MaybeSent { outbox: i64, subject: String },
    Shortcuts,
    About,
    NewFolder { account: i64, parent: Option<i64>, name: String },
    RenameFolder { id: i64, name: String },
    DeleteFolder(i64),
    EmptyFolder(i64),
    Snooze(Vec<i64>),
    /// Pick when the message being written is sent.
    SendAt,
    NewTag { ids: Vec<i64>, name: String },
    SaveSearch { name: String, query: String },
    Info { title: String, text: String },
    Unsubscribe { id: i64, sender: String, https: Option<String>, mailto: Option<String>, one_click: bool },
    Block { email: String },
    Attachment { name: String, path: PathBuf, risky: String },
    SendChecks { reasons: Vec<String> },
    Outbox,
}

pub(crate) struct Toast {
    pub text: String,
    pub at: Instant,
    pub error: bool,
    pub undo: Option<Undo>,
}

#[derive(Clone, Debug)]
pub(crate) enum Undo {
    /// Take back a message that waits in the outbox.
    Send(i64),
    /// Put moved messages back: (ids, folder each came from).
    Move(Vec<(i64, i64)>),
}

#[derive(Clone, Debug, Default)]
pub(crate) struct AccountStatus {
    pub text: String,
    pub error: Option<String>,
    pub auth_error: bool,
    pub progress: Option<(usize, usize)>,
    pub last_sync: Option<Instant>,
}

struct Shot {
    path: PathBuf,
    frames: u32,
    requested: bool,
}

pub struct App {
    pub(crate) store: Store,
    pub(crate) demo: bool,
    pub(crate) settings: Settings,
    pub(crate) engine: Option<Engine>,
    events: Receiver<Event>,
    pub(crate) accounts: Vec<Account>,
    pub(crate) folders: HashMap<i64, Vec<Folder>>,
    pub(crate) collapsed: HashSet<i64>,
    pub(crate) view: View,
    pub(crate) quick: QuickFilter,
    pub(crate) search: String,
    pub(crate) focus_search: bool,
    pub(crate) list: Vec<Summary>,
    pub(crate) list_limit: usize,
    pub(crate) list_dirty: bool,
    /// Selected rows (message ids of the rows shown).
    pub(crate) selected: Vec<i64>,
    pub(crate) cursor: Option<usize>,
    pub(crate) scroll_to_cursor: bool,
    pub(crate) reader: Reader,
    pub(crate) composer: Option<Composer>,
    pub(crate) page: Page,
    pub(crate) settings_tab: SettingsTab,
    pub(crate) modal: Option<Modal>,
    pub(crate) toasts: Vec<Toast>,
    pub(crate) status: HashMap<i64, AccountStatus>,
    pub(crate) web: Web,
    /// A popup, menu or modal covers the content this frame (web views hide).
    pub(crate) overlay: bool,
    pub(crate) wizard: Option<Wizard>,
    pub(crate) pages: super::pages::PagesState,
    shot: Option<Shot>,
    pub(crate) screenshot_mode: bool,
    pub(crate) logo: Option<egui::TextureHandle>,
    pub(crate) locked: bool,
    pub(crate) unlock_text: String,
    pub(crate) unlock_error: String,
    lock: crate::applock::Lock,
    last_activity: Instant,
    pub(crate) desktop: Option<crate::desktop::Desktop>,
    desktop_rx: Receiver<crate::desktop::DesktopEvent>,
    desktop_tx: std::sync::mpsc::Sender<crate::desktop::DesktopEvent>,
    pub(crate) notifier: Option<crate::notify::Notifier>,
    toast_rx: Receiver<String>,
    toast_tx: std::sync::mpsc::Sender<String>,
    pub(crate) hwnd: isize,
    pending_args: Vec<String>,
    started_hidden: bool,
    quitting: bool,
    last_tray_unread: i64,
    snooze_check: Instant,
    /// Outbox rows the user was already asked about in this session.
    pub(crate) asked_unsure: HashSet<i64>,
    pub(crate) view_name: Option<String>,
    first_frame: bool,
    pub(crate) pending_attach: Vec<PathBuf>,
    pub(crate) pending_template: Option<(String, String)>,
}

const DEFAULT_WINDOW: egui::Vec2 = egui::Vec2::new(1360.0, 860.0);

pub fn run(options: Options, icon: egui::IconData) -> eframe::Result<()> {
    let live = !options.demo && options.screenshot.is_none();
    let settings = live.then(|| Settings::load(&crate::sys::app_dir()));
    let maximized = settings.as_ref().is_some_and(|s| s.maximized);
    let saved = settings.and_then(|s| s.window).filter(|w| w.iter().all(|v| v.is_finite()) && w[2] >= 400.0 && w[3] >= 300.0);
    let size = saved.map(|w| vec2(w[2], w[3])).unwrap_or(DEFAULT_WINDOW);
    let mut viewport = egui::ViewportBuilder::default()
        .with_title(if options.demo { "MailForge (demo)" } else { "MailForge" })
        .with_inner_size(size)
        .with_min_inner_size(vec2(760.0, 480.0))
        .with_icon(icon.clone())
        .with_drag_and_drop(true);
    if let Some(w) = saved {
        viewport = viewport.with_position(egui::pos2(w[0], w[1])).with_maximized(maximized);
    }
    if options.start_hidden && live {
        viewport = viewport.with_visible(false);
    }
    let native = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native("MailForge", native, Box::new(move |cc| Ok(Box::new(App::new(cc, options, icon)))))
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, options: Options, icon: egui::IconData) -> Self {
        let ctx = &cc.egui_ctx;
        theme::install(ctx);
        let demo = options.demo || options.screenshot.is_some();
        let dir = crate::sys::app_dir();
        let (store, mut settings) = if demo {
            (crate::demo::create().unwrap_or_else(|_| Store::open_temp("demo-empty").expect("temporary store")), Settings::default())
        } else {
            let _ = crate::backup::apply_pending_restore(&dir);
            match Store::open(&dir) {
                Ok(s) => (s, Settings::load(&dir)),
                Err(e) => {
                    crate::sys::message_box("MailForge", &format!("The mail database could not be opened.\n\n{e}"));
                    std::process::exit(1);
                }
            }
        };
        if options.light {
            settings.theme = ThemeChoice::Light;
        }
        if options.screenshot.is_some() && !options.light && settings.theme == ThemeChoice::System {
            settings.theme = ThemeChoice::Dark;
        }
        theme::apply_choice(ctx, settings.theme);
        let logo = (icon.width > 0).then(|| {
            let image = egui::ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
            ctx.load_texture("logo", image, egui::TextureOptions::LINEAR)
        });
        let hwnd = {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            match cc.window_handle().map(|h| h.as_raw()) {
                Ok(RawWindowHandle::Win32(h)) => h.hwnd.get(),
                _ => 0,
            }
        };
        if !crate::sys::window_on_screen(hwnd) {
            ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(egui::pos2(60.0, 60.0)));
        }
        let wake: crate::sync::Waker = {
            let ctx = ctx.clone();
            Arc::new(move || crate::desktop::wake_window(hwnd, || ctx.request_repaint()))
        };
        let (tx, events) = channel();
        let accounts = store.accounts();
        let engine = (!demo).then(|| {
            let e = Engine::new(&store.dir, Notifier::new(tx, wake.clone()));
            e.start(&accounts);
            e
        });
        let (desktop_tx, desktop_rx) = channel();
        let (toast_tx, toast_rx) = channel();
        let live = !demo;
        let desktop = if live && hwnd != 0 {
            let ctx = ctx.clone();
            crate::desktop::Desktop::start(hwnd, desktop_tx.clone(), Box::new(move || crate::desktop::wake_window(hwnd, || ctx.request_repaint())))
        } else {
            None
        };
        if let Some(d) = &desktop {
            d.set_tray(settings.tray);
        }
        let notifier = if live {
            let exe = std::env::current_exe().unwrap_or_default();
            let icon_png = dir.join("mailforge-256.png");
            if !icon_png.exists() {
                let _ = std::fs::write(&icon_png, include_bytes!(concat!(env!("OUT_DIR"), "/icon-256.png")));
            }
            let _ = crate::notify::register_aumid(&exe, Some(&icon_png));
            let ctx = ctx.clone();
            crate::notify::Notifier::new(toast_tx.clone(), Box::new(move || crate::desktop::wake_window(hwnd, || ctx.request_repaint())))
        } else {
            None
        };
        let view = View::Unified(Role::Inbox);
        let mut app = App {
            store,
            demo,
            settings,
            engine,
            events,
            accounts,
            folders: HashMap::new(),
            collapsed: HashSet::new(),
            view,
            quick: QuickFilter::default(),
            search: String::new(),
            focus_search: false,
            list: Vec::new(),
            list_limit: 500,
            list_dirty: true,
            selected: Vec::new(),
            cursor: None,
            scroll_to_cursor: false,
            reader: Reader::default(),
            composer: None,
            page: Page::Mail,
            settings_tab: SettingsTab::General,
            modal: None,
            toasts: Vec::new(),
            status: HashMap::new(),
            web: Web::new(ctx, &dir.join("webview"), hwnd, options.screenshot.is_none()),
            overlay: false,
            wizard: None,
            pages: Default::default(),
            shot: options.screenshot.clone().map(|path| Shot { path, frames: 0, requested: false }),
            screenshot_mode: options.screenshot.is_some(),
            logo,
            locked: false,
            unlock_text: String::new(),
            unlock_error: String::new(),
            lock: crate::applock::Lock::default(),
            last_activity: Instant::now(),
            desktop,
            desktop_rx,
            desktop_tx,
            notifier,
            toast_rx,
            toast_tx,
            hwnd,
            pending_args: options.args.clone(),
            started_hidden: options.start_hidden,
            quitting: false,
            last_tray_unread: -1,
            snooze_check: Instant::now(),
            asked_unsure: HashSet::new(),
            view_name: options.view.clone(),
            first_frame: true,
            pending_attach: Vec::new(),
            pending_template: None,
        };
        if live {
            std::thread::spawn(super::reader::clean_opened_attachments_now);
        }
        app.refresh_folders();
        if app.accounts.is_empty() && !demo {
            app.page = Page::Setup;
            app.wizard = Some(Wizard::default());
        }
        if live && !app.settings.lock_hash.is_empty() {
            app.locked = true;
        }
        app
    }

    // ------------------------------------------------------------------ data

    pub(crate) fn refresh_folders(&mut self) {
        self.accounts = self.store.accounts();
        self.folders.clear();
        for a in &self.accounts {
            self.folders.insert(a.id, self.store.folders(a.id));
        }
    }

    pub(crate) fn account(&self, id: i64) -> Option<&Account> {
        self.accounts.iter().find(|a| a.id == id)
    }

    pub(crate) fn folder(&self, id: i64) -> Option<&Folder> {
        self.folders.values().flatten().find(|f| f.id == id)
    }

    pub(crate) fn reload_list(&mut self) {
        let view = match &self.view {
            View::Search(_) if self.search.trim().is_empty() => View::Unified(Role::Inbox),
            v => v.clone(),
        };
        let threads = self.settings.threads && !matches!(view, View::Search(_));
        self.list = self.store.list(&view, self.quick, threads, self.list_limit);
        // Keep the selection on rows that still exist.
        let ids: HashSet<i64> = self.list.iter().map(|s| s.id).collect();
        let thread_of: HashMap<i64, i64> = self.list.iter().map(|s| (s.thread_id, s.id)).collect();
        let mut sel = Vec::new();
        for id in &self.selected {
            if ids.contains(id) {
                sel.push(*id);
            } else if let Some(t) = self.store.summary(*id).map(|s| s.thread_id) {
                // The conversation's newest message changed: follow it.
                if let Some(nid) = thread_of.get(&t) {
                    sel.push(*nid);
                }
            }
        }
        self.selected = sel;
        self.cursor = self.selected.first().and_then(|id| self.list.iter().position(|s| s.id == *id));
        self.list_dirty = false;
    }

    pub(crate) fn set_view(&mut self, view: View) {
        if self.view != view {
            self.view = view;
            self.selected.clear();
            self.cursor = None;
            self.reader.clear();
            self.list_limit = 500;
            if let View::Folder(f) = self.view {
                if let (Some(e), Some(fo)) = (&self.engine, self.folder(f)) {
                    e.command(fo.account_id, Command::SyncFolder(f));
                }
            }
        }
        self.list_dirty = true;
        self.page = Page::Mail;
    }

    /// Selects one row and opens it in the reader.
    pub(crate) fn select_row(&mut self, index: usize) {
        let Some(s) = self.list.get(index) else { return };
        let id = s.id;
        self.selected = vec![id];
        self.cursor = Some(index);
        self.scroll_to_cursor = true;
        self.open_message(id);
    }

    pub(crate) fn open_message(&mut self, id: i64) {
        let threads = self.settings.threads && !matches!(self.view, View::Search(_));
        Reader::open(self, id, threads);
    }

    /// The ids an action applies to: whole conversations for thread rows.
    pub(crate) fn action_ids(&self) -> Vec<i64> {
        let threads = self.settings.threads && !matches!(self.view, View::Search(_));
        let mut ids = Vec::new();
        for id in &self.selected {
            let Some(row) = self.list.iter().find(|s| s.id == *id) else {
                ids.push(*id);
                continue;
            };
            if threads && row.count > 1 {
                // Archiving in the Inbox must leave copies in Archive, Sent or
                // All Mail alone.
                ids.extend(self.store.thread_in_view(&self.view, row.thread_id));
                ids.push(row.id);
            } else {
                ids.push(*id);
            }
        }
        ids.sort();
        ids.dedup();
        ids
    }

    /// After an action: refresh, tell the worker, select the next row.
    pub(crate) fn after_change(&mut self, removed: bool) {
        let next = if removed { self.cursor } else { None };
        self.refresh_folders();
        self.reload_list();
        if let Some(i) = next {
            if !self.list.is_empty() {
                let i = i.min(self.list.len() - 1);
                self.select_row(i);
            } else {
                self.reader.clear();
            }
        } else if let Some(id) = self.reader.focused {
            // Flags changed: show them.
            if self.store.summary(id).is_some() {
                self.reader.refresh_flags(&self.store);
            } else {
                self.reader.clear();
            }
        }
        if let Some(e) = &self.engine {
            e.command_all(Command::Flush);
        }
    }

    pub(crate) fn toast(&mut self, text: impl Into<String>) {
        self.toasts.push(Toast { text: text.into(), at: Instant::now(), error: false, undo: None });
    }

    pub(crate) fn error(&mut self, text: impl Into<String>) {
        self.toasts.push(Toast { text: text.into(), at: Instant::now(), error: true, undo: None });
    }

    pub(crate) fn toast_undo(&mut self, text: impl Into<String>, undo: Undo) {
        self.toasts.retain(|t| t.undo.is_none());
        self.toasts.push(Toast { text: text.into(), at: Instant::now(), error: false, undo: Some(undo) });
    }

    // ------------------------------------------------------------------ actions

    fn moves_of(&self, ids: &[i64]) -> Vec<(i64, i64)> {
        ids.iter().filter_map(|id| self.store.summary(*id).map(|s| (*id, s.folder_id))).collect()
    }

    pub(crate) fn do_archive(&mut self) {
        let ids = self.action_ids();
        if ids.is_empty() {
            return;
        }
        let before = self.moves_of(&ids);
        match crate::actions::archive(&self.store, &ids) {
            Ok(()) => self.toast_undo(plural(ids.len(), "message archived", "messages archived"), Undo::Move(before)),
            Err(e) => self.error(e),
        }
        self.after_change(true);
    }

    pub(crate) fn do_delete(&mut self, confirmed: bool) {
        let ids = self.action_ids();
        if ids.is_empty() {
            return;
        }
        if crate::actions::delete_is_permanent(&self.store, &ids) {
            self.modal = Some(Modal::ConfirmPermanentDelete(ids));
            return;
        }
        if self.settings.confirm_delete && !confirmed {
            self.modal = Some(Modal::ConfirmDelete(ids));
            return;
        }
        self.delete_ids(&ids);
    }

    pub(crate) fn do_delete_permanently(&mut self, confirmed: bool) {
        let ids = self.action_ids();
        if ids.is_empty() {
            return;
        }
        if !confirmed {
            self.modal = Some(Modal::ConfirmPermanentDelete(ids));
            return;
        }
        self.delete_permanently(&ids);
    }

    pub(crate) fn delete_permanently(&mut self, ids: &[i64]) {
        match crate::actions::expunge(&self.store, ids) {
            Ok(()) => self.toast(plural(ids.len(), "message deleted for good", "messages deleted for good")),
            Err(e) => self.error(e),
        }
        self.after_change(true);
    }

    pub(crate) fn delete_ids(&mut self, ids: &[i64]) {
        let before = self.moves_of(ids);
        // Deleting in Trash (or where there is no Trash) removes for good:
        // that needs its own confirmation.
        if crate::actions::delete_is_permanent(&self.store, ids) {
            self.modal = Some(Modal::ConfirmPermanentDelete(ids.to_vec()));
            return;
        }
        match crate::actions::delete(&self.store, ids) {
            Ok(()) => self.toast_undo(plural(ids.len(), "message moved to Trash", "messages moved to Trash"), Undo::Move(before)),
            Err(e) => self.error(e),
        }
        self.after_change(true);
    }

    pub(crate) fn do_junk(&mut self, junk: bool) {
        let ids = self.action_ids();
        if ids.is_empty() {
            return;
        }
        let before = self.moves_of(&ids);
        match crate::actions::mark_junk(&self.store, &ids, junk) {
            Ok(()) if junk => self.toast_undo(plural(ids.len(), "message marked as junk", "messages marked as junk"), Undo::Move(before)),
            Ok(()) => self.toast("Marked as not junk"),
            Err(e) => self.error(e),
        }
        self.after_change(true);
    }

    pub(crate) fn do_move(&mut self, ids: Vec<i64>, dest: i64) {
        let before = self.moves_of(&ids);
        let name = self.folder(dest).map(|f| f.name()).unwrap_or_default();
        match crate::actions::move_to(&self.store, &ids, dest) {
            Ok(()) => self.toast_undo(format!("Moved to {name}"), Undo::Move(before)),
            Err(e) => self.error(e),
        }
        self.after_change(true);
    }

    pub(crate) fn do_toggle_read(&mut self) {
        let ids = self.action_ids();
        let all_read = ids.iter().all(|id| self.store.summary(*id).is_some_and(|s| s.seen()));
        if let Err(e) = crate::actions::mark_read(&self.store, &ids, !all_read) {
            self.error(e);
        }
        self.reader.read_timer = None;
        self.after_change(false);
    }

    pub(crate) fn do_toggle_star(&mut self) {
        let ids = self.action_ids();
        let all = ids.iter().all(|id| self.store.summary(*id).is_some_and(|s| s.flagged()));
        // Starring a conversation stars its newest message only.
        let target: Vec<i64> = if all { ids } else { self.selected.clone() };
        if let Err(e) = crate::actions::star(&self.store, &target, !all) {
            self.error(e);
        }
        self.after_change(false);
    }

    pub(crate) fn do_tag(&mut self, keyword: &str, on: bool) {
        let ids = self.action_ids();
        if let Err(e) = crate::actions::set_tag(&self.store, &ids, keyword, on) {
            self.error(e);
        }
        self.after_change(false);
    }

    pub(crate) fn do_snooze(&mut self, ids: &[i64], until: i64) {
        match crate::actions::snooze(&self.store, ids, until) {
            Ok(()) => self.toast(format!("Snoozed until {}", crate::util::long_date(until, crate::sys::utc_offset_at(until)))),
            Err(e) => self.error(e),
        }
        self.after_change(true);
    }

    fn undo(&mut self, u: Undo) {
        match u {
            Undo::Send(id) => match crate::sync::cancel_send(&self.store, id) {
                Some(draft) if draft > 0 => {
                    if let Some(d) = crate::sync::load_draft(&self.store, draft) {
                        let c = Composer::from_draft(self, d, draft);
                        self.open_composer(c);
                        self.toast("Sending cancelled. The message is open again.");
                    }
                }
                Some(_) => self.toast("Sending cancelled."),
                None => self.error("Too late: the message was already sent."),
            },
            Undo::Move(list) => {
                match crate::actions::undo_move(&self.store, &list) {
                    Ok(()) => self.toast("Undone"),
                    Err(e) => self.error(e),
                }
                self.after_change(false);
            }
        }
    }

    pub(crate) fn check_mail(&mut self) {
        if let Some(e) = &self.engine {
            e.command_all(Command::SyncAll);
            self.toast("Checking for new mail…");
        } else if self.demo {
            self.toast("This is the demo: there is no server to check.");
        }
    }

    pub(crate) fn compose_new(&mut self) {
        if self.accounts.is_empty() {
            self.error("Add an account first.");
            return;
        }
        let account = self.current_account().unwrap_or(self.accounts[0].id);
        let c = Composer::new(self, account);
        self.open_composer(c);
    }

    /// Shows a composer. A message that was still being written is saved to
    /// Drafts first, never thrown away.
    pub(crate) fn open_composer(&mut self, c: Composer) {
        if let Some(mut old) = self.composer.take() {
            let written = old.dirty;
            if let Err(e) = old.save_now(&self.store) {
                self.composer = Some(old);
                self.error(format!("The message you were writing could not be saved, so it stays open: {e}"));
                return;
            }
            if written {
                self.toast("The message you were writing is in Drafts");
            }
        }
        self.composer = Some(c);
        self.page = Page::Mail;
    }

    /// The account of the current folder, or of the focused message.
    pub(crate) fn current_account(&self) -> Option<i64> {
        match &self.view {
            View::Folder(f) => self.folder(*f).map(|f| f.account_id),
            _ => self.reader.focused.and_then(|id| self.store.summary(id)).map(|s| s.account_id),
        }
    }

    pub(crate) fn handle_args(&mut self, args: Vec<String>) {
        let mut i = 0;
        let mut compose: Option<crate::mailto::Mailto> = None;
        while i < args.len() {
            let a = &args[i];
            if a.to_ascii_lowercase().starts_with("mailto:") {
                compose = crate::mailto::parse_mailto(a);
            } else if a == "--compose" {
                let mut m = crate::mailto::Mailto::default();
                // --compose [to=...] [subject=...] [body=...] or a mailto: URL.
                while let Some(next) = args.get(i + 1) {
                    if next.starts_with("--") {
                        break;
                    }
                    i += 1;
                    if next.to_ascii_lowercase().starts_with("mailto:") {
                        if let Some(x) = crate::mailto::parse_mailto(next) {
                            m = x;
                        }
                    } else if let Some((k, v)) = next.split_once('=') {
                        match k.to_ascii_lowercase().as_str() {
                            "to" => m.to.extend(v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty())),
                            "cc" => m.cc.extend(v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty())),
                            "bcc" => m.bcc.extend(v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty())),
                            "subject" => m.subject = v.to_string(),
                            "body" => m.body = v.replace("\\n", "\n"),
                            _ => {}
                        }
                    } else if crate::util::looks_like_email(next) {
                        m.to.push(next.clone());
                    }
                }
                compose = Some(m);
            }
            i += 1;
        }
        if let Some(m) = compose {
            if self.accounts.is_empty() {
                self.error("Add an account first, then write the message.");
                return;
            }
            self.compose_new();
            if let Some(c) = &mut self.composer {
                c.draft.to = m.to.join(", ");
                c.draft.cc = m.cc.join(", ");
                c.draft.bcc = m.bcc.join(", ");
                c.show_cc = !m.cc.is_empty() || !m.bcc.is_empty();
                c.draft.subject = m.subject;
                if !m.body.is_empty() {
                    c.draft.text = format!("{}{}", m.body, c.draft.text);
                    c.draft.html = c.draft.html.as_ref().map(|h| format!("{}{h}", crate::html::text_to_html(&m.body)));
                }
                c.draft.in_reply_to = m.in_reply_to;
                c.reload_editor = true;
            }
        }
    }

    // ------------------------------------------------------------------ events

    fn handle_events(&mut self, ctx: &egui::Context) {
        let mut refresh = false;
        let mut new_mail: Vec<(i64, Vec<i64>)> = Vec::new();
        while let Ok(e) = self.events.try_recv() {
            match e {
                Event::Status { account, text } => {
                    let s = self.status.entry(account).or_default();
                    s.text = text;
                }
                Event::Progress { account, folder, done, total } => {
                    let s = self.status.entry(account).or_default();
                    s.text = format!("Downloading {folder}");
                    s.progress = Some((done, total));
                    refresh = true;
                }
                Event::Synced { account } => {
                    let s = self.status.entry(account).or_default();
                    s.text.clear();
                    s.error = None;
                    s.auth_error = false;
                    s.progress = None;
                    s.last_sync = Some(Instant::now());
                    refresh = true;
                }
                Event::NewMail { account, ids } => {
                    new_mail.push((account, ids));
                    refresh = true;
                }
                Event::Error { account, message, auth } => {
                    let s = self.status.entry(account).or_default();
                    s.error = Some(message);
                    s.auth_error = auth;
                    s.progress = None;
                    // Nothing is being checked any more.
                    s.text.clear();
                }
                Event::BodyReady { id } => {
                    self.body_loaded(id);
                    refresh = true;
                }
                Event::BodyFailed { id, message } => {
                    if self.reader.focused == Some(id) {
                        self.reader.body_error = Some(message);
                    }
                }
                Event::Sent { subject, .. } => {
                    self.toast(format!("Sent: {}", if subject.is_empty() { "(no subject)" } else { &subject }));
                    if let Some(e) = &self.engine {
                        e.command_all(Command::Flush);
                    }
                    refresh = true;
                }
                Event::Notice { message } => {
                    self.error(message);
                    refresh = true;
                }
                Event::SendFailed { subject, message, retry, .. } => {
                    if retry {
                        self.toast(format!("\"{subject}\" is not sent yet: {message}. MailForge keeps trying."));
                    } else {
                        self.error(format!("Could not send \"{subject}\": {message}"));
                    }
                    refresh = true;
                }
                Event::SendUnsure { outbox, subject } => {
                    if self.modal.is_none() && self.asked_unsure.insert(outbox) {
                        self.modal = Some(Modal::MaybeSent { outbox, subject });
                    }
                    refresh = true;
                }
                Event::FolderRemoved { folder, kept, to, .. } => {
                    if kept > 0 {
                        self.toast(format!(
                            "The folder \"{folder}\" was deleted on the server. Its {} kept in Local folders > {}.",
                            plural(kept, "downloaded message is", "downloaded messages are"),
                            to.replace('/', " > ")
                        ));
                    }
                    refresh = true;
                }
                Event::Changed => refresh = true,
            }
        }
        if refresh {
            self.refresh_folders();
            self.list_dirty = true;
        }
        for (account, ids) in new_mail {
            self.notify_new_mail(account, &ids);
        }
        // Toast buttons and clicks.
        while let Ok(arg) = self.toast_rx.try_recv() {
            self.toast_action(ctx, &arg);
        }
        // Tray, second instance.
        while let Ok(e) = self.desktop_rx.try_recv() {
            match e {
                crate::desktop::DesktopEvent::Show => {}
                crate::desktop::DesktopEvent::Exit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                crate::desktop::DesktopEvent::Compose => {
                    crate::desktop::show_and_focus(self.hwnd);
                    self.compose_new();
                }
                crate::desktop::DesktopEvent::CheckMail => self.check_mail(),
                crate::desktop::DesktopEvent::Args(args) => {
                    crate::desktop::show_and_focus(self.hwnd);
                    self.handle_args(args);
                }
            }
        }
    }

    fn notify_new_mail(&mut self, account: i64, ids: &[i64]) {
        if !self.settings.notifications || ids.is_empty() {
            return;
        }
        let Some(n) = &self.notifier else { return };
        let news: Vec<Summary> = ids
            .iter()
            .rev()
            .filter_map(|id| self.store.summary(*id))
            .filter(|s| !self.settings.notify_contacts_only || crate::contacts::find_by_email(&self.store, &s.from_addr).is_some())
            .collect();
        if news.is_empty() {
            return;
        }
        if self.locked {
            // Locked: who writes and what about is nobody else's business.
            let _ = n.show(&crate::notify::Toast {
                title: plural(news.len(), "new message", "new messages"),
                body: "MailForge is locked.".into(),
                tag: "locked".into(),
                actions: vec![],
            });
            crate::desktop::flash_taskbar(self.hwnd);
            return;
        }
        for (shown, s) in news.iter().enumerate() {
            let id = s.id;
            if shown == 3 {
                let more = news.len() - 3;
                let _ = n.show(&crate::notify::Toast {
                    title: plural(more, "more new message", "more new messages"),
                    body: self.account(account).map(|a| a.name.clone()).unwrap_or_default(),
                    tag: "more".into(),
                    actions: vec![],
                });
                break;
            }
            let _ = n.show(&crate::notify::Toast {
                title: s.sender().to_string(),
                body: format!("{}\n{}", s.subject, s.snippet),
                tag: id.to_string(),
                actions: vec![("Mark as read".into(), format!("read:{id}")), ("Archive".into(), format!("archive:{id}")), ("Delete".into(), format!("delete:{id}"))],
            });
        }
        if let Some(d) = &self.desktop {
            let _ = d;
            crate::desktop::flash_taskbar(self.hwnd);
        }
    }

    fn toast_action(&mut self, ctx: &egui::Context, arg: &str) {
        let (what, id) = arg.split_once(':').unwrap_or((arg, ""));
        let id: i64 = id.parse().unwrap_or(0);
        if self.locked && what != "open" {
            crate::desktop::show_and_focus(self.hwnd);
            return;
        }
        match what {
            "open" if id > 0 => {
                crate::desktop::show_and_focus(self.hwnd);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                if let Some(s) = self.store.summary(id) {
                    self.set_view(View::Folder(s.folder_id));
                    self.reload_list();
                    if let Some(i) = self.list.iter().position(|r| r.id == id || r.thread_id == s.thread_id) {
                        self.select_row(i);
                    }
                }
            }
            "open" => crate::desktop::show_and_focus(self.hwnd),
            "read" => {
                let r = crate::actions::mark_read(&self.store, &[id], true);
                self.toast_done(r);
            }
            "archive" => {
                let r = crate::actions::archive(&self.store, &[id]);
                self.toast_done(r);
            }
            "delete" => {
                let r = crate::actions::delete(&self.store, &[id]);
                self.toast_done(r);
            }
            _ => {}
        }
    }

    /// After a button in a notification.
    fn toast_done(&mut self, r: Result<(), String>) {
        if let Err(e) = r {
            self.error(e);
        }
        self.after_change(false);
    }

    // ------------------------------------------------------------------ keyboard

    fn shortcuts(&mut self, ctx: &egui::Context) {
        if self.locked || self.modal.is_some() {
            if self.modal.is_some() && ctx.input(|i| i.key_pressed(Key::Escape)) {
                self.modal = None;
            }
            return;
        }
        let typing = ctx.wants_keyboard_input() || self.web.editor_focused();
        let cmd = |k: Key| ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, k));
        let cmd_shift = |k: Key| ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND | Modifiers::SHIFT, k));
        let plain = |k: Key| !typing && ctx.input_mut(|i| i.consume_key(Modifiers::NONE, k));
        let shift = |k: Key| !typing && ctx.input_mut(|i| i.consume_key(Modifiers::SHIFT, k));

        if cmd(Key::N) || (self.composer.is_none() && plain(Key::N)) {
            self.compose_new();
        }
        if cmd(Key::Comma) {
            self.page = Page::Settings;
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F5)) {
            self.check_mail();
        }
        if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F1)) || (!typing && ctx.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Text(t) if t == "?")))) {
            self.modal = Some(Modal::Shortcuts);
        }
        if self.composer.is_some() {
            // The composer handles its own keys (send, save, close).
            return;
        }
        if cmd(Key::F) || plain(Key::Slash) {
            self.focus_search = true;
        }
        if self.page != Page::Mail {
            if plain(Key::Escape) {
                self.page = Page::Mail;
            }
            return;
        }
        let has_sel = !self.selected.is_empty();
        if cmd_shift(Key::R) || (has_sel && shift(Key::R)) {
            self.reply(true);
        } else if cmd(Key::R) || (has_sel && plain(Key::R)) {
            self.reply(false);
        }
        if cmd(Key::L) || (has_sel && plain(Key::F)) {
            self.forward();
        }
        if has_sel && (plain(Key::Delete) || plain(Key::Backspace) || plain(Key::D)) {
            self.do_delete(false);
        }
        if has_sel && (shift(Key::Delete)) {
            self.do_delete_permanently(false);
        }
        if has_sel && plain(Key::E) {
            self.do_archive();
        }
        if has_sel && cmd_shift(Key::J) {
            self.do_junk(true);
        }
        if has_sel && (plain(Key::S) || cmd_shift(Key::S)) {
            self.do_toggle_star();
        }
        if has_sel && (plain(Key::U) || cmd(Key::Q)) {
            self.do_toggle_read();
        }
        if has_sel && plain(Key::B) {
            self.modal = Some(Modal::Snooze(self.action_ids()));
        }
        if has_sel && plain(Key::T) {
            self.modal = Some(Modal::NewTag { ids: self.action_ids(), name: String::new() });
        }
        if cmd(Key::P) {
            self.reader.print(&mut self.web);
        }
        if cmd(Key::U) {
            self.reader.show_source = !self.reader.show_source;
            self.reader.dirty = true;
        }
        if cmd(Key::Z) {
            if let Some(i) = self.toasts.iter().rposition(|t| t.undo.is_some()) {
                let t = self.toasts.remove(i);
                if let Some(u) = t.undo {
                    self.undo(u);
                }
            }
        }
        if cmd(Key::A) && !typing {
            self.selected = self.list.iter().map(|s| s.id).collect();
            self.reader.clear();
        }
        let down = plain(Key::J) || plain(Key::ArrowDown);
        let up = plain(Key::K) || plain(Key::ArrowUp);
        if down || up {
            let n = self.list.len();
            if n > 0 {
                let i = match self.cursor {
                    Some(c) if down => (c + 1).min(n - 1),
                    Some(c) => c.saturating_sub(1),
                    None => 0,
                };
                self.select_row(i);
            }
        }
        if plain(Key::Home) && !self.list.is_empty() {
            self.select_row(0);
        }
        if plain(Key::End) && !self.list.is_empty() {
            self.select_row(self.list.len() - 1);
        }
        if plain(Key::Escape) {
            if self.reader.focused.is_some() && self.settings.layout == Layout::ListOnly {
                self.reader.clear();
            } else if !self.search.is_empty() {
                self.search.clear();
                self.set_view(View::Unified(Role::Inbox));
            } else {
                self.selected.clear();
                self.reader.clear();
            }
        }
        if plain(Key::Enter) && self.settings.layout == Layout::ListOnly {
            if let Some(c) = self.cursor {
                self.select_row(c);
            }
        }
    }

    pub(crate) fn reply(&mut self, all: bool) {
        let Some(id) = self.reader.focused.or_else(|| self.selected.first().copied()) else { return };
        if let Some(c) = Composer::reply(self, id, all) {
            self.open_composer(c);
        }
    }

    pub(crate) fn forward(&mut self) {
        let Some(id) = self.reader.focused.or_else(|| self.selected.first().copied()) else { return };
        if let Some(c) = Composer::forward(self, id) {
            self.open_composer(c);
        }
    }

    // ------------------------------------------------------------------ layout

    fn top_bar(&mut self, ctx: &egui::Context) {
        let p = theme::pal_ctx(ctx);
        egui::TopBottomPanel::top("top")
            .exact_height(52.0)
            .frame(Frame::new().fill(p.rail).inner_margin(Margin::symmetric(12, 8)).stroke(Stroke::new(1.0f32, p.border)))
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    if let Some(logo) = &self.logo {
                        ui.add(egui::Image::new(logo).fit_to_exact_size(vec2(26.0, 26.0)));
                    }
                    ui.label(RichText::new("MailForge").font(semibold(17.0)));
                    if self.demo {
                        widgets::badge(ui, "demo", p.warn);
                    }
                    ui.add_space(18.0);
                    if widgets::primary_button(ui, &Icon::EDIT.with("New message"), !self.accounts.is_empty()).on_hover_text("Ctrl+N").clicked() {
                        self.compose_new();
                    }
                    ui.add_space(10.0);
                    // Search box.
                    let width = (ui.available_width() - 260.0).clamp(200.0, 560.0);
                    let hint = "Search mail   (from:  to:  subject:  has:attachment  is:unread  after:2026-01)";
                    let resp = ui.add_sized(
                        vec2(width, 32.0),
                        egui::TextEdit::singleline(&mut self.search).hint_text(hint).margin(Margin::symmetric(10, 7)).id(egui::Id::new("search")),
                    );
                    if self.focus_search {
                        resp.request_focus();
                        self.focus_search = false;
                    }
                    if resp.changed() {
                        if self.search.trim().is_empty() {
                            if matches!(self.view, View::Search(_)) {
                                self.set_view(View::Unified(Role::Inbox));
                            }
                        } else {
                            self.view = View::Search(self.search.clone());
                            self.selected.clear();
                            self.reader.clear();
                            self.list_dirty = true;
                            self.page = Page::Mail;
                        }
                    }
                    if !self.search.trim().is_empty() && widgets::icon_button(ui, Icon::PIN, "Save this search").clicked() {
                        self.modal = Some(Modal::SaveSearch { name: String::new(), query: self.search.clone() });
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if widgets::icon_button(ui, Icon::SETTINGS, "Settings (Ctrl+,)").clicked() {
                            self.page = if self.page == Page::Settings { Page::Mail } else { Page::Settings };
                        }
                        if widgets::icon_button(ui, Icon::PEOPLE, "Contacts").clicked() {
                            self.page = if self.page == Page::Contacts { Page::Mail } else { Page::Contacts };
                        }
                        if widgets::icon_button(ui, Icon::KEYBOARD, "Keyboard shortcuts (F1)").clicked() {
                            self.modal = Some(Modal::Shortcuts);
                        }
                        let busy = self.status.values().any(|s| !s.text.is_empty());
                        let r = widgets::icon_button(ui, Icon::SYNC, if busy { "Checking mail…" } else { "Check mail (F5)" });
                        if busy {
                            let c = r.rect.center();
                            let t = ui.input(|i| i.time) as f32;
                            ui.painter().circle_filled(c + vec2(9.0 * t.cos(), 9.0 * t.sin()), 2.0, p.accent);
                            ui.ctx().request_repaint_after(Duration::from_millis(50));
                        }
                        if r.clicked() {
                            self.check_mail();
                        }
                        let out = crate::sync::outbox(&self.store);
                        if !out.is_empty() {
                            let failed = out.iter().any(|o| o.status == "failed");
                            let label = format!("{}  {}", Icon::OUTBOX.glyph(), out.len());
                            let b = egui::Button::new(RichText::new(label).color(if failed { p.danger } else { p.muted })).frame(false);
                            if ui.add(b).on_hover_text("Outbox: messages waiting to be sent").clicked() {
                                self.modal = Some(Modal::Outbox);
                            }
                        }
                    });
                });
            });
    }

    fn status_bar(&mut self, ctx: &egui::Context) {
        let p = theme::pal_ctx(ctx);
        let mut errors: Vec<(i64, String, bool)> = Vec::new();
        for (id, s) in &self.status {
            if let Some(e) = &s.error {
                errors.push((*id, e.clone(), s.auth_error));
            }
        }
        if errors.is_empty() {
            return;
        }
        egui::TopBottomPanel::bottom("status").frame(Frame::new().fill(p.card).inner_margin(Margin::symmetric(12, 6)).stroke(Stroke::new(1.0f32, p.border))).show(ctx, |ui| {
            for (id, e, auth) in errors {
                let name = self.account(id).map(|a| a.name.clone()).unwrap_or_default();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(Icon::WARNING.glyph()).color(p.warn));
                    ui.label(RichText::new(format!("{name}: {}", crate::util::ellipsize(&e, 160))).color(p.muted));
                    if auth && ui.link("Update the password or sign in again").clicked() {
                        self.page = Page::Settings;
                        self.settings_tab = SettingsTab::Accounts;
                        self.pages.edit_account = Some(id);
                    }
                    if ui.link("Try again").clicked() {
                        if let (Some(engine), Some(a)) = (&self.engine, self.account(id)) {
                            engine.restart_account(a);
                        }
                        if let Some(s) = self.status.get_mut(&id) {
                            s.error = None;
                        }
                    }
                });
            }
        });
    }

    fn mail_page(&mut self, ctx: &egui::Context) {
        let p = theme::pal_ctx(ctx);
        egui::SidePanel::left("folders")
            .resizable(true)
            .default_width(self.settings.folder_pane_width)
            .width_range(170.0..=360.0)
            .frame(Frame::new().fill(p.rail).inner_margin(Margin::symmetric(6, 8)))
            .show(ctx, |ui| {
                self.settings.folder_pane_width = ui.available_width() + 12.0;
                self.folder_pane(ui);
            });
        let composing = self.composer.is_some();
        let layout = self.settings.layout;
        let reading = self.reader.focused.is_some() || composing;
        match layout {
            Layout::ThreePane => {
                egui::SidePanel::left("list")
                    .resizable(true)
                    .default_width(self.settings.list_width)
                    .width_range(280.0..=720.0)
                    .frame(Frame::new().fill(p.bg).inner_margin(Margin::symmetric(0, 0)))
                    .show(ctx, |ui| {
                        self.settings.list_width = ui.available_width();
                        self.list_pane(ui);
                    });
                egui::CentralPanel::default().frame(Frame::new().fill(p.card)).show(ctx, |ui| {
                    if composing {
                        self.composer_ui(ui);
                    } else {
                        self.reader_pane(ui);
                    }
                });
            }
            Layout::Stacked => {
                if !composing {
                    egui::TopBottomPanel::top("list-top")
                        .resizable(true)
                        .default_height(300.0)
                        .height_range(140.0..=600.0)
                        .frame(Frame::new().fill(p.bg))
                        .show(ctx, |ui| self.list_pane(ui));
                }
                egui::CentralPanel::default().frame(Frame::new().fill(p.card)).show(ctx, |ui| {
                    if composing {
                        self.composer_ui(ui);
                    } else {
                        self.reader_pane(ui);
                    }
                });
            }
            Layout::ListOnly => {
                egui::CentralPanel::default().frame(Frame::new().fill(if reading { p.card } else { p.bg })).show(ctx, |ui| {
                    if composing {
                        self.composer_ui(ui);
                    } else if reading {
                        if ui.add(egui::Button::new(Icon::BACK.with("Back to the list")).frame(false)).clicked() {
                            self.reader.clear();
                        }
                        self.reader_pane(ui);
                    } else {
                        self.list_pane(ui);
                    }
                });
            }
        }
    }

    fn toasts_ui(&mut self, ctx: &egui::Context) {
        self.toasts.retain(|t| t.at.elapsed() < Duration::from_secs(if t.undo.is_some() || t.error { 9 } else { 4 }));
        if self.toasts.is_empty() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(500));
        let p = theme::pal_ctx(ctx);
        let mut run_undo = None;
        let mut close = None;
        egui::Area::new(egui::Id::new("toasts")).anchor(egui::Align2::CENTER_BOTTOM, vec2(0.0, -24.0)).order(egui::Order::Foreground).show(ctx, |ui| {
            for (i, t) in self.toasts.iter().enumerate().rev().take(3) {
                Frame::new()
                    .fill(if p.dark { egui::Color32::from_rgb(0x22, 0x2c, 0x34) } else { egui::Color32::from_rgb(0x1f, 0x29, 0x33) })
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(16, 10))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let color = if t.error { egui::Color32::from_rgb(0xff, 0x9b, 0x91) } else { egui::Color32::WHITE };
                            ui.label(RichText::new(crate::util::ellipsize(&t.text, 140)).color(color));
                            if let Some(u) = &t.undo {
                                if ui.add(egui::Button::new(RichText::new("Undo").font(semibold(14.0)).color(super::theme::TEAL)).frame(false)).clicked() {
                                    run_undo = Some(u.clone());
                                    close = Some(i);
                                }
                            }
                            if ui.add(egui::Button::new(RichText::new(Icon::CLOSE.glyph()).color(egui::Color32::GRAY)).frame(false)).clicked() {
                                close = Some(i);
                            }
                        });
                    });
                ui.add_space(6.0);
            }
        });
        if let Some(i) = close {
            self.toasts.remove(i);
        }
        if let Some(u) = run_undo {
            self.undo(u);
        }
    }

    fn lock_screen(&mut self, ctx: &egui::Context) {
        let p = theme::pal_ctx(ctx);
        egui::CentralPanel::default().frame(Frame::new().fill(p.bg)).show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(ui.available_height() * 0.28);
                if let Some(logo) = &self.logo {
                    ui.add(egui::Image::new(logo).fit_to_exact_size(vec2(72.0, 72.0)));
                }
                ui.add_space(8.0);
                ui.label(RichText::new("MailForge is locked").font(semibold(22.0)));
                ui.label(RichText::new("Enter your MailForge password to continue.").color(p.muted));
                ui.add_space(12.0);
                let r = ui.add_sized(vec2(280.0, 34.0), egui::TextEdit::singleline(&mut self.unlock_text).password(true).hint_text("Password"));
                // Looked at before the field takes the focus back.
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                r.request_focus();
                if !self.unlock_error.is_empty() {
                    ui.label(RichText::new(&self.unlock_error).color(p.danger));
                }
                ui.add_space(8.0);
                if widgets::primary_button(ui, "Unlock", true).clicked() || enter {
                    let now = crate::util::now_ms() as u64;
                    match self.lock.try_unlock(&self.unlock_text, &self.settings.lock_hash, now) {
                        Ok(()) => {
                            self.locked = false;
                            self.unlock_error.clear();
                            self.last_activity = Instant::now();
                        }
                        Err(e) => self.unlock_error = e,
                    }
                    self.unlock_text.clear();
                }
            });
        });
    }

    fn handle_screenshot(&mut self, ctx: &egui::Context) {
        let Some(shot) = &mut self.shot else { return };
        ctx.request_repaint();
        shot.frames += 1;
        if shot.frames == 1 {
            ctx.set_pixels_per_point(1.0);
        }
        if shot.frames == 3 {
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(vec2(1280.0, 800.0)));
        }
        let image = ctx.input(|i| {
            i.events.iter().find_map(|e| match e {
                egui::Event::Screenshot { image, .. } => Some(image.clone()),
                _ => None,
            })
        });
        if let Some(image) = image {
            let [w, h] = image.size;
            if let Some(parent) = shot.path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(e) = image::save_buffer(&shot.path, image.as_raw(), w as u32, h as u32, image::ColorType::Rgba8) {
                eprintln!("screenshot failed: {e}");
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            self.shot = None;
            return;
        }
        if !shot.requested && shot.frames > 50 {
            shot.requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
        }
    }

    /// Sets up the view named on the command line (screenshots).
    fn apply_view_name(&mut self) {
        let Some(name) = self.view_name.take() else { return };
        let first_inbox = self.accounts.first().and_then(|a| self.store.folder_by_role(a.id, Role::Inbox)).map(|f| f.id);
        let open = |app: &mut App, subject_part: &str| {
            app.reload_list();
            if let Some(i) = app.list.iter().position(|s| s.subject.contains(subject_part)) {
                app.select_row(i);
            }
        };
        match name.as_str() {
            "kurdish" => open(self, "کۆبوونەوە"),
            "arabic" => open(self, "تقرير"),
            "invite" => open(self, "Design review"),
            "phishing" => open(self, "mailbox will be closed"),
            "newsletter" => {
                if let Some(f) = self.accounts.first().and_then(|a| self.store.folder_by_path(a.id, "Newsletters")) {
                    self.set_view(View::Folder(f.id));
                    open(self, "calmer");
                }
            }
            "compose" => {
                open(self, "Q3 launch plan");
                self.reply(true);
            }
            "send-later" => {
                open(self, "Q3 launch plan");
                self.reply(true);
                self.modal = Some(Modal::SendAt);
            }
            "snooze" => {
                open(self, "Q3 launch plan");
                self.modal = Some(Modal::Snooze(self.action_ids()));
            }
            "settings" => self.page = Page::Settings,
            "contacts" => {
                self.page = Page::Contacts;
                if let Some(e) = crate::contacts::list(&self.store).into_iter().find(|e| e.contact.full_name.starts_with("Omar")) {
                    self.pages.contact = Some((e.id, e.contact.clone(), e.contact.emails.join(", "), e.contact.phones.join(", ")));
                }
            }
            "setup" => {
                self.page = Page::Setup;
                self.wizard = Some(Wizard::demo());
            }
            "search" => {
                self.search = "launch has:attachment".into();
                self.view = View::Search(self.search.clone());
                self.list_dirty = true;
            }
            "stacked" => {
                self.settings.layout = Layout::Stacked;
                open(self, "Q3 launch plan");
            }
            "shortcuts" => {
                open(self, "Q3 launch plan");
                self.modal = Some(Modal::Shortcuts);
            }
            _ => {
                if let Some(f) = first_inbox {
                    let _ = f;
                }
                open(self, "Q3 launch plan");
            }
        }
    }

    fn auto_lock(&mut self, ctx: &egui::Context) {
        if self.settings.lock_hash.is_empty() || self.settings.lock_minutes == 0 || self.locked {
            return;
        }
        if ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving()) {
            self.last_activity = Instant::now();
        }
        let idle_ms = crate::applock::idle_ms();
        let limit = self.settings.lock_minutes as u64 * 60_000;
        if self.last_activity.elapsed().as_millis() as u64 > limit && idle_ms > limit {
            self.locked = true;
        }
        ctx.request_repaint_after(Duration::from_secs(30));
    }

    fn periodic(&mut self) {
        if self.snooze_check.elapsed() > Duration::from_secs(30) {
            self.snooze_check = Instant::now();
            // A message that may already have been sent waits for an answer.
            if self.modal.is_none() {
                if let Some(o) = crate::sync::outbox(&self.store).into_iter().find(|o| o.status == "ask" && !self.asked_unsure.contains(&o.id)) {
                    self.asked_unsure.insert(o.id);
                    self.modal = Some(Modal::MaybeSent { outbox: o.id, subject: o.subject });
                }
            }
            let woke = self.store.wake_snoozed(crate::util::now());
            if !woke.is_empty() {
                self.toast(plural(woke.len(), "snoozed message is back", "snoozed messages are back"));
                self.list_dirty = true;
                self.refresh_folders();
            }
        }
        // Unread count for the tray and the title.
        let unread: i64 = self.folders.values().flatten().filter(|f| f.role == Role::Inbox).map(|f| f.unread).sum();
        if unread != self.last_tray_unread {
            self.last_tray_unread = unread;
            if let Some(d) = &self.desktop {
                d.set_tray_tooltip(&if unread > 0 { format!("MailForge: {unread} unread") } else { "MailForge".into() });
                d.set_tray_badge(unread.max(0) as u32);
            }
        }
    }

    /// Keeps the window's place and size for the next start.
    fn remember_window(&mut self, ctx: &egui::Context) {
        if self.demo || !crate::desktop::is_visible(self.hwnd) {
            return;
        }
        let v = ctx.input(|i| i.viewport().clone());
        if v.minimized == Some(true) || v.fullscreen == Some(true) {
            return;
        }
        self.settings.maximized = v.maximized == Some(true);
        if self.settings.maximized {
            return;
        }
        if let (Some(outer), Some(inner)) = (v.outer_rect, v.inner_rect) {
            if inner.width() >= 400.0 && inner.height() >= 300.0 {
                self.settings.window = Some([outer.min.x, outer.min.y, inner.width(), inner.height()]);
            }
        }
    }

    pub(crate) fn save_settings(&mut self) {
        if !self.demo {
            if let Err(e) = self.settings.save(&self.store.dir) {
                self.error(e);
            }
        }
    }
}

pub(crate) fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        crate::desktop::frame_started();
        self.overlay = false;
        self.web.begin_frame();
        if self.first_frame {
            self.first_frame = false;
            if self.started_hidden {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
            let args = std::mem::take(&mut self.pending_args);
            self.handle_args(args);
        }
        self.handle_screenshot(ctx);
        self.handle_events(ctx);
        self.web_events();
        self.auto_lock(ctx);
        self.periodic();
        self.poll_job();
        self.remember_window(ctx);
        if self.view_name.is_some() && !self.list.is_empty() || (self.view_name.is_some() && self.shot.as_ref().is_some_and(|s| s.frames > 2)) {
            self.apply_view_name();
        }
        if self.list_dirty {
            self.reload_list();
        }
        if self.locked {
            self.lock_screen(ctx);
            self.web.end_frame(true);
            return;
        }
        self.shortcuts(ctx);
        self.reader.tick(&self.store, &self.settings, ctx);
        if self.reader.flags_changed {
            self.reader.flags_changed = false;
            self.refresh_folders();
            self.list_dirty = true;
        }
        self.top_bar(ctx);
        self.status_bar(ctx);
        match self.page {
            Page::Mail => self.mail_page(ctx),
            Page::Settings => self.settings_page(ctx),
            Page::Contacts => self.contacts_page(ctx),
            Page::Setup => self.setup_page(ctx),
        }
        self.modals(ctx);
        self.toasts_ui(ctx);
        if ctx.memory(|m| m.any_popup_open()) || self.modal.is_some() {
            self.overlay = true;
        }
        let hide = self.overlay || self.page != Page::Mail;
        self.web.end_frame(hide);
        // Close: to the tray, or for real.
        if ctx.input(|i| i.viewport().close_requested()) && !self.quitting && self.settings.close_to_tray && self.settings.tray && self.desktop.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            crate::desktop::hide_window(self.hwnd);
        }
        if self.composer.as_ref().is_some_and(|c| c.dirty) {
            ctx.request_repaint_after(Duration::from_secs(2));
        }
    }

    fn raw_input_hook(&mut self, _ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        if self.shot.is_some() {
            raw_input.events.retain(|e| !matches!(e, egui::Event::PointerMoved(_) | egui::Event::MouseMoved(_) | egui::Event::PointerButton { .. } | egui::Event::MouseWheel { .. }));
            raw_input.events.push(egui::Event::PointerGone);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(c) = &mut self.composer {
            if let Err(e) = c.save_now(&self.store) {
                crate::sys::message_box("MailForge", &format!("The message you were writing could not be saved.\n\n{e}"));
            }
        }
        if !self.demo {
            let _ = self.settings.save(&self.store.dir);
        }
        self.web.close();
        if let Some(e) = &self.engine {
            e.shutdown();
        }
        self.desktop = None;
        let _ = (&self.desktop_tx, &self.toast_tx);
    }
}

/// A colour for a tag, stored as 0xRRGGBB.
pub(crate) fn tag_color(c: u32) -> Color32 {
    Color32::from_rgb((c >> 16) as u8, (c >> 8) as u8, c as u8)
}

/// A stable colour for a sender's initials.
pub(crate) fn avatar_color(email: &str) -> Color32 {
    let h = email.bytes().fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(b as u32));
    let [r, g, b] = crate::account::ACCOUNT_COLORS[(h as usize) % crate::account::ACCOUNT_COLORS.len()];
    Color32::from_rgb(r, g, b)
}

pub(crate) fn initials(name: &str) -> String {
    let words: Vec<&str> = name.split(|c: char| c.is_whitespace() || c == '@' || c == '.').filter(|w| !w.is_empty()).collect();
    let mut s: String = words.iter().take(2).filter_map(|w| w.chars().next()).collect();
    if s.is_empty() {
        s.push('?');
    }
    s.to_uppercase()
}

#[allow(dead_code)]
fn _unused(p: &super::theme::Palette) -> Color32 {
    pal_dummy(p)
}

#[allow(dead_code)]
fn pal_dummy(p: &super::theme::Palette) -> Color32 {
    p.accent
}

#[allow(dead_code)]
fn _pal(ui: &egui::Ui) -> super::theme::Palette {
    pal(ui)
}
