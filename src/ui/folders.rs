//! The folder pane: unified views, accounts and their folders, tags and
//! saved searches. Messages can be dropped on folders.

use super::app::{tag_color, App, Modal, Page};
use super::theme::{pal, regular, semibold, Icon};
use crate::store::{Role, View};
use eframe::egui::{self, vec2, Align2, Color32, CornerRadius, RichText, Sense, Ui};

/// Payload of a drag from the message list.
#[derive(Clone, Debug)]
pub(crate) struct DraggedMessages(pub Vec<i64>);

fn role_icon(role: Role) -> Icon {
    match role {
        Role::Inbox => Icon::INBOX,
        Role::Sent => Icon::SEND,
        Role::Drafts => Icon::DRAFT,
        Role::Trash => Icon::DELETE,
        Role::Junk => Icon::JUNK,
        Role::Archive => Icon::ARCHIVE,
        Role::All => Icon::MAIL,
        Role::Flagged => Icon::STAR,
        Role::Templates => Icon::TEMPLATE,
        Role::Outbox => Icon::OUTBOX,
        Role::Other => Icon::FOLDER,
    }
}

impl App {
    /// One row of the pane. Returns the response (for menus and drops).
    fn nav_row(&mut self, ui: &mut Ui, icon: Icon, label: &str, count: i64, active: bool, indent: f32, color: Option<Color32>) -> egui::Response {
        let p = pal(ui);
        let h = 30.0;
        let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::click());
        let fill = if active {
            p.selected
        } else if resp.hovered() {
            p.hover
        } else {
            Color32::TRANSPARENT
        };
        ui.painter().rect_filled(rect, CornerRadius::same(7), fill);
        let x = rect.left() + 10.0 + indent;
        let icon_color = color.unwrap_or(if active { p.accent } else { p.muted });
        ui.painter().text(egui::pos2(x, rect.center().y), Align2::LEFT_CENTER, icon.glyph(), regular(15.0), icon_color);
        let text_rect = egui::Rect::from_min_max(egui::pos2(x + 24.0, rect.top()), egui::pos2(rect.right() - 40.0, rect.bottom()));
        let font_bold = count > 0;
        if super::bidi::needs_native(label) {
            super::bidi::paint(ui, text_rect, label, 14.0, font_bold, p.text, false);
        } else {
            super::widgets::text_in(ui, text_rect, label, if font_bold { semibold(14.0) } else { regular(14.0) }, if active { p.text } else { p.text });
        }
        if count > 0 {
            ui.painter().text(egui::pos2(rect.right() - 10.0, rect.center().y), Align2::RIGHT_CENTER, count.to_string(), semibold(12.5), if active { p.accent } else { p.muted });
        }
        resp
    }

    fn drop_target(&mut self, ui: &Ui, resp: &egui::Response, folder: i64) {
        if let Some(payload) = resp.dnd_hover_payload::<DraggedMessages>() {
            let p = pal(ui);
            ui.painter().rect_stroke(resp.rect, CornerRadius::same(7), egui::Stroke::new(1.5f32, p.accent), egui::StrokeKind::Inside);
            let _ = payload;
        }
        if let Some(payload) = resp.dnd_release_payload::<DraggedMessages>() {
            let ids = payload.0.clone();
            let same_account = self.folder(folder).map(|f| f.account_id);
            let ok: Vec<i64> = ids.into_iter().filter(|id| self.store.summary(*id).map(|s| s.account_id) == same_account).collect();
            if ok.is_empty() {
                self.error("Messages can only be moved to folders of the same account.");
            } else {
                self.do_move(ok, folder);
            }
        }
    }

    pub(crate) fn folder_pane(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            // Unified views.
            let unread_all: i64 = self.folders.values().flatten().filter(|f| f.role == Role::Inbox).map(|f| f.unread).sum();
            let views: [(Icon, &str, View, i64); 5] = [
                (Icon::INBOX, "All inboxes", View::Unified(Role::Inbox), unread_all),
                (Icon::MAIL, "Unread", View::Unread, 0),
                (Icon::STAR, "Starred", View::Starred, 0),
                (Icon::ATTACH, "With attachments", View::Attachments, 0),
                (Icon::SNOOZE, "Snoozed", View::Snoozed, 0),
            ];
            for (icon, label, view, count) in views {
                let active = self.view == view && self.page == Page::Mail;
                if self.nav_row(ui, icon, label, count, active, 0.0, None).clicked() {
                    self.search.clear();
                    self.set_view(view);
                }
            }
            let drafts = crate::sync::drafts(&self.store).len();
            if drafts > 0 {
                let r = self.nav_row(ui, Icon::DRAFT, "Unsent drafts", drafts as i64, false, 0.0, None);
                if r.clicked() {
                    self.pages.show_drafts = true;
                }
                r.on_hover_text("Drafts saved on this computer. They are also in each account's Drafts folder.");
            }
            ui.add_space(10.0);

            let accounts = self.accounts.clone();
            for a in &accounts {
                let collapsed = self.collapsed.contains(&a.id);
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::click());
                let [r, g, b] = a.color;
                ui.painter().circle_filled(egui::pos2(rect.left() + 12.0, rect.center().y), 4.5, Color32::from_rgb(r, g, b));
                let chevron = if collapsed { Icon::CHEVRON_RIGHT } else { Icon::CHEVRON_DOWN };
                ui.painter().text(egui::pos2(rect.right() - 8.0, rect.center().y), Align2::RIGHT_CENTER, chevron.glyph(), regular(10.0), p.faint);
                let name_rect = egui::Rect::from_min_max(egui::pos2(rect.left() + 24.0, rect.top()), egui::pos2(rect.right() - 60.0, rect.bottom()));
                super::widgets::text_in(ui, name_rect, &a.name.to_uppercase(), semibold(11.5), p.muted);
                if let Some(st) = self.status.get(&a.id) {
                    if st.error.is_some() {
                        ui.painter().text(egui::pos2(rect.right() - 24.0, rect.center().y), Align2::RIGHT_CENTER, Icon::WARNING.glyph(), regular(12.0), p.warn);
                    } else if let Some((d, t)) = st.progress {
                        ui.painter().text(egui::pos2(rect.right() - 24.0, rect.center().y), Align2::RIGHT_CENTER, format!("{}%", d * 100 / t.max(1)), regular(11.0), p.faint);
                    }
                }
                let resp = resp.on_hover_text(format!("{}\n{}", a.email(), self.status.get(&a.id).and_then(|s| s.error.clone()).unwrap_or_default()));
                if resp.clicked() {
                    if collapsed {
                        self.collapsed.remove(&a.id);
                    } else {
                        self.collapsed.insert(a.id);
                    }
                }
                resp.context_menu(|ui| {
                    if ui.button("New folder…").clicked() {
                        self.modal = Some(Modal::NewFolder { account: a.id, parent: None, name: String::new() });
                        ui.close_menu();
                    }
                    if ui.button("Check this account").clicked() {
                        if let Some(e) = &self.engine {
                            e.command(a.id, crate::sync::Command::SyncAll);
                        }
                        ui.close_menu();
                    }
                    if ui.button("Account settings…").clicked() {
                        self.page = Page::Settings;
                        self.settings_tab = super::app::SettingsTab::Accounts;
                        self.pages.edit_account = Some(a.id);
                        ui.close_menu();
                    }
                });
                if collapsed {
                    continue;
                }
                let folders = self.folders.get(&a.id).cloned().unwrap_or_default();
                let collapsed_paths: Vec<String> = folders.iter().filter(|f| self.collapsed.contains(&-f.id)).map(|f| format!("{}{}", f.path, f.delim)).collect();
                for f in &folders {
                    if collapsed_paths.iter().any(|cp| f.path.starts_with(cp.as_str())) {
                        continue;
                    }
                    let has_children = folders.iter().any(|c| c.id != f.id && !f.delim.is_empty() && c.path.starts_with(&format!("{}{}", f.path, f.delim)));
                    let active = self.view == View::Folder(f.id) && self.page == Page::Mail;
                    let count = match f.role {
                        Role::Drafts | Role::Sent | Role::Trash | Role::Junk | Role::Archive | Role::All => 0,
                        _ => f.unread,
                    };
                    let label = f.name();
                    let resp = self.nav_row(ui, role_icon(f.role), &label, count, active, f.depth() as f32 * 14.0, if f.noselect { Some(p.faint) } else { None });
                    if has_children {
                        let r = resp.rect;
                        let open = !self.collapsed.contains(&-f.id);
                        let chev = egui::Rect::from_center_size(egui::pos2(r.right() - 30.0, r.center().y), vec2(16.0, 16.0));
                        ui.painter().text(chev.center(), Align2::CENTER_CENTER, if open { Icon::CHEVRON_DOWN.glyph() } else { Icon::CHEVRON_RIGHT.glyph() }, regular(9.0), p.faint);
                        if resp.clicked() && resp.interact_pointer_pos().is_some_and(|pos| chev.expand(6.0).contains(pos)) {
                            if open {
                                self.collapsed.insert(-f.id);
                            } else {
                                self.collapsed.remove(&-f.id);
                            }
                            continue;
                        }
                    }
                    if resp.clicked() && !f.noselect {
                        self.search.clear();
                        self.set_view(View::Folder(f.id));
                    }
                    if !f.noselect {
                        self.drop_target(ui, &resp, f.id);
                    }
                    let fid = f.id;
                    let role = f.role;
                    resp.context_menu(|ui| {
                        if ui.button("New subfolder…").clicked() {
                            self.modal = Some(Modal::NewFolder { account: a.id, parent: Some(fid), name: String::new() });
                            ui.close_menu();
                        }
                        if role == Role::Other {
                            if ui.button("Rename…").clicked() {
                                self.modal = Some(Modal::RenameFolder { id: fid, name: label.clone() });
                                ui.close_menu();
                            }
                            if ui.button("Delete folder…").clicked() {
                                self.modal = Some(Modal::DeleteFolder(fid));
                                ui.close_menu();
                            }
                        }
                        if ui.button("Mark all as read").clicked() {
                            let ids: Vec<i64> = self.store.folder_message_ids(fid);
                            let _ = crate::actions::mark_read(&self.store, &ids, true);
                            self.after_change(false);
                            ui.close_menu();
                        }
                        if matches!(role, Role::Trash | Role::Junk) && ui.button(format!("Empty {}…", role.label())).clicked() {
                            self.modal = Some(Modal::EmptyFolder(fid));
                            ui.close_menu();
                        }
                        let syncing = self.folder(fid).is_some_and(|f| f.sync);
                        if ui.button(if syncing { "Stop checking this folder" } else { "Check this folder" }).clicked() {
                            let _ = self.store.set_folder_sync(fid, !syncing);
                            self.refresh_folders();
                            ui.close_menu();
                        }
                    });
                }
                ui.add_space(8.0);
            }

            // Tags.
            let tags = self.store.tags();
            if !tags.is_empty() {
                ui.add_space(4.0);
                ui.label(RichText::new("TAGS").font(semibold(11.5)).color(p.muted));
                for (kw, label, color) in tags {
                    let view = View::Tag(kw.clone());
                    let active = self.view == view;
                    let resp = self.nav_row(ui, Icon::TAG, &label, 0, active, 0.0, Some(tag_color(color)));
                    if resp.clicked() {
                        self.search.clear();
                        self.set_view(view);
                    }
                    resp.context_menu(|ui| {
                        if ui.button("Delete tag").clicked() {
                            self.store.delete_tag(&kw);
                            if self.view == View::Tag(kw.clone()) {
                                self.set_view(View::Unified(Role::Inbox));
                            }
                            ui.close_menu();
                        }
                    });
                }
            }
            let saved = self.store.saved_searches();
            if !saved.is_empty() {
                ui.add_space(8.0);
                ui.label(RichText::new("SAVED SEARCHES").font(semibold(11.5)).color(p.muted));
                for (id, name, query) in saved {
                    let active = matches!(&self.view, View::Search(q) if *q == query);
                    let resp = self.nav_row(ui, Icon::SEARCH, &name, 0, active, 0.0, None);
                    if resp.clicked() {
                        self.search = query.clone();
                        self.set_view(View::Search(query.clone()));
                    }
                    resp.context_menu(|ui| {
                        if ui.button("Delete saved search").clicked() {
                            self.store.delete_saved_search(id);
                            ui.close_menu();
                        }
                    });
                }
            }
            ui.add_space(12.0);
            if ui.add(egui::Button::new(RichText::new(Icon::ADD.with("Add account")).color(p.muted)).frame(false)).clicked() {
                self.page = Page::Setup;
                self.wizard = Some(super::wizard::Wizard::default());
            }
        });
    }
}
