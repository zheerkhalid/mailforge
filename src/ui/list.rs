//! The message list: one row per conversation (or message), virtualised,
//! with multi-select, drag to folders and a context menu.

use super::app::{avatar_color, initials, plural, tag_color, App, Modal};
use super::folders::DraggedMessages;
use super::theme::{pal, regular, semibold, Icon};
use crate::settings::Density;
use crate::store::{Role, View};
use eframe::egui::{self, vec2, Align2, Color32, CornerRadius, Margin, Rect, RichText, Sense, Stroke, Ui};

fn date_label(ts: i64, offset: i64) -> String {
    let now = crate::util::now();
    let a = crate::util::civil(ts, offset);
    let b = crate::util::civil(now, offset);
    if a.year == b.year && a.month == b.month && a.day == b.day {
        format!("{:02}:{:02}", a.hour, a.minute)
    } else if now - ts < 6 * 86400 && ts <= now {
        crate::util::WEEKDAYS[a.weekday].to_string()
    } else if a.year == b.year {
        format!("{} {}", a.day, crate::util::MONTHS[(a.month - 1) as usize])
    } else {
        format!("{}-{:02}-{:02}", a.year, a.month, a.day)
    }
}

impl App {
    fn list_header(&mut self, ui: &mut Ui) {
        let p = pal(ui);
        let title = match &self.view {
            View::Folder(f) => {
                let f = self.folder(*f);
                let acct = f.and_then(|f| self.account(f.account_id)).map(|a| a.name.clone()).unwrap_or_default();
                format!("{} · {acct}", f.map(|f| f.name()).unwrap_or_default())
            }
            View::Unified(Role::Inbox) => "All inboxes".into(),
            View::Unified(r) => format!("All {}", r.label()),
            View::Unread => "Unread".into(),
            View::Starred => "Starred".into(),
            View::Attachments => "With attachments".into(),
            View::FromContacts => "From contacts".into(),
            View::Snoozed => "Snoozed".into(),
            View::Tag(t) => format!("Tag: {}", self.store.tags().into_iter().find(|x| &x.0 == t).map(|x| x.1).unwrap_or(t.clone())),
            View::Search(q) => format!("Search: {q}"),
        };
        egui::Frame::new().inner_margin(Margin { left: 14, right: 10, top: 10, bottom: 6 }).show(ui, |ui| {
            ui.horizontal(|ui| {
                if super::bidi::needs_native(&title) {
                    super::bidi::label(ui, &title, 16.0, true, p.text);
                } else {
                    ui.add(egui::Label::new(RichText::new(&title).font(semibold(16.0))).truncate());
                }
            });
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let mut q = self.quick;
                if super::widgets::chip(ui, "Unread", None, q.unread).clicked() {
                    q.unread = !q.unread;
                }
                if super::widgets::chip(ui, "Starred", None, q.starred).clicked() {
                    q.starred = !q.starred;
                }
                if super::widgets::chip(ui, "Attachments", None, q.attachments).clicked() {
                    q.attachments = !q.attachments;
                }
                if super::widgets::chip(ui, "Contacts", None, q.contacts).clicked() {
                    q.contacts = !q.contacts;
                }
                if q != self.quick {
                    self.quick = q;
                    self.list_dirty = true;
                }
            });
            if self.selected.len() > 1 {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(plural(self.selected.len(), "selected", "selected")).color(p.muted));
                    if super::widgets::icon_button(ui, Icon::ARCHIVE, "Archive (E)").clicked() {
                        self.do_archive();
                    }
                    if super::widgets::icon_button(ui, Icon::DELETE, "Delete (Del)").clicked() {
                        self.do_delete(false);
                    }
                    if super::widgets::icon_button(ui, Icon::MARK_READ, "Mark read or unread (U)").clicked() {
                        self.do_toggle_read();
                    }
                    if super::widgets::icon_button(ui, Icon::STAR, "Star (S)").clicked() {
                        self.do_toggle_star();
                    }
                    if super::widgets::icon_button(ui, Icon::JUNK, "Junk (Ctrl+Shift+J)").clicked() {
                        self.do_junk(true);
                    }
                    if ui.link("Clear").clicked() {
                        self.selected.clear();
                    }
                });
            }
        });
        ui.painter().hline(ui.max_rect().x_range(), ui.cursor().top(), Stroke::new(1.0f32, p.border));
    }

    pub(crate) fn list_pane(&mut self, ui: &mut Ui) {
        self.list_header(ui);
        let p = pal(ui);
        if self.list.is_empty() {
            let (title, text) = match &self.view {
                View::Search(_) => ("Nothing found", "Try fewer words, or search in another way: from:name, subject:word, has:attachment."),
                _ if self.accounts.is_empty() => ("No accounts yet", "Add an account to start reading mail."),
                _ if self.quick != Default::default() => ("No matching messages", "Turn off the quick filters above to see everything."),
                _ => ("All caught up", "There are no messages here."),
            };
            ui.add_space(40.0);
            super::widgets::empty_state(ui, Icon::INBOX, p.accent, title, text);
            return;
        }
        let compact = self.settings.density == Density::Compact;
        let snippets = self.settings.snippets && !compact;
        let row_h = if compact { 44.0 } else if snippets { 78.0 } else { 58.0 };
        let total = self.list.len();
        let mut clicked: Option<(usize, egui::Modifiers)> = None;
        let mut context: Option<usize> = None;
        let scroll_to = self.scroll_to_cursor.then_some(self.cursor).flatten();
        self.scroll_to_cursor = false;
        let unified = !matches!(self.view, View::Folder(_));
        let tags: Vec<(String, String, u32)> = self.store.tags();
        // Rows touch: the scroll area must count without gaps between them.
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut more = false;
        egui::ScrollArea::vertical().auto_shrink([false, false]).id_salt("list").show_rows(ui, row_h, total, |ui, range| {
            if let Some(i) = scroll_to {
                // The row may be far outside the part that is drawn.
                let top = ui.max_rect().top() + (i as f32 - range.start as f32) * row_h;
                ui.scroll_to_rect(Rect::from_min_size(egui::pos2(ui.max_rect().left(), top), vec2(1.0, row_h)), None);
            }
            // Load more when scrolled to the end.
            more = range.end >= total && total >= self.list_limit;
            for i in range {
                let Some(s) = self.list.get(i).cloned() else { continue };
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), row_h), Sense::click_and_drag());
                let selected = self.selected.contains(&s.id);
                let unread = s.unread > 0 || !s.seen();
                let fill = if selected { p.selected } else if resp.hovered() { p.hover } else { Color32::TRANSPARENT };
                ui.painter().rect_filled(rect, CornerRadius::ZERO, fill);
                ui.painter().hline(rect.x_range(), rect.bottom() - 0.5, Stroke::new(1.0f32, p.border.gamma_multiply(0.6)));
                if unread {
                    ui.painter().rect_filled(Rect::from_min_size(rect.min, vec2(3.0, rect.height())), CornerRadius::ZERO, p.accent);
                }
                // Avatar.
                let left = rect.left() + 14.0;
                if !compact {
                    let c = egui::pos2(left + 16.0, rect.top() + 24.0);
                    let col = avatar_color(&s.from_addr);
                    ui.painter().circle_filled(c, 16.0, col.gamma_multiply(0.85));
                    let ini = initials(s.sender());
                    if super::bidi::needs_native(&ini) {
                        super::bidi::paint(ui, Rect::from_center_size(c, vec2(26.0, 18.0)), &ini, 12.0, true, Color32::WHITE, false);
                    } else {
                        ui.painter().text(c, Align2::CENTER_CENTER, ini, semibold(12.5), Color32::WHITE);
                    }
                }
                let x0 = if compact { left } else { left + 42.0 };
                let right = rect.right() - 12.0;
                // Line 1: sender, count, date.
                let y1 = rect.top() + if compact { 13.0 } else { 15.0 };
                let date = date_label(s.date, crate::sys::utc_offset_at(s.date));
                let date_w = 70.0;
                ui.painter().text(egui::pos2(right, y1), Align2::RIGHT_CENTER, &date, if unread { semibold(12.5) } else { regular(12.5) }, if unread { p.accent } else { p.faint });
                let mut sender = s.sender().to_string();
                let in_sent = self.folder(s.folder_id).is_some_and(|f| matches!(f.role, Role::Sent | Role::Drafts));
                if in_sent && !s.to_text.is_empty() {
                    sender = format!("To: {}", s.to_text);
                }
                let mut icons_w = 0.0;
                let icons_x = right - date_w;
                let mut ix = icons_x;
                let mut draw_icon = |glyph: &str, color: Color32| {
                    ui.painter().text(egui::pos2(ix, y1), Align2::RIGHT_CENTER, glyph, regular(12.0), color);
                    ix -= 18.0;
                    icons_w += 18.0;
                };
                if s.flagged() {
                    draw_icon(Icon::STAR_FILLED.glyph(), egui::Color32::from_rgb(0xf5, 0xb0, 0x0b));
                }
                if s.has_attach {
                    draw_icon(Icon::ATTACH.glyph(), p.muted);
                }
                if s.encrypted {
                    draw_icon(Icon::LOCK.glyph(), p.muted);
                }
                if s.flags & crate::store::ANSWERED != 0 {
                    draw_icon(Icon::REPLY.glyph(), p.faint);
                }
                let count_txt = if s.count > 1 { format!("  {}", s.count) } else { String::new() };
                let name_rect = Rect::from_min_max(egui::pos2(x0, y1 - 10.0), egui::pos2(icons_x - icons_w - 6.0, y1 + 10.0));
                let name_color = if unread { p.text } else { p.muted };
                if super::bidi::needs_native(&sender) {
                    super::bidi::paint(ui, name_rect, &sender, 14.0, unread, name_color, false);
                } else {
                    super::widgets::text_in(ui, name_rect, &format!("{sender}{count_txt}"), if unread { semibold(14.0) } else { regular(14.0) }, name_color);
                }
                if unified {
                    if let Some(a) = self.account(s.account_id) {
                        let [r, g, b] = a.color;
                        ui.painter().circle_filled(egui::pos2(rect.left() + 7.0, y1), 2.5, Color32::from_rgb(r, g, b));
                    }
                }
                // Line 2: subject + tags.
                let y2 = rect.top() + if compact { 31.0 } else { 36.0 };
                let mut tx = right;
                for kw in s.keywords.iter().take(3) {
                    let (label, color) = tags.iter().find(|t| &t.0 == kw).map(|t| (t.1.clone(), tag_color(t.2))).unwrap_or((kw.clone(), p.muted));
                    let w = super::widgets::paint_badge(ui, Rect::from_min_max(egui::pos2(tx - 90.0, y2 - 9.0), egui::pos2(tx, y2 + 9.0)), &label, color);
                    tx -= w + 4.0;
                }
                let subject = if s.subject.trim().is_empty() { "(no subject)".to_string() } else { s.subject.clone() };
                let subj_rect = Rect::from_min_max(egui::pos2(x0, y2 - 10.0), egui::pos2(tx - 4.0, y2 + 10.0));
                if super::bidi::needs_native(&subject) {
                    super::bidi::paint(ui, subj_rect, &subject, 13.5, unread, p.text, false);
                } else {
                    super::widgets::text_in(ui, subj_rect, &subject, if unread { semibold(13.5) } else { regular(13.5) }, p.text);
                }
                // Line 3: snippet.
                if snippets {
                    let y3 = rect.top() + 57.0;
                    let snip = crate::util::squash_ws(&s.snippet);
                    let snip_rect = Rect::from_min_max(egui::pos2(x0, y3 - 10.0), egui::pos2(right, y3 + 10.0));
                    if super::bidi::needs_native(&snip) {
                        super::bidi::paint(ui, snip_rect, &snip, 12.5, false, p.faint, false);
                    } else {
                        super::widgets::text_in(ui, snip_rect, &snip, regular(12.5), p.faint);
                    }
                }
                if s.snooze_until > 0 {
                    ui.painter().text(egui::pos2(right, rect.bottom() - 10.0), Align2::RIGHT_CENTER, format!("{} {}", Icon::SNOOZE.glyph(), date_label(s.snooze_until, crate::sys::utc_offset_at(s.snooze_until))), regular(11.0), p.warn);
                }
                // Interaction.
                if resp.drag_started() {
                    let ids = if selected { self.action_ids() } else { vec![s.id] };
                    resp.dnd_set_drag_payload(DraggedMessages(ids));
                }
                if resp.dragged() {
                    let n = if selected { self.selected.len() } else { 1 };
                    if let Some(pos) = ui.ctx().pointer_interact_pos() {
                        egui::Area::new(egui::Id::new("drag-tip")).fixed_pos(pos + vec2(14.0, 8.0)).order(egui::Order::Tooltip).show(ui.ctx(), |ui| {
                            egui::Frame::popup(ui.style()).show(ui, |ui| {
                                ui.label(plural(n, "message", "messages"));
                            });
                        });
                    }
                }
                if resp.clicked() {
                    clicked = Some((i, ui.input(|inp| inp.modifiers)));
                }
                if resp.secondary_clicked() {
                    context = Some(i);
                }
                resp.context_menu(|ui| {
                    self.overlay = true;
                    self.row_menu(ui);
                });
            }
        });
        if more {
            self.list_limit += 500;
            self.list_dirty = true;
            ui.ctx().request_repaint();
        }
        if let Some(i) = context {
            if !self.selected.contains(&self.list[i].id) {
                self.selected = vec![self.list[i].id];
                self.cursor = Some(i);
            }
        }
        if let Some((i, m)) = clicked {
            let id = self.list[i].id;
            if m.command {
                if let Some(pos) = self.selected.iter().position(|x| *x == id) {
                    self.selected.remove(pos);
                } else {
                    self.selected.push(id);
                }
                self.cursor = Some(i);
                if self.selected.len() != 1 {
                    self.reader.clear();
                }
            } else if m.shift {
                let a = self.cursor.unwrap_or(i);
                let (lo, hi) = if a <= i { (a, i) } else { (i, a) };
                self.selected = self.list[lo..=hi].iter().map(|s| s.id).collect();
                self.reader.clear();
            } else {
                self.select_row(i);
            }
        }
    }

    /// The right-click menu of the list (and the reader's "More" menu).
    pub(crate) fn row_menu(&mut self, ui: &mut Ui) {
        ui.set_min_width(220.0);
        let one = self.selected.len() == 1;
        if one && ui.button(Icon::REPLY.with("Reply")).clicked() {
            self.reply(false);
            ui.close_menu();
        }
        if one && ui.button(Icon::REPLY_ALL.with("Reply all")).clicked() {
            self.reply(true);
            ui.close_menu();
        }
        if one && ui.button(Icon::FORWARD.with("Forward")).clicked() {
            self.forward();
            ui.close_menu();
        }
        if one && ui.button(Icon::SEND.with("Redirect…")).on_hover_text("Send the message unchanged to someone else").clicked() {
            if let Some(id) = self.selected.first().copied() {
                if let Some(c) = super::composer::Composer::redirect(self, id) {
                    self.open_composer(c);
                }
            }
            ui.close_menu();
        }
        ui.separator();
        if ui.button(Icon::MARK_READ.with("Mark read / unread")).clicked() {
            self.do_toggle_read();
            ui.close_menu();
        }
        if ui.button(Icon::STAR.with("Star / unstar")).clicked() {
            self.do_toggle_star();
            ui.close_menu();
        }
        ui.menu_button(Icon::TAG.with("Tag"), |ui| {
            for (kw, label, color) in self.store.tags() {
                let on = self.selected.iter().all(|id| self.store.summary(*id).is_some_and(|s| s.keywords.contains(&kw)));
                if ui.add(egui::Button::new(RichText::new(format!("{}  {label}", if on { "✓" } else { "   " })).color(tag_color(color)))).clicked() {
                    self.do_tag(&kw, !on);
                    ui.close_menu();
                }
            }
            if ui.button("New tag…").clicked() {
                self.modal = Some(Modal::NewTag { ids: self.action_ids(), name: String::new() });
                ui.close_menu();
            }
        });
        ui.menu_button(Icon::FOLDER.with("Move to"), |ui| {
            let account = self.selected.first().and_then(|id| self.store.summary(*id)).map(|s| s.account_id);
            let folders = account.and_then(|a| self.folders.get(&a).cloned()).unwrap_or_default();
            egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                for f in folders.iter().filter(|f| !f.noselect) {
                    if ui.button(format!("{}{}", "   ".repeat(f.depth()), f.name())).clicked() {
                        let ids = self.action_ids();
                        self.do_move(ids, f.id);
                        ui.close_menu();
                    }
                }
            });
        });
        if ui.button(Icon::SNOOZE.with("Snooze…")).clicked() {
            self.modal = Some(Modal::Snooze(self.action_ids()));
            ui.close_menu();
        }
        ui.separator();
        if ui.button(Icon::ARCHIVE.with("Archive")).clicked() {
            self.do_archive();
            ui.close_menu();
        }
        if ui.button(Icon::JUNK.with("Junk")).clicked() {
            self.do_junk(true);
            ui.close_menu();
        }
        let in_junk = self.selected.first().and_then(|id| self.store.summary(*id)).and_then(|s| self.folder(s.folder_id)).is_some_and(|f| f.role == Role::Junk);
        if in_junk && ui.button("Not junk").clicked() {
            self.do_junk(false);
            ui.close_menu();
        }
        if ui.button(Icon::DELETE.with("Delete")).clicked() {
            self.do_delete(false);
            ui.close_menu();
        }
        if one {
            ui.separator();
            if let Some(s) = self.selected.first().and_then(|id| self.store.summary(*id)) {
                if ui.button(Icon::BLOCK.with(&format!("Block {}", crate::util::ellipsize(&s.from_addr, 40)))).clicked() {
                    self.modal = Some(Modal::Block { email: s.from_addr.clone() });
                    ui.close_menu();
                }
                if ui.button(Icon::FILTER.with("Make a rule from this…")).clicked() {
                    self.pages.rule_from = Some(s.id);
                    self.page = super::app::Page::Settings;
                    self.settings_tab = super::app::SettingsTab::Rules;
                    ui.close_menu();
                }
                if ui.button(Icon::SAVE.with("Save as .eml…")).clicked() {
                    self.save_eml(s.id);
                    ui.close_menu();
                }
            }
        }
    }

    pub(crate) fn save_eml(&mut self, id: i64) {
        let Some(raw) = self.store.raw(id) else {
            self.error("The message is not downloaded yet.");
            return;
        };
        let subject = self.store.summary(id).map(|s| s.subject).unwrap_or_default();
        let name = format!("{}.eml", crate::util::safe_file_name(if subject.is_empty() { "message" } else { &subject }));
        if let Some(path) = rfd::FileDialog::new().set_file_name(&name).add_filter("Email message", &["eml"]).save_file() {
            match crate::sys::write_atomic(&path, &raw) {
                Ok(()) => self.toast("Saved"),
                Err(e) => self.error(format!("Could not save: {e}")),
            }
        }
    }
}
