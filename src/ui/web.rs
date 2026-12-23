//! The two WebView2 windows (message reader and formatted editor), placed
//! over areas the egui layout reserves for them each frame.

use crate::webview::{Document, Mode, WebEvent, WebView};
use eframe::egui;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, Sender};

pub(crate) struct Slot {
    pub view: Option<WebView>,
    pub rx: Receiver<WebEvent>,
    tx: Sender<WebEvent>,
    /// Where it goes this frame (points); None = hidden.
    rect: Option<egui::Rect>,
    shown: bool,
    last_bounds: [i32; 4],
    pub ready: bool,
    failed: bool,
    crashes: u32,
}

impl Slot {
    fn new() -> Slot {
        let (tx, rx) = channel();
        Slot { view: None, rx, tx, rect: None, shown: false, last_bounds: [0; 4], ready: false, failed: false, crashes: 0 }
    }
}

pub(crate) struct Web {
    pub(crate) ctx: egui::Context,
    dir: PathBuf,
    hwnd: isize,
    /// WebView2 may be used (not in screenshots, runtime present).
    pub enabled: bool,
    pub reader: Slot,
    pub editor: Slot,
    pub error: Option<String>,
    pub(crate) dark: bool,
}

impl Web {
    pub fn new(ctx: &egui::Context, dir: &Path, hwnd: isize, allowed: bool) -> Web {
        let enabled = allowed && hwnd != 0 && crate::webview::runtime_version().is_some();
        Web {
            ctx: ctx.clone(),
            dir: dir.to_path_buf(),
            hwnd,
            enabled,
            reader: Slot::new(),
            editor: Slot::new(),
            error: (!enabled && allowed).then(|| "The WebView2 runtime is not installed, so messages are shown in the simple viewer.".to_string()),
            dark: true,
        }
    }

    pub fn begin_frame(&mut self) {
        self.reader.rect = None;
        self.editor.rect = None;
        self.dark = self.ctx.style().visuals.dark_mode;
    }

    fn ensure(&mut self, editor: bool) -> bool {
        if !self.enabled {
            return false;
        }
        let slot = if editor { &mut self.editor } else { &mut self.reader };
        if slot.view.is_some() {
            return true;
        }
        if slot.failed {
            return false;
        }
        let ctx = self.ctx.clone();
        match WebView::create(self.hwnd, &self.dir, if editor { Mode::Editor } else { Mode::Reader }, slot.tx.clone(), Box::new(move || ctx.request_repaint())) {
            Ok(v) => {
                let bg = if self.dark { (0x16, 0x1d, 0x23) } else { (0xff, 0xff, 0xff) };
                v.set_background(bg.0, bg.1, bg.2);
                v.set_visible(false);
                slot.view = Some(v);
                true
            }
            Err(e) => {
                slot.failed = true;
                self.error = Some(format!("The web view could not start ({e}); using the simple viewer."));
                false
            }
        }
    }

    /// Reserves `rect` for the reader this frame. False: use the native viewer.
    pub fn place_reader(&mut self, rect: egui::Rect) -> bool {
        if !self.ensure(false) {
            return false;
        }
        self.reader.rect = Some(rect);
        true
    }

    pub fn place_editor(&mut self, rect: egui::Rect) -> bool {
        if !self.ensure(true) {
            return false;
        }
        self.editor.rect = Some(rect);
        true
    }

    #[allow(dead_code)]
    pub fn reader_available(&mut self) -> bool {
        self.ensure(false)
    }

    #[allow(dead_code)]
    pub fn editor_available(&mut self) -> bool {
        self.ensure(true)
    }

    pub fn load_reader(&mut self, doc: Document) {
        if self.ensure(false) {
            if let Some(v) = &self.reader.view {
                let bg = if self.dark { (0x16, 0x1d, 0x23) } else { (0xff, 0xff, 0xff) };
                v.set_background(bg.0, bg.1, bg.2);
                v.load(doc);
            }
        }
    }

    pub fn load_editor(&mut self, html: String) {
        if self.ensure(true) {
            if let Some(v) = &self.editor.view {
                self.editor.ready = false;
                v.load(Document { html, ..Default::default() });
            }
        }
    }

    pub fn editor_exec(&self, js: &str) {
        if let Some(v) = &self.editor.view {
            v.exec(js);
        }
    }

    pub fn editor_focused(&self) -> bool {
        self.editor.view.as_ref().is_some_and(|v| v.has_focus()) || self.reader.view.as_ref().is_some_and(|v| v.has_focus())
    }

    pub fn print_reader_pdf(&self, path: &Path) -> bool {
        match &self.reader.view {
            Some(v) => {
                v.print_to_pdf(path);
                true
            }
            None => false,
        }
    }

    pub fn print_reader(&self) -> bool {
        match &self.reader.view {
            Some(v) => {
                v.print();
                true
            }
            None => false,
        }
    }

    pub fn set_zoom(&self, z: f32) {
        if let Some(v) = &self.reader.view {
            v.set_zoom(z as f64);
        }
    }

    /// Applies placement at the end of the frame.
    pub fn end_frame(&mut self, hide_all: bool) {
        let ppp = self.ctx.pixels_per_point();
        let dark = self.dark;
        for slot in [&mut self.reader, &mut self.editor] {
            let Some(v) = &slot.view else { continue };
            match slot.rect.filter(|_| !hide_all) {
                Some(r) if r.width() > 4.0 && r.height() > 4.0 => {
                    let b = [(r.min.x * ppp).round() as i32, (r.min.y * ppp).round() as i32, (r.width() * ppp).round() as i32, (r.height() * ppp).round() as i32];
                    if b != slot.last_bounds {
                        v.set_bounds(b[0], b[1], b[2], b[3]);
                        slot.last_bounds = b;
                    }
                    if !slot.shown {
                        let bg = if dark { (0x16, 0x1d, 0x23) } else { (0xff, 0xff, 0xff) };
                        v.set_background(bg.0, bg.1, bg.2);
                        v.set_visible(true);
                        slot.shown = true;
                    }
                }
                _ => {
                    if slot.shown {
                        v.set_visible(false);
                        slot.shown = false;
                        if v.has_focus() {
                            v.focus_parent();
                        }
                    }
                }
            }
        }
    }

    /// The browser process behind a view is gone: the next use starts a new
    /// one. After several times in a row the simple viewer takes over.
    pub fn crashed(&mut self, editor: bool) {
        let slot = if editor { &mut self.editor } else { &mut self.reader };
        if let Some(v) = slot.view.take() {
            v.close();
        }
        slot.ready = false;
        slot.shown = false;
        slot.last_bounds = [0; 4];
        slot.crashes += 1;
        if slot.crashes >= 4 {
            slot.failed = true;
            self.error = Some("The web view keeps stopping; using the simple viewer.".into());
        }
        crate::webview::forget_environment();
    }

    pub fn close(&mut self) {
        if let Some(v) = self.reader.view.take() {
            v.close();
        }
        if let Some(v) = self.editor.view.take() {
            v.close();
        }
    }
}
