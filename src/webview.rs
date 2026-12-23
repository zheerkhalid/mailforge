//! A hardened WebView2 host for showing message bodies (Reader) and for the
//! formatted composer (Editor).
//!
//! Every document is served from memory at the virtual origin
//! [`ORIGIN`] (`https://message.mailforge.invalid/`): the web view navigates to
//! that URL and the `WebResourceRequested` handler answers it, together with
//! any `cid/...` resources, from the [`Document`] handed to [`WebView::load`].
//! Nothing else is fetched: every other request is answered with an empty 403
//! (and reported as [`WebEvent::Blocked`]) unless the document allows remote
//! images and the request is an http(s) image. Each response carries a strict
//! Content-Security-Policy, navigation away from the document is cancelled and
//! reported as [`WebEvent::LinkClicked`], and new windows, frames, downloads,
//! permission prompts and authentication prompts are all refused.
//!
//! # Threading
//!
//! Everything here must run on one STA thread that pumps window messages (the
//! winit/eframe UI thread qualifies). WebView2 calls every event handler on
//! that same thread, from inside the message loop. Events reach the app through
//! the `mpsc::Sender` passed to [`WebView::create`], followed by a call to the
//! `wake` closure so that the app repaints and drains the channel.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use webview2_com::Microsoft::Web::WebView2::Win32::*;
use webview2_com::{
    take_pwstr, AcceleratorKeyPressedEventHandler, BasicAuthenticationRequestedEventHandler,
    CreateCoreWebView2ControllerCompletedHandler, CreateCoreWebView2EnvironmentCompletedHandler,
    CoreWebView2EnvironmentOptions, DownloadStartingEventHandler, ExecuteScriptCompletedHandler,
    FocusChangedEventHandler, LaunchingExternalUriSchemeEventHandler,
    MoveFocusRequestedEventHandler, NavigationCompletedEventHandler,
    NavigationStartingEventHandler, NewWindowRequestedEventHandler,
    PermissionRequestedEventHandler, PrintToPdfCompletedHandler, ProcessFailedEventHandler,
    WebMessageReceivedEventHandler, WebResourceRequestedEventHandler,
};
use windows::core::{Interface, HSTRING, PWSTR};
use windows::Win32::Foundation::{BOOL, HWND, RECT, RPC_E_CHANGED_MODE};
use windows::Win32::System::Com::{CoInitializeEx, IStream, COINIT_APARTMENTTHREADED};
use windows::Win32::System::WinRT::EventRegistrationToken;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, SetFocus, VIRTUAL_KEY, VK_A, VK_B, VK_BACK, VK_C, VK_CONTROL, VK_DELETE, VK_DOWN,
    VK_END, VK_ESCAPE, VK_F1, VK_F24, VK_F4, VK_HOME, VK_I, VK_INSERT, VK_LCONTROL, VK_LEFT,
    VK_LMENU, VK_LSHIFT, VK_LWIN, VK_MENU, VK_NEXT, VK_PRIOR, VK_RCONTROL, VK_RIGHT, VK_RMENU,
    VK_RSHIFT, VK_RWIN, VK_SHIFT, VK_SPACE, VK_U, VK_UP, VK_V, VK_X, VK_Y, VK_Z,
};
use windows::Win32::UI::Shell::SHCreateMemStream;
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, MsgWaitForMultipleObjectsEx, PeekMessageW, PostQuitMessage,
    TranslateMessage, MSG, MWMO_INPUTAVAILABLE, PM_REMOVE, QS_ALLINPUT, WM_QUIT,
};

/// The virtual origin every document is served from. The `.invalid` TLD is
/// reserved and can never resolve, so nothing can leak to a real host.
pub const ORIGIN: &str = "https://message.mailforge.invalid/";

/// How long [`WebView::create`] waits for the runtime before giving up.
const CREATE_TIMEOUT: Duration = Duration::from_secs(30);

/// Path (under [`ORIGIN`]) that receives the CSP violation reports. Requests
/// stopped by the CSP never reach `WebResourceRequested`, so the reports are
/// how blocked trackers are counted without loosening the policy.
const REPORT_PATH: &str = "__mailforge_csp_report";

/// Largest document or resource served from memory (SHCreateMemStream takes a u32 size).
const MAX_BODY: usize = 512 * 1024 * 1024;

/// What a web view is for; decides settings, CSP and keyboard handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Shows a received message: no script, no web messages.
    Reader,
    /// The formatted composer: runs the page's own inline script and posts messages.
    Editor,
}

/// Something that happened inside a web view. Delivered through the channel
/// given to [`WebView::create`].
#[derive(Debug, Clone)]
pub enum WebEvent {
    /// The current document finished loading (sent after every successful [`WebView::load`]).
    Ready,
    /// The user tried to follow a link or the host navigated away; the
    /// navigation was cancelled. The URL may have any scheme (http, https,
    /// mailto, file, ...): the app must allow-list schemes before opening it.
    LinkClicked(String),
    /// A message posted by the page with `window.chrome.webview.postMessage`,
    /// as JSON text (Editor only).
    Message(String),
    /// An accelerator key went down while the web view had focus. `vk` is the
    /// Win32 virtual-key code.
    Key { vk: u32, ctrl: bool, shift: bool, alt: bool },
    /// The JSON result of [`WebView::eval`] (`"null"` when the script failed).
    ScriptResult(u64, String),
    /// The outcome of [`WebView::print_to_pdf`].
    PdfDone(Result<PathBuf, String>),
    /// A request or navigation that was refused (remote image, tracker,
    /// frame, download, script-initiated navigation, ...).
    Blocked(String),
    /// Something went wrong; a plain-English description.
    Failed(String),
    /// The browser process ended: this view shows nothing any more and must
    /// be created again.
    Crashed,
}

/// A document to show, with the resources it refers to.
#[derive(Debug, Clone, Default)]
pub struct Document {
    /// The complete HTML. Relative URLs resolve against [`ORIGIN`].
    pub html: String,
    /// Resources by path relative to [`ORIGIN`], e.g. `"cid/abc123"` for an
    /// `<img src="cid/abc123">`: (MIME type, bytes).
    pub resources: HashMap<String, (String, Vec<u8>)>,
    /// Let http(s) images load from the network (Reader only).
    pub allow_remote: bool,
    /// Base direction right-to-left for documents that do not set their own `dir`.
    pub base_dir_rtl: bool,
}

/// Request counters, mainly for diagnostics and tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Documents served from memory.
    pub documents: u64,
    /// Resources (`cid/...` etc.) served from memory.
    pub resources: u64,
    /// Distinct URLs refused and reported as [`WebEvent::Blocked`] (counted
    /// once per document).
    pub blocked: u64,
    /// Requests the filter saw and let through untouched (data:/blob: URLs and,
    /// with `allow_remote`, remote images).
    pub passed: u64,
}

/// Returns the version of the installed WebView2 runtime, or `None` when no
/// runtime is installed.
pub fn runtime_version() -> Option<String> {
    let mut version = PWSTR::null();
    // SAFETY: `version` is a valid out-pointer; on success the loader stores a
    // CoTaskMemAlloc'ed string that `take_pwstr` copies and frees.
    let ok = unsafe { GetAvailableCoreWebView2BrowserVersionString(None, &mut version) }.is_ok();
    if !ok || version.is_null() {
        return None;
    }
    let v = take_pwstr(version);
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

/// State shared between the [`WebView`] and its event handlers. Lives on the UI thread.
struct Shared {
    mode: Mode,
    parent: HWND,
    events: mpsc::Sender<WebEvent>,
    wake: Box<dyn Fn() + Send + Sync>,
    doc: RefCell<Document>,
    doc_url: RefCell<String>,
    generation: Cell<u64>,
    nav_id: Cell<u64>,
    focused: Cell<bool>,
    stats: Cell<Stats>,
    /// URLs already reported as blocked for the current document (a request can
    /// be refused twice, e.g. by the CSP report and by FrameNavigationStarting).
    reported: RefCell<std::collections::HashSet<String>>,
}

impl Shared {
    fn emit(&self, event: WebEvent) {
        if self.events.send(event).is_ok() {
            (self.wake)();
        }
    }

    /// Counts and reports a refused URL once per document.
    fn block(&self, uri: String) {
        let key = uri.trim_end_matches('/').to_string();
        if self.reported.borrow_mut().insert(key) {
            self.bump(|s| s.blocked += 1);
            self.emit(WebEvent::Blocked(uri));
        }
    }

    fn bump(&self, f: impl FnOnce(&mut Stats)) {
        let mut s = self.stats.get();
        f(&mut s);
        self.stats.set(s);
    }
}

/// A WebView2 control hosted as a child of an existing window.
pub struct WebView {
    env: ICoreWebView2Environment,
    controller: ICoreWebView2Controller,
    webview: ICoreWebView2,
    shared: Rc<Shared>,
    closed: Cell<bool>,
}

thread_local! {
    /// One environment per user-data folder and thread: creating a second
    /// environment for the same folder is slow, and fails if options differ.
    static ENVIRONMENT: RefCell<Option<(PathBuf, ICoreWebView2Environment)>> = const { RefCell::new(None) };
}

fn err(context: &str, e: impl std::fmt::Display) -> String {
    format!("{context}: {e}")
}

/// Pumps window messages until `rx` yields a value or `timeout` passes.
/// A WM_QUIT seen while waiting is re-posted so the app's own loop still exits.
fn pump_until<T>(rx: &mpsc::Receiver<T>, timeout: Duration, what: &str) -> Result<T, String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(v) = rx.try_recv() {
            return Ok(v);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("Timed out waiting for {what}."));
        }
        let mut msg = MSG::default();
        // SAFETY: plain Win32 message pumping on the calling (UI) thread with a
        // valid MSG out-pointer.
        unsafe {
            while PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_REMOVE).as_bool() {
                if msg.message == WM_QUIT {
                    PostQuitMessage(msg.wParam.0 as i32);
                    return Err("The application is closing.".into());
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
                if let Ok(v) = rx.try_recv() {
                    return Ok(v);
                }
            }
            let wait = deadline.saturating_duration_since(Instant::now()).as_millis().min(100) as u32;
            MsgWaitForMultipleObjectsEx(None, wait, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        }
    }
}

/// Makes the next view start a new browser process (the old one ended).
pub fn forget_environment() {
    ENVIRONMENT.with(|e| *e.borrow_mut() = None);
}

fn environment(user_data_dir: &Path) -> Result<ICoreWebView2Environment, String> {
    if let Some(env) = ENVIRONMENT.with(|e| {
        e.borrow().as_ref().filter(|(dir, _)| dir == user_data_dir).map(|(_, env)| env.clone())
    }) {
        return Ok(env);
    }
    std::fs::create_dir_all(user_data_dir)
        .map_err(|e| err("Could not create the web view data folder", e))?;
    let (tx, rx) = mpsc::channel();
    let handler = CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(move |hr, env| {
        let _ = tx.send(hr.and_then(|_| env.ok_or_else(|| windows::core::Error::from(windows::Win32::Foundation::E_POINTER))));
        Ok(())
    }));
    let options = CoreWebView2EnvironmentOptions::default();
    let options: ICoreWebView2EnvironmentOptions = options.into();
    let dir = HSTRING::from(user_data_dir.as_os_str());
    // SAFETY: all arguments are valid COM objects / strings that outlive the call;
    // the completion handler is reference counted by the runtime.
    unsafe { CreateCoreWebView2EnvironmentWithOptions(None, &dir, &options, &handler) }
        .map_err(|e| {
            if runtime_version().is_none() {
                "The Microsoft Edge WebView2 Runtime is not installed.".to_string()
            } else {
                err("Could not start the web view runtime", e)
            }
        })?;
    let env = pump_until(&rx, CREATE_TIMEOUT, "the web view runtime to start")?
        .map_err(|e| err("Could not start the web view runtime", e))?;
    ENVIRONMENT.with(|e| *e.borrow_mut() = Some((user_data_dir.to_path_buf(), env.clone())));
    Ok(env)
}

fn csp(mode: Mode, allow_remote: bool) -> String {
    let o = ORIGIN.trim_end_matches('/');
    let (img, script) = match mode {
        Mode::Reader if allow_remote => (format!("{o} data: https: http:"), "'none'"),
        Mode::Reader => (format!("{o} data:"), "'none'"),
        Mode::Editor => (format!("{o} data: blob:"), "'unsafe-inline'"),
    };
    format!(
        "default-src 'none'; img-src {img}; style-src 'unsafe-inline' {o}; font-src data:; \
         script-src {script}; frame-src 'none'; form-action 'none'; base-uri 'none'; object-src 'none'; \
         report-uri {o}/{REPORT_PATH}"
    )
}

/// Inserts a base `direction: rtl` style after the doctype (if any) so that
/// standards mode is kept.
fn with_base_rtl(html: &str) -> String {
    const STYLE: &str = "<style>html:not([dir]){direction:rtl}</style>";
    let lower_start: String = html.chars().take(64).collect::<String>().to_ascii_lowercase();
    let trimmed = lower_start.trim_start();
    if trimmed.starts_with("<!doctype") {
        if let Some(end) = html.find('>') {
            let mut out = String::with_capacity(html.len() + STYLE.len());
            out.push_str(&html[..=end]);
            out.push_str(STYLE);
            out.push_str(&html[end + 1..]);
            return out;
        }
    }
    format!("{STYLE}{html}")
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn make_response(
    env: &ICoreWebView2Environment,
    status: i32,
    reason: &str,
    headers: &str,
    body: &[u8],
) -> windows::core::Result<ICoreWebView2WebResourceResponse> {
    // SAFETY: SHCreateMemStream copies `body`; the stream and strings are valid
    // for the duration of the call and the response holds its own reference.
    unsafe {
        let stream: Option<IStream> = if body.is_empty() || body.len() > MAX_BODY {
            None
        } else {
            SHCreateMemStream(Some(body))
        };
        env.CreateWebResourceResponse(
            stream.as_ref(),
            status,
            &HSTRING::from(reason),
            &HSTRING::from(headers),
        )
    }
}

/// Extracts the blocked URL from a CSP violation report (report-uri format).
/// Returns `None` for inline/eval violations and anything unparsable.
fn read_csp_report(req: &ICoreWebView2WebResourceRequest) -> Option<String> {
    // SAFETY: `req` is a live request; the stream is read into a local buffer
    // with its length passed to Read.
    let body = unsafe {
        let stream = req.Content().ok()?;
        let mut body = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let mut n = 0u32;
            let hr = stream.Read(buf.as_mut_ptr().cast(), buf.len() as u32, Some(&mut n));
            if hr.is_err() || n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n as usize]);
            if body.len() > 256 * 1024 {
                return None;
            }
        }
        body
    };
    let v: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let r = v.get("csp-report")?;
    let blocked = r.get("blocked-uri")?.as_str()?;
    let lower = blocked.to_ascii_lowercase();
    if lower.starts_with("http:") || lower.starts_with("https:") {
        Some(blocked.to_string())
    } else {
        None
    }
}

fn get_string(f: impl FnOnce(*mut PWSTR) -> windows::core::Result<()>) -> String {
    let mut p = PWSTR::null();
    if f(&mut p).is_ok() && !p.is_null() {
        take_pwstr(p)
    } else {
        String::new()
    }
}

fn get_bool(f: impl FnOnce(*mut BOOL) -> windows::core::Result<()>) -> bool {
    let mut b = BOOL::default();
    f(&mut b).is_ok() && b.as_bool()
}

fn key_down(vk: u32) -> bool {
    // SAFETY: GetKeyState only reads the calling thread's keyboard state.
    unsafe { GetKeyState(vk as i32) < 0 }
}

impl WebView {
    /// Creates a web view as a child of `parent_hwnd`. The web view starts
    /// visible with empty bounds; call [`WebView::set_bounds`] next.
    ///
    /// Blocks while pumping window messages until the runtime is up (usually
    /// well under a second once the browser process is running, longer the
    /// first time). Must be called on the UI thread, which must be a COM STA.
    pub fn create(
        parent_hwnd: isize,
        user_data_dir: &Path,
        mode: Mode,
        events: mpsc::Sender<WebEvent>,
        wake: Box<dyn Fn() + Send + Sync>,
    ) -> Result<WebView, String> {
        let parent = HWND(parent_hwnd as *mut core::ffi::c_void);
        if parent.is_invalid() {
            return Err("The web view needs a parent window.".into());
        }
        // SAFETY: CoInitializeEx on the current thread; S_FALSE (already
        // initialised as STA) is fine and the extra reference is intentionally
        // kept for the life of the thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr == RPC_E_CHANGED_MODE {
            return Err("The web view must be created on a single-threaded (STA) UI thread.".into());
        }
        let env = environment(user_data_dir)?;

        let (tx, rx) = mpsc::channel();
        let handler = CreateCoreWebView2ControllerCompletedHandler::create(Box::new(move |hr, c| {
            let _ = tx.send(hr.and_then(|_| c.ok_or_else(|| windows::core::Error::from(windows::Win32::Foundation::E_POINTER))));
            Ok(())
        }));
        // SAFETY: `parent` is a window handle supplied by the caller on this
        // thread; the handler is a valid COM object.
        unsafe { env.CreateCoreWebView2Controller(parent, &handler) }
            .map_err(|e| err("Could not create the web view", e))?;
        let controller = pump_until(&rx, CREATE_TIMEOUT, "the web view to be created")?
            .map_err(|e| err("Could not create the web view", e))?;
        // SAFETY: `controller` is a live controller returned by the runtime.
        let webview = unsafe { controller.CoreWebView2() }
            .map_err(|e| err("Could not reach the web view", e))?;

        let shared = Rc::new(Shared {
            mode,
            parent,
            events,
            wake,
            doc: RefCell::new(Document::default()),
            doc_url: RefCell::new(String::new()),
            generation: Cell::new(0),
            nav_id: Cell::new(0),
            focused: Cell::new(false),
            stats: Cell::new(Stats::default()),
            reported: RefCell::new(Default::default()),
        });
        let wv = WebView { env, controller, webview, shared, closed: Cell::new(false) };
        if let Err(e) = wv.configure() {
            wv.close_inner();
            return Err(e);
        }
        Ok(wv)
    }

    /// Applies settings and installs every event handler.
    fn configure(&self) -> Result<(), String> {
        let editor = self.shared.mode == Mode::Editor;
        // SAFETY (whole block): all calls are COM calls on live interfaces owned
        // by `self`, made on the UI thread that created them. Optional
        // interfaces are obtained with `cast` and skipped if the runtime is older.
        unsafe {
            let s = self.webview.Settings().map_err(|e| err("Could not read web view settings", e))?;
            s.SetIsScriptEnabled(editor).map_err(|e| err("Could not configure scripting", e))?;
            s.SetIsWebMessageEnabled(editor).map_err(|e| err("Could not configure messaging", e))?;
            let _ = s.SetAreDefaultScriptDialogsEnabled(false);
            let _ = s.SetAreDevToolsEnabled(false);
            let _ = s.SetAreDefaultContextMenusEnabled(false);
            let _ = s.SetIsStatusBarEnabled(false);
            let _ = s.SetAreHostObjectsAllowed(false);
            let _ = s.SetIsBuiltInErrorPageEnabled(false);
            let _ = s.SetIsZoomControlEnabled(true);
            if let Ok(s3) = s.cast::<ICoreWebView2Settings3>() {
                let _ = s3.SetAreBrowserAcceleratorKeysEnabled(false);
            }
            if let Ok(s4) = s.cast::<ICoreWebView2Settings4>() {
                let _ = s4.SetIsPasswordAutosaveEnabled(false);
                let _ = s4.SetIsGeneralAutofillEnabled(false);
            }
            if let Ok(s6) = s.cast::<ICoreWebView2Settings6>() {
                let _ = s6.SetIsSwipeNavigationEnabled(false);
            }
            if let Ok(s8) = s.cast::<ICoreWebView2Settings8>() {
                // No SmartScreen lookups: every URL is ours, so they would only leak.
                let _ = s8.SetIsReputationCheckingRequired(false);
            }
            if let Ok(c4) = self.controller.cast::<ICoreWebView2Controller4>() {
                // Files dropped on a reader would navigate to file://; the editor
                // handles drops itself in script.
                let _ = c4.SetAllowExternalDrop(editor);
            }

            self.webview
                .AddWebResourceRequestedFilter(&HSTRING::from("*"), COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
                .map_err(|e| err("Could not install the request filter", e))?;
        }
        self.install_handlers().map_err(|e| err("Could not install web view handlers", e))
    }

    fn install_handlers(&self) -> windows::core::Result<()> {
        let mut token = EventRegistrationToken::default();
        let wv = &self.webview;

        // --- Requests: serve the document and its resources, block the rest.
        let sh = self.shared.clone();
        let env = self.env.clone();
        let h = WebResourceRequestedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            // SAFETY: `args` is valid for the duration of this callback.
            unsafe {
                let req = args.Request()?;
                let uri = get_string(|p| req.Uri(p));
                let mut ctx = COREWEBVIEW2_WEB_RESOURCE_CONTEXT::default();
                let _ = args.ResourceContext(&mut ctx);
                if let Some(rest) = uri.strip_prefix(ORIGIN) {
                    let path = rest.split(['?', '#']).next().unwrap_or("");
                    if path == REPORT_PATH {
                        if let Some(blocked) = read_csp_report(&req) {
                            sh.block(blocked);
                        }
                        let response = make_response(&env, 204, "No Content", "Content-Type: text/plain", b"")?;
                        args.SetResponse(&response)?;
                        return Ok(());
                    }
                    let doc = sh.doc.borrow();
                    let response = if path.is_empty() {
                        if uri == *sh.doc_url.borrow() {
                            let html = if doc.base_dir_rtl { with_base_rtl(&doc.html) } else { doc.html.clone() };
                            let headers = format!(
                                "Content-Type: text/html; charset=utf-8\r\nContent-Security-Policy: {}\r\n\
                                 Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer",
                                csp(sh.mode, doc.allow_remote)
                            );
                            sh.bump(|s| s.documents += 1);
                            make_response(&env, 200, "OK", &headers, html.as_bytes())?
                        } else {
                            make_response(&env, 404, "Not Found", "Content-Type: text/plain", b"")?
                        }
                    } else if let Some((mime, bytes)) = doc.resources.get(&percent_decode(path)) {
                        let mime: String = mime.chars().filter(|c| !c.is_control()).collect();
                        let headers = format!(
                            "Content-Type: {mime}\r\nContent-Security-Policy: {}\r\nCache-Control: no-store\r\n\
                             X-Content-Type-Options: nosniff",
                            csp(sh.mode, false)
                        );
                        sh.bump(|s| s.resources += 1);
                        make_response(&env, 200, "OK", &headers, bytes)?
                    } else {
                        make_response(&env, 404, "Not Found", "Content-Type: text/plain", b"")?
                    };
                    args.SetResponse(&response)?;
                    return Ok(());
                }
                let lower = uri.to_ascii_lowercase();
                if lower.starts_with("data:") || lower.starts_with("blob:") {
                    sh.bump(|s| s.passed += 1);
                    return Ok(());
                }
                let remote_ok = sh.mode == Mode::Reader
                    && sh.doc.borrow().allow_remote
                    && (lower.starts_with("https://") || lower.starts_with("http://"))
                    && ctx == COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE;
                if remote_ok {
                    sh.bump(|s| s.passed += 1);
                    return Ok(());
                }
                let response = make_response(&env, 403, "Blocked", "Content-Type: text/plain", b"")?;
                args.SetResponse(&response)?;
                sh.block(uri);
            }
            Ok(())
        }));
        // SAFETY: registering a valid handler on a live web view.
        unsafe { wv.add_WebResourceRequested(&h, &mut token)? };

        // --- Top-level navigation: only the current document.
        let sh = self.shared.clone();
        let h = NavigationStartingEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            // SAFETY: `args` is valid for the duration of this callback.
            unsafe {
                let uri = get_string(|p| args.Uri(p));
                if !uri.is_empty() && uri == *sh.doc_url.borrow() {
                    let mut id = 0u64;
                    let _ = args.NavigationId(&mut id);
                    sh.nav_id.set(id);
                    return Ok(());
                }
                args.SetCancel(true)?;
                // Host-initiated (Navigate) and user gestures are "user initiated";
                // meta refresh and script redirects are not, and must never open anything.
                if get_bool(|b| args.IsUserInitiated(b)) {
                    sh.emit(WebEvent::LinkClicked(uri));
                } else {
                    sh.block(uri);
                }
            }
            Ok(())
        }));
        // SAFETY: as above.
        unsafe { wv.add_NavigationStarting(&h, &mut token)? };

        let sh = self.shared.clone();
        let h = NavigationCompletedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            // SAFETY: `args` is valid for the duration of this callback.
            unsafe {
                let mut id = 0u64;
                let _ = args.NavigationId(&mut id);
                if id != sh.nav_id.get() {
                    return Ok(()); // a cancelled navigation
                }
                if get_bool(|b| args.IsSuccess(b)) {
                    sh.emit(WebEvent::Ready);
                } else {
                    let mut status = COREWEBVIEW2_WEB_ERROR_STATUS::default();
                    let _ = args.WebErrorStatus(&mut status);
                    if status != COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED {
                        sh.emit(WebEvent::Failed(format!("The message could not be displayed (error {}).", status.0)));
                    }
                }
            }
            Ok(())
        }));
        // SAFETY: as above.
        unsafe { wv.add_NavigationCompleted(&h, &mut token)? };

        // --- Frames: never navigate.
        let sh = self.shared.clone();
        let h = NavigationStartingEventHandler::create(Box::new(move |_, args| {
            if let Some(args) = args {
                // SAFETY: `args` is valid for the duration of this callback.
                unsafe {
                    let uri = get_string(|p| args.Uri(p));
                    args.SetCancel(true)?;
                    sh.block(uri);
                }
            }
            Ok(())
        }));
        // SAFETY: as above.
        unsafe { wv.add_FrameNavigationStarting(&h, &mut token)? };

        // --- New windows: never; report as a link.
        let sh = self.shared.clone();
        let h = NewWindowRequestedEventHandler::create(Box::new(move |_, args| {
            if let Some(args) = args {
                // SAFETY: `args` is valid for the duration of this callback.
                unsafe {
                    args.SetHandled(true)?;
                    let uri = get_string(|p| args.Uri(p));
                    if get_bool(|b| args.IsUserInitiated(b)) {
                        sh.emit(WebEvent::LinkClicked(uri));
                    } else {
                        sh.block(uri);
                    }
                }
            }
            Ok(())
        }));
        // SAFETY: as above.
        unsafe { wv.add_NewWindowRequested(&h, &mut token)? };

        // --- Permissions (camera, location, notifications, clipboard read...): deny.
        let h = PermissionRequestedEventHandler::create(Box::new(move |_, args| {
            if let Some(args) = args {
                // SAFETY: `args` is valid for the duration of this callback.
                unsafe { args.SetState(COREWEBVIEW2_PERMISSION_STATE_DENY)? };
            }
            Ok(())
        }));
        // SAFETY: as above.
        unsafe { wv.add_PermissionRequested(&h, &mut token)? };

        let sh = self.shared.clone();
        let h = ProcessFailedEventHandler::create(Box::new(move |_, args| {
            let mut kind = COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED;
            if let Some(args) = args {
                // SAFETY: `args` is valid for the duration of this callback.
                let _ = unsafe { args.ProcessFailedKind(&mut kind) };
            }
            // Helper processes (graphics, sound…) are restarted by the
            // runtime itself.
            if kind == COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED || kind == COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED {
                sh.emit(WebEvent::Crashed);
            }
            Ok(())
        }));
        // SAFETY: as above.
        unsafe { wv.add_ProcessFailed(&h, &mut token)? };

        // --- Optional interfaces (older runtimes simply skip these).
        if let Ok(wv4) = wv.cast::<ICoreWebView2_4>() {
            let sh = self.shared.clone();
            let h = DownloadStartingEventHandler::create(Box::new(move |_, args| {
                if let Some(args) = args {
                    // SAFETY: `args` is valid for the duration of this callback.
                    unsafe {
                        args.SetCancel(true)?;
                        args.SetHandled(true)?;
                        let uri = args.DownloadOperation().map(|d| get_string(|p| d.Uri(p))).unwrap_or_default();
                        sh.block(uri);
                    }
                }
                Ok(())
            }));
            // SAFETY: as above.
            unsafe { wv4.add_DownloadStarting(&h, &mut token)? };
        }
        if let Ok(wv10) = wv.cast::<ICoreWebView2_10>() {
            let h = BasicAuthenticationRequestedEventHandler::create(Box::new(move |_, args| {
                if let Some(args) = args {
                    // SAFETY: `args` is valid for the duration of this callback.
                    unsafe { args.SetCancel(true)? };
                }
                Ok(())
            }));
            // SAFETY: as above.
            unsafe { wv10.add_BasicAuthenticationRequested(&h, &mut token)? };
        }
        if let Ok(wv18) = wv.cast::<ICoreWebView2_18>() {
            let h = LaunchingExternalUriSchemeEventHandler::create(Box::new(move |_, args| {
                if let Some(args) = args {
                    // SAFETY: `args` is valid for the duration of this callback.
                    unsafe { args.SetCancel(true)? };
                }
                Ok(())
            }));
            // SAFETY: as above.
            unsafe { wv18.add_LaunchingExternalUriScheme(&h, &mut token)? };
        }

        // --- Messages from the editor page.
        if self.shared.mode == Mode::Editor {
            let sh = self.shared.clone();
            let h = WebMessageReceivedEventHandler::create(Box::new(move |_, args| {
                if let Some(args) = args {
                    // SAFETY: `args` is valid for the duration of this callback.
                    unsafe {
                        let source = get_string(|p| args.Source(p));
                        if source.starts_with(ORIGIN) {
                            let json = get_string(|p| args.WebMessageAsJson(p));
                            sh.emit(WebEvent::Message(json));
                        }
                    }
                }
                Ok(())
            }));
            // SAFETY: as above.
            unsafe { wv.add_WebMessageReceived(&h, &mut token)? };
        }

        // --- Keyboard: hand app shortcuts to the app.
        let sh = self.shared.clone();
        let h = AcceleratorKeyPressedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            // SAFETY: `args` is valid for the duration of this callback.
            unsafe {
                let mut kind = COREWEBVIEW2_KEY_EVENT_KIND::default();
                args.KeyEventKind(&mut kind)?;
                if kind != COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN && kind != COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN {
                    return Ok(());
                }
                let mut vk = 0u32;
                args.VirtualKey(&mut vk)?;
                let ctrl = key_down(VK_CONTROL.0 as u32);
                let shift = key_down(VK_SHIFT.0 as u32);
                let alt = key_down(VK_MENU.0 as u32) || kind == COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN;
                let altgr = ctrl && key_down(VK_RMENU.0 as u32);
                match classify_key(sh.mode, VIRTUAL_KEY(vk as u16), ctrl, alt, altgr) {
                    KeyAction::PassThrough => {}
                    KeyAction::App => {
                        args.SetHandled(true)?;
                        sh.emit(WebEvent::Key { vk, ctrl, shift, alt });
                    }
                }
            }
            Ok(())
        }));
        // SAFETY: as above.
        unsafe { self.controller.add_AcceleratorKeyPressed(&h, &mut token)? };

        // --- Focus: Tab/Shift+Tab out of the page returns focus to the parent (egui).
        let sh = self.shared.clone();
        let h = MoveFocusRequestedEventHandler::create(Box::new(move |_, args| {
            if let Some(args) = args {
                // SAFETY: `args` is valid; `parent` is the caller's window on this thread.
                unsafe {
                    args.SetHandled(true)?;
                    let _ = SetFocus(sh.parent);
                }
            }
            Ok(())
        }));
        // SAFETY: as above.
        unsafe { self.controller.add_MoveFocusRequested(&h, &mut token)? };
        let sh = self.shared.clone();
        let h = FocusChangedEventHandler::create(Box::new(move |_, _| {
            sh.focused.set(true);
            Ok(())
        }));
        // SAFETY: as above.
        unsafe { self.controller.add_GotFocus(&h, &mut token)? };
        let sh = self.shared.clone();
        let h = FocusChangedEventHandler::create(Box::new(move |_, _| {
            sh.focused.set(false);
            Ok(())
        }));
        // SAFETY: as above.
        unsafe { self.controller.add_LostFocus(&h, &mut token)? };
        Ok(())
    }

    /// Positions the web view, in physical pixels relative to the parent's client area.
    pub fn set_bounds(&self, x: i32, y: i32, w: i32, h: i32) {
        let r = RECT { left: x, top: y, right: x + w.max(0), bottom: y + h.max(0) };
        // SAFETY: COM call on a live controller on the UI thread.
        let _ = unsafe { self.controller.SetBounds(r) };
    }

    /// Shows or hides the web view (hide it while egui popups overlap it).
    pub fn set_visible(&self, visible: bool) {
        // SAFETY: COM call on a live controller on the UI thread.
        let _ = unsafe { self.controller.SetIsVisible(visible) };
    }

    /// Sets the colour shown before and behind the page (avoids a white flash
    /// in dark mode). Fully opaque.
    pub fn set_background(&self, r: u8, g: u8, b: u8) {
        if let Ok(c2) = self.controller.cast::<ICoreWebView2Controller2>() {
            // SAFETY: COM call on a live controller on the UI thread.
            let _ = unsafe { c2.SetDefaultBackgroundColor(COREWEBVIEW2_COLOR { A: 255, R: r, G: g, B: b }) };
        }
    }

    /// Replaces the shown document. [`WebEvent::Ready`] follows when it has loaded.
    pub fn load(&self, doc: Document) {
        if doc.html.len() > MAX_BODY {
            self.shared.emit(WebEvent::Failed("The message is too large to display.".into()));
            return;
        }
        let gen = self.shared.generation.get() + 1;
        self.shared.generation.set(gen);
        let url = format!("{ORIGIN}?doc={gen}");
        *self.shared.doc.borrow_mut() = doc;
        self.shared.reported.borrow_mut().clear();
        *self.shared.doc_url.borrow_mut() = url.clone();
        // SAFETY: COM call on a live web view on the UI thread.
        if let Err(e) = unsafe { self.webview.Navigate(&HSTRING::from(url)) } {
            self.shared.emit(WebEvent::Failed(err("Could not show the message", e)));
        }
    }

    /// Runs script in the page and ignores the result.
    pub fn exec(&self, js: &str) {
        let h = ExecuteScriptCompletedHandler::create(Box::new(|_, _| Ok(())));
        // SAFETY: COM call on a live web view on the UI thread.
        let _ = unsafe { self.webview.ExecuteScript(&HSTRING::from(js), &h) };
    }

    /// Runs script in the page; the JSON result arrives as
    /// [`WebEvent::ScriptResult`]`(id, json)`. On failure the result is
    /// `"null"` and a [`WebEvent::Failed`] precedes it.
    pub fn eval(&self, js: &str, id: u64) {
        let sh = self.shared.clone();
        let h = ExecuteScriptCompletedHandler::create(Box::new(move |hr, json| {
            match hr {
                Ok(()) => sh.emit(WebEvent::ScriptResult(id, json)),
                Err(e) => {
                    sh.emit(WebEvent::Failed(err("A script in the web view failed", e)));
                    sh.emit(WebEvent::ScriptResult(id, "null".into()));
                }
            }
            Ok(())
        }));
        // SAFETY: COM call on a live web view on the UI thread.
        if let Err(e) = unsafe { self.webview.ExecuteScript(&HSTRING::from(js), &h) } {
            self.shared.emit(WebEvent::Failed(err("Could not run a script in the web view", e)));
            self.shared.emit(WebEvent::ScriptResult(id, "null".into()));
        }
    }

    /// Gives keyboard focus to the web view.
    pub fn focus(&self) {
        // SAFETY: COM call on a live controller on the UI thread.
        let _ = unsafe { self.controller.MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC) };
    }

    /// Gives keyboard focus back to the parent window (call when the user
    /// clicks egui outside the web view).
    pub fn focus_parent(&self) {
        // SAFETY: `parent` is the caller's window, used on its own thread.
        let _ = unsafe { SetFocus(self.shared.parent) };
    }

    /// Whether the web view currently has keyboard focus.
    pub fn has_focus(&self) -> bool {
        self.shared.focused.get()
    }

    /// Tell the web view the parent window moved, so that dropdowns, the IME
    /// window and the spelling menu appear in the right place. Call on window move.
    pub fn notify_parent_moved(&self) {
        // SAFETY: COM call on a live controller on the UI thread.
        let _ = unsafe { self.controller.NotifyParentWindowPositionChanged() };
    }

    /// Prints the page to a PDF file without headers or footers; the outcome
    /// arrives as [`WebEvent::PdfDone`].
    pub fn print_to_pdf(&self, path: &Path) {
        let sh = self.shared.clone();
        let Ok(wv7) = self.webview.cast::<ICoreWebView2_7>() else {
            sh.emit(WebEvent::PdfDone(Err("This WebView2 runtime cannot print to PDF; please update it.".into())));
            return;
        };
        let settings = self.env.cast::<ICoreWebView2Environment6>().ok().and_then(|e6| {
            // SAFETY: COM calls on live objects on the UI thread.
            unsafe {
                let s = e6.CreatePrintSettings().ok()?;
                let _ = s.SetShouldPrintHeaderAndFooter(false);
                let _ = s.SetShouldPrintBackgrounds(true);
                Some(s)
            }
        });
        let out = path.to_path_buf();
        let h = PrintToPdfCompletedHandler::create(Box::new(move |hr, ok| {
            let result = match hr {
                Ok(()) if ok => Ok(out),
                Ok(()) => Err("Printing to PDF failed.".to_string()),
                Err(e) => Err(err("Printing to PDF failed", e)),
            };
            sh.emit(WebEvent::PdfDone(result));
            Ok(())
        }));
        // SAFETY: COM call on a live web view on the UI thread; strings and
        // handler outlive the call.
        if let Err(e) = unsafe { wv7.PrintToPdf(&HSTRING::from(path.as_os_str()), settings.as_ref(), &h) } {
            self.shared.emit(WebEvent::PdfDone(Err(err("Printing to PDF failed", e))));
        }
    }

    /// Opens the browser's print dialog (needs runtime 1.0.1518+); otherwise a
    /// [`WebEvent::Failed`] is sent.
    pub fn print(&self) {
        let r = match self.webview.cast::<ICoreWebView2_16>() {
            // SAFETY: COM call on a live web view on the UI thread.
            Ok(wv16) => unsafe { wv16.ShowPrintUI(COREWEBVIEW2_PRINT_DIALOG_KIND_BROWSER) }
                .map_err(|e| err("Could not open the print dialog", e)),
            Err(_) => Err("This WebView2 runtime cannot print; please update it.".into()),
        };
        if let Err(e) = r {
            self.shared.emit(WebEvent::Failed(e));
        }
    }

    /// Sets the zoom factor (1.0 = 100%), clamped to 25%..500%.
    pub fn set_zoom(&self, factor: f64) {
        let f = if factor.is_finite() { factor.clamp(0.25, 5.0) } else { 1.0 };
        // SAFETY: COM call on a live controller on the UI thread.
        let _ = unsafe { self.controller.SetZoomFactor(f) };
    }

    /// The current document's `<title>`.
    pub fn document_title(&self) -> String {
        // SAFETY: COM call on a live web view; `get_string` frees the result.
        get_string(|p| unsafe { self.webview.DocumentTitle(p) })
    }

    /// The URL the web view is currently showing.
    pub fn source(&self) -> String {
        // SAFETY: COM call on a live web view; `get_string` frees the result.
        get_string(|p| unsafe { self.webview.Source(p) })
    }

    /// Request counters since creation.
    pub fn stats(&self) -> Stats {
        self.shared.stats.get()
    }

    /// The underlying controller and web view, for features not wrapped here.
    /// Do not navigate them directly or change the hardening settings.
    pub fn raw(&self) -> (&ICoreWebView2Controller, &ICoreWebView2) {
        (&self.controller, &self.webview)
    }

    /// Closes the web view and its window.
    pub fn close(self) {
        self.close_inner();
    }

    fn close_inner(&self) {
        if !self.closed.replace(true) {
            // SAFETY: COM call on a live controller on the UI thread; after
            // Close the runtime releases our handlers.
            let _ = unsafe { self.controller.Close() };
        }
    }
}

impl Drop for WebView {
    fn drop(&mut self) {
        self.close_inner();
    }
}

enum KeyAction {
    /// Let the page (and the browser's text editing) have it.
    PassThrough,
    /// Mark handled and send [`WebEvent::Key`].
    App,
}

/// Decides who gets an accelerator key press.
fn classify_key(mode: Mode, vk: VIRTUAL_KEY, ctrl: bool, alt: bool, altgr: bool) -> KeyAction {
    use KeyAction::*;
    let modifier_only = [
        VK_CONTROL, VK_SHIFT, VK_MENU, VK_LCONTROL, VK_RCONTROL, VK_LSHIFT, VK_RSHIFT, VK_LMENU, VK_RMENU, VK_LWIN, VK_RWIN,
    ];
    if modifier_only.contains(&vk) {
        return PassThrough;
    }
    // Alt+F4 and Alt+Space belong to the window manager.
    if alt && !ctrl && (vk == VK_F4 || vk == VK_SPACE) {
        return PassThrough;
    }
    let editor = mode == Mode::Editor;
    // AltGr (reported as Ctrl+Alt) types characters on many layouts.
    if editor && altgr {
        return PassThrough;
    }
    let fkey = (VK_F1.0..=VK_F24.0).contains(&vk.0);
    let nav = [VK_LEFT, VK_RIGHT, VK_UP, VK_DOWN, VK_HOME, VK_END, VK_PRIOR, VK_NEXT];
    if ctrl && !alt {
        if nav.contains(&vk) || vk == VK_C || vk == VK_A || vk == VK_INSERT {
            return PassThrough;
        }
        if editor && [VK_B, VK_I, VK_U, VK_Z, VK_Y, VK_V, VK_X, VK_BACK, VK_DELETE].contains(&vk) {
            return PassThrough;
        }
        return App;
    }
    if alt || fkey {
        return App;
    }
    if !editor && (vk == VK_ESCAPE || vk == VK_DELETE) {
        return App;
    }
    PassThrough
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The composer page, for [`Mode::Editor`].
///
/// In rich mode `initial_body_html` becomes the content of a contenteditable
/// `<div id="ed">` (the app should sanitise it first); in plain-text mode it is
/// treated as plain text and placed, escaped, in a `<textarea id="ed">`.
/// `lang` is left unset so Windows' spell checker picks the language per word.
///
/// The page exposes `lf.cmd(name, value)`, `lf.setDir('rtl'|'ltr')`,
/// `lf.insertHtml(html)`, `lf.insertText(text)`, `lf.setHtml(html)`, `lf.get()`
/// (returns `{html, text}`) and `lf.focus()`, and posts
/// `{"type":"change","html":..,"text":..}` 150 ms after the last edit.
pub fn editor_html(initial_body_html: &str, rtl: bool, plain_text: bool, dark: bool) -> String {
    let (bg, fg, link, quote) = if dark {
        ("#1e1f22", "#e6e6e6", "#7ab7ff", "#5a5d63")
    } else {
        ("#ffffff", "#1b1b1b", "#0b5cad", "#c4c7cc")
    };
    let dir = if rtl { "rtl" } else { "ltr" };
    let scheme = if dark { "dark" } else { "light" };
    let body = if plain_text {
        format!(r#"<textarea id="ed" dir="auto" spellcheck="true" autofocus>{}</textarea>"#, escape_html(initial_body_html))
    } else {
        format!(r#"<div id="ed" contenteditable="true" dir="auto" spellcheck="true">{initial_body_html}</div>"#)
    };
    format!(
        r#"<!DOCTYPE html>
<html dir="{dir}"><head><meta charset="utf-8"><meta name="color-scheme" content="{scheme}">
<style>
html,body{{margin:0;height:100%;background:{bg};color:{fg}}}
body{{font:15px/1.5 "Segoe UI Variable Text","Segoe UI",Tahoma,sans-serif}}
#ed{{box-sizing:border-box;min-height:100%;padding:12px 16px;outline:none;overflow-wrap:anywhere;caret-color:{fg}}}
textarea#ed{{display:block;width:100%;height:100%;border:0;margin:0;resize:none;background:transparent;color:inherit;font:inherit;unicode-bidi:plaintext}}
#ed div:not([dir]),#ed p:not([dir]),#ed li:not([dir]){{unicode-bidi:plaintext;text-align:start}}
#ed img{{max-width:100%;height:auto}}
#ed a{{color:{link}}}
#ed blockquote{{margin:0 0 0 .8em;padding-inline-start:.8em;border-inline-start:3px solid {quote}}}
</style></head><body>{body}
<script>{EDITOR_JS}</script></body></html>"#
    )
}

const EDITOR_JS: &str = r#"
(function(){'use strict';
var ed=document.getElementById('ed');
var plain=ed.tagName==='TEXTAREA';
function post(m){try{window.chrome.webview.postMessage(m);}catch(e){}}
function get(){return plain?{html:'',text:ed.value}:{html:ed.innerHTML,text:ed.innerText};}
var timer=null;
function changed(){if(timer)clearTimeout(timer);timer=setTimeout(function(){timer=null;var g=get();post({type:'change',html:g.html,text:g.text});},150);}
ed.addEventListener('input',changed);
var BAD={SCRIPT:1,IFRAME:1,FRAME:1,FRAMESET:1,OBJECT:1,EMBED:1,APPLET:1,STYLE:1,LINK:1,META:1,BASE:1,FORM:1,TEMPLATE:1,NOSCRIPT:1};
var URLATTR={href:1,src:1,'xlink:href':1,action:1,formaction:1,srcset:1,background:1};
function clean(html){
  var doc=new DOMParser().parseFromString(String(html),'text/html');
  var all=doc.body.querySelectorAll('*');
  for(var i=all.length-1;i>=0;i--){var el=all[i];
    if(BAD[el.tagName.toUpperCase()]){el.remove();continue;}
    for(var j=el.attributes.length-1;j>=0;j--){var a=el.attributes[j],n=a.name.toLowerCase();
      if(n.indexOf('on')===0){el.removeAttribute(a.name);continue;}
      if(URLATTR[n]&&/^\s*(javascript|vbscript|file):/i.test(a.value)){el.removeAttribute(a.name);}
    }
  }
  return doc.body.innerHTML;
}
var hadCaret=false;
ed.addEventListener('focus',function(){hadCaret=true;});
ed.addEventListener('mousedown',function(){hadCaret=true;});
function caret(){
  var s=window.getSelection();
  var inside=s.rangeCount&&ed.contains(s.getRangeAt(0).commonAncestorContainer);
  var fresh=!hadCaret;
  ed.focus();hadCaret=true;
  if(plain){if(fresh){ed.selectionStart=ed.selectionEnd=ed.value.length;}return;}
  s=window.getSelection();
  if(fresh||!inside||!s.rangeCount||!ed.contains(s.getRangeAt(0).commonAncestorContainer)){
    var r=document.createRange();r.selectNodeContents(ed);r.collapse(false);s.removeAllRanges();s.addRange(r);
  }
}
function insertHtml(h){caret();if(plain){document.execCommand('insertText',false,String(h));}else{document.execCommand('insertHTML',false,clean(h));}changed();}
function insertImages(files){
  for(var i=0;i<files.length;i++){var f=files[i];if(!/^image\//.test(f.type))continue;
    (function(f){var rd=new FileReader();rd.onload=function(){insertHtml('<img src="'+rd.result+'">');};rd.readAsDataURL(f);})(f);}
}
function imageFiles(dt){var out=[];if(!dt)return out;var fs=dt.files||[];for(var i=0;i<fs.length;i++){if(/^image\//.test(fs[i].type))out.push(fs[i]);}return out;}
ed.addEventListener('paste',function(e){
  if(plain)return;
  var cd=e.clipboardData;if(!cd)return;
  var html=cd.getData('text/html');
  if(html){e.preventDefault();insertHtml(html);return;}
  var imgs=imageFiles(cd);
  if(imgs.length){e.preventDefault();insertImages(imgs);}
});
document.addEventListener('dragover',function(e){if(e.dataTransfer&&e.dataTransfer.types&&Array.prototype.indexOf.call(e.dataTransfer.types,'Files')>=0)e.preventDefault();});
document.addEventListener('drop',function(e){
  var dt=e.dataTransfer;if(!dt)return;
  if(dt.files&&dt.files.length){e.preventDefault();
    if(plain){post({type:'files-dropped',count:dt.files.length});return;}
    var imgs=imageFiles(dt);insertImages(imgs);
    if(imgs.length<dt.files.length)post({type:'files-dropped',count:dt.files.length-imgs.length});
    return;}
  if(plain)return;
  var html=dt.getData('text/html');
  if(html){e.preventDefault();insertHtml(html);}
});
var CMDS={bold:1,italic:1,underline:1,strikeThrough:1,insertUnorderedList:1,insertOrderedList:1,createLink:1,unlink:1,formatBlock:1,foreColor:1,removeFormat:1,justifyLeft:1,justifyCenter:1,justifyRight:1,undo:1,redo:1,indent:1,outdent:1};
function block(n){var BL={P:1,DIV:1,LI:1,BLOCKQUOTE:1,H1:1,H2:1,H3:1,H4:1,H5:1,H6:1,PRE:1,TD:1,TH:1};
  while(n&&n!==ed){if(n.nodeType===1&&BL[n.tagName])return n;n=n.parentNode;}return null;}
window.lf={
  cmd:function(name,value){
    if(plain||!CMDS[name])return false;
    caret();
    if(name==='createLink'&&!/^\s*(https?:|mailto:)/i.test(String(value||'')))return false;
    if(name==='formatBlock'&&value&&String(value).charAt(0)!=='<')value='<'+value+'>';
    var ok=document.execCommand(name,false,value===undefined?null:value);changed();return ok;
  },
  setDir:function(d){
    d=d==='rtl'?'rtl':'ltr';
    if(plain){ed.dir=d;changed();return true;}
    caret();
    var s=window.getSelection();var n=s.rangeCount?s.getRangeAt(0).startContainer:null;
    var b=block(n);
    if(!b){document.execCommand('formatBlock',false,'<div>');s=window.getSelection();b=block(s.rangeCount?s.getRangeAt(0).startContainer:null);}
    if(b){b.setAttribute('dir',d);b.style.textAlign='';}else{ed.dir=d;}
    changed();return true;
  },
  insertHtml:function(h){insertHtml(h);return true;},
  insertText:function(t){caret();document.execCommand('insertText',false,String(t));changed();return true;},
  setHtml:function(h){if(plain){ed.value=String(h);}else{ed.innerHTML=clean(h);}changed();return true;},
  get:get,
  focus:function(){caret();return true;}
};
})();
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csp_reader_blocks_remote_by_default() {
        let c = csp(Mode::Reader, false);
        assert!(c.contains("script-src 'none'"));
        assert!(c.contains("img-src https://message.mailforge.invalid data:;"));
        assert!(c.contains("report-uri https://message.mailforge.invalid/"));
        assert!(csp(Mode::Reader, true).contains("https: http:"));
        assert!(csp(Mode::Editor, true).contains("script-src 'unsafe-inline'"));
    }

    #[test]
    fn rtl_style_goes_after_doctype() {
        let h = with_base_rtl("<!DOCTYPE html><p>x");
        assert!(h.starts_with("<!DOCTYPE html><style>"));
        assert!(with_base_rtl("<p>x").starts_with("<style>"));
    }

    #[test]
    fn decode_paths() {
        assert_eq!(percent_decode("cid/a%40b"), "cid/a@b");
        assert_eq!(percent_decode("cid/%"), "cid/%");
        assert_eq!(percent_decode("cid/%4"), "cid/%4");
    }

    #[test]
    fn editor_escapes_plain_text() {
        let h = editor_html("<b>&", false, true, false);
        assert!(h.contains("&lt;b&gt;&amp;</textarea>"));
    }

    #[test]
    fn keys() {
        assert!(matches!(classify_key(Mode::Reader, VK_C, true, false, false), KeyAction::PassThrough));
        assert!(matches!(classify_key(Mode::Reader, VIRTUAL_KEY(b'P' as u16), true, false, false), KeyAction::App));
        assert!(matches!(classify_key(Mode::Editor, VK_B, true, false, false), KeyAction::PassThrough));
        assert!(matches!(classify_key(Mode::Reader, VK_B, true, false, false), KeyAction::App));
        assert!(matches!(classify_key(Mode::Reader, VK_ESCAPE, false, false, false), KeyAction::App));
        assert!(matches!(classify_key(Mode::Editor, VK_ESCAPE, false, false, false), KeyAction::PassThrough));
        assert!(matches!(classify_key(Mode::Editor, VIRTUAL_KEY(b'Q' as u16), true, true, true), KeyAction::PassThrough));
        assert!(matches!(classify_key(Mode::Reader, VK_F4, false, true, false), KeyAction::PassThrough));
    }
}
