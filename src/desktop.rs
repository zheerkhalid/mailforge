//! Desktop integration: the tray icon and its menu, "start with Windows",
//! taskbar flashing and the single-instance handshake.
//!
//! A small hidden window on its own thread receives the messages, so they
//! arrive even while the main window is hidden. When a second copy of
//! MailForge is started (for example by clicking a `mailto:` link), it hands
//! its command line to the running copy through `WM_COPYDATA` and exits.

use crate::reg;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Mutex;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT,
    POINT, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, DeleteObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
    DIB_RGB_COLORS, HBITMAP,
};
use windows::Win32::System::DataExchange::COPYDATASTRUCT;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::*;

fn hwnd(raw: isize) -> HWND {
    HWND(raw as *mut std::ffi::c_void)
}

// --------------------------------------------------------------------------------------
// Window helpers
// --------------------------------------------------------------------------------------

/// Shows the window (if hidden or minimised) and brings it to the front.
pub fn show_and_focus(raw: isize) {
    if raw == 0 {
        return;
    }
    // SAFETY: a window handle of this process; stale handles just fail.
    unsafe {
        if !IsWindowVisible(hwnd(raw)).as_bool() {
            let _ = ShowWindow(hwnd(raw), SW_SHOW);
        }
        if IsIconic(hwnd(raw)).as_bool() {
            let _ = ShowWindow(hwnd(raw), SW_RESTORE);
        }
        let _ = SetForegroundWindow(hwnd(raw));
    }
}

/// Hides the window completely (it stays reachable from the tray icon).
pub fn hide_window(raw: isize) {
    if raw == 0 {
        return;
    }
    // SAFETY: a window handle of this process; stale handles just fail.
    unsafe {
        let _ = ShowWindow(hwnd(raw), SW_HIDE);
    }
}

/// Is the window shown (not hidden to the tray)?
pub fn is_visible(raw: isize) -> bool {
    // SAFETY: a window handle of this process; stale handles return false.
    raw != 0 && unsafe { IsWindowVisible(hwnd(raw)).as_bool() }
}

/// A frame was asked for while the window is hidden and has not run yet.
static FRAME_ASKED: AtomicBool = AtomicBool::new(false);

/// Makes the user interface run once more, also while its window is hidden.
/// Windows sends no paint messages to hidden windows, and without one the
/// window library never calls the program: new mail would not be announced
/// and "Exit" in the tray menu would do nothing. So one is posted by hand.
pub fn wake_window(raw: isize, repaint: impl Fn()) {
    repaint();
    if raw != 0 && !is_visible(raw) && !FRAME_ASKED.swap(true, Ordering::SeqCst) {
        // SAFETY: posting to a window of this process; stale handles just fail.
        let sent = unsafe { PostMessageW(hwnd(raw), WM_PAINT, WPARAM(0), LPARAM(0)) };
        if sent.is_err() {
            FRAME_ASKED.store(false, Ordering::SeqCst);
        }
    }
}

/// To be called at the start of every frame.
pub fn frame_started() {
    FRAME_ASKED.store(false, Ordering::SeqCst);
}

/// Is this window the one the user is working in right now?
pub fn is_foreground(raw: isize) -> bool {
    // SAFETY: no arguments.
    raw != 0 && unsafe { GetForegroundWindow() } == hwnd(raw)
}

/// Flashes the taskbar button until the user brings the window to the front.
/// Does nothing if the window already is in front.
pub fn flash_taskbar(raw: isize) {
    if raw == 0 || is_foreground(raw) {
        return;
    }
    let info = FLASHWINFO {
        cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
        hwnd: hwnd(raw),
        dwFlags: FLASHW_TRAY | FLASHW_TIMERNOFG,
        uCount: 0,
        dwTimeout: 0,
    };
    // SAFETY: a fully initialised structure; stale handles just fail.
    unsafe {
        let _ = FlashWindowEx(&info);
    }
}

// --------------------------------------------------------------------------------------
// Events and the background message window
// --------------------------------------------------------------------------------------

/// Something the user did outside the main window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DesktopEvent {
    /// The tray icon was clicked, "Open MailForge" was chosen, or another copy
    /// was started without arguments (the window has already been shown).
    Show,
    /// "Exit" was chosen in the tray menu.
    Exit,
    /// "New message" was chosen in the tray menu (the window has been shown).
    Compose,
    /// "Check mail" was chosen in the tray menu (the window is left as is).
    CheckMail,
    /// Another copy was started with these arguments, for example
    /// `["mailto:someone@example.test"]` (the window has already been shown).
    Args(Vec<String>),
}

const WM_TRAY: u32 = WM_APP + 1;
const WM_UPDATE_TRAY: u32 = WM_APP + 3;
const WM_QUIT_THREAD: u32 = WM_APP + 4;
const WM_SHOW_MAIN: u32 = WM_APP + 5;
const MENU_SHOW: usize = 1;
const MENU_COMPOSE: usize = 2;
const MENU_CHECK: usize = 3;
const MENU_EXIT: usize = 4;
const CLASS_NAME: PCWSTR = w!("ZheerKhalid.MailForge.DesktopWindow");
const MUTEX_NAME: PCWSTR = w!("MailForge.Running");
/// Marks our `WM_COPYDATA` messages ("MFAR": MailForge arguments).
const COPYDATA_ARGS: usize = 0x4D46_4152;
/// Upper bound for a forwarded command line, in UTF-16 units.
const MAX_ARGS_UNITS: usize = 32 * 1024;
/// The tray tooltip holds at most 127 characters plus the terminating NUL.
const TIP_UNITS: usize = 127;

struct State {
    tx: Sender<DesktopEvent>,
    wake: Box<dyn Fn() + Send>,
    main_window: isize,
    /// What the caller asked for.
    want_tray: bool,
    tip: String,
    unread: u32,
    /// What is currently shown in the notification area.
    shown: bool,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);
/// Explorer broadcasts this after it restarts; the tray icon must be re-added.
static TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

fn with_state<T>(f: impl FnOnce(&mut State) -> T) -> Option<T> {
    STATE.lock().ok()?.as_mut().map(f)
}

fn emit(event: DesktopEvent) {
    with_state(|s| {
        let _ = s.tx.send(event);
        (s.wake)();
    });
}

fn main_window() -> isize {
    with_state(|s| s.main_window).unwrap_or(0)
}

fn show_main(event: DesktopEvent) {
    show_and_focus(main_window());
    emit(event);
}

// --------------------------------------------------------------------------------------
// Tray icon images
// --------------------------------------------------------------------------------------

/// The 256 px application icon rendered by the build script.
const ICON_PNG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/icon-256.png"));

/// Icons owned by the background thread (handles stored as integers).
#[derive(Default)]
struct Icons {
    plain: isize,
    badge: isize,
    /// `plain` came from `LoadImageW` without `LR_SHARED` and must be destroyed.
    plain_owned: bool,
}

thread_local! {
    static ICONS: std::cell::RefCell<Icons> = std::cell::RefCell::new(Icons::default());
}

/// Draws a small unread dot (amber with a white ring) on the upper-right
/// corner of a square RGBA image.
fn add_badge(rgba: &mut [u8], size: u32) {
    let s = size as f32;
    let (cx, cy) = (s * 0.74, s * 0.26);
    let r_dot = s * 0.22;
    let r_ring = r_dot + (s * 0.07).max(1.0);
    for y in 0..size {
        for x in 0..size {
            let (dx, dy) = (x as f32 + 0.5 - cx, y as f32 + 0.5 - cy);
            let d = (dx * dx + dy * dy).sqrt();
            // Coverage with a one-pixel soft edge.
            let ring = (r_ring - d + 0.5).clamp(0.0, 1.0);
            if ring <= 0.0 {
                continue;
            }
            let dot = (r_dot - d + 0.5).clamp(0.0, 1.0);
            // Colour inside the ring: white blended into amber.
            let c = [
                255.0,
                255.0 + (0xb8 as f32 - 255.0) * dot,
                255.0 + (0x2e as f32 - 255.0) * dot,
            ];
            let i = ((y * size + x) * 4) as usize;
            let Some(px) = rgba.get_mut(i..i + 4) else {
                continue;
            };
            let a0 = px[3] as f32 / 255.0;
            let a = ring + a0 * (1.0 - ring);
            for k in 0..3 {
                let v = if a > 0.0 {
                    (c[k] * ring + px[k] as f32 * a0 * (1.0 - ring)) / a
                } else {
                    0.0
                };
                px[k] = v.round().clamp(0.0, 255.0) as u8;
            }
            px[3] = (a * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }
}

/// The application icon at `size` pixels as RGBA, optionally with the dot.
fn icon_rgba(size: u32, badge: bool) -> Option<Vec<u8>> {
    let img = image::load_from_memory_with_format(ICON_PNG, image::ImageFormat::Png).ok()?;
    let small = image::imageops::resize(
        &img.to_rgba8(),
        size,
        size,
        image::imageops::FilterType::Triangle,
    );
    let mut rgba = small.into_raw();
    if badge {
        add_badge(&mut rgba, size);
    }
    Some(rgba)
}

/// Builds an icon handle from RGBA pixels. Returns 0 on failure.
fn icon_from_rgba(rgba: &[u8], size: u32) -> isize {
    if size == 0 || rgba.len() != (size * size * 4) as usize {
        return 0;
    }
    let header = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: size as i32,
        // Negative height: rows run top to bottom, like the RGBA buffer.
        biHeight: -(size as i32),
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB.0,
        ..Default::default()
    };
    let info = BITMAPINFO {
        bmiHeader: header,
        ..Default::default()
    };
    // SAFETY: the DIB section is created with exactly size*size 32-bit
    // pixels, and we write that many bytes into it. All GDI objects created
    // here are deleted again; the icon keeps its own copies.
    unsafe {
        let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
        let Ok(color) = CreateDIBSection(None, &info, DIB_RGB_COLORS, &mut bits, None, 0) else {
            return 0;
        };
        if bits.is_null() {
            let _ = DeleteObject(color);
            return 0;
        }
        let dst = std::slice::from_raw_parts_mut(bits.cast::<u8>(), rgba.len());
        for (d, s) in dst
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(rgba.as_chunks::<4>().0)
        {
            *d = [s[2], s[1], s[0], s[3]];
        }
        // The AND mask is ignored for 32-bit icons with alpha, but required.
        let mask_bytes = vec![0u8; (size.div_ceil(16) * 2 * size) as usize];
        let mask: HBITMAP = CreateBitmap(
            size as i32,
            size as i32,
            1,
            1,
            Some(mask_bytes.as_ptr().cast()),
        );
        let ii = ICONINFO {
            fIcon: true.into(),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask,
            hbmColor: color,
        };
        let icon = CreateIconIndirect(&ii);
        let _ = DeleteObject(color);
        let _ = DeleteObject(mask);
        icon.map(|i| i.0 as isize).unwrap_or(0)
    }
}

/// The icon for the current unread state, created on first use.
fn current_icon(badge: bool) -> HICON {
    ICONS.with(|icons| {
        let mut icons = icons.borrow_mut();
        // SAFETY: plain metric query.
        let size = unsafe { GetSystemMetrics(SM_CXSMICON) }.clamp(16, 256) as u32;
        if icons.plain == 0 {
            // SAFETY: resource 1 is the application icon embedded by build.rs
            // (`1 ICON "mailforge.ico"`); a missing resource just fails.
            unsafe {
                let module = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();
                if let Ok(h) = LoadImageW(
                    HINSTANCE(module.0),
                    PCWSTR(std::ptr::without_provenance(1)),
                    IMAGE_ICON,
                    size as i32,
                    size as i32,
                    LR_DEFAULTCOLOR,
                ) {
                    icons.plain = h.0 as isize;
                    icons.plain_owned = true;
                }
            }
            if icons.plain == 0 {
                // Running from `cargo test` or an example: no resources.
                icons.plain = icon_rgba(size, false)
                    .map(|p| icon_from_rgba(&p, size))
                    .unwrap_or(0);
                icons.plain_owned = icons.plain != 0;
            }
            if icons.plain == 0 {
                // SAFETY: a stock icon; shared, never destroyed.
                icons.plain = unsafe { LoadIconW(HINSTANCE::default(), IDI_APPLICATION) }
                    .map(|h| h.0 as isize)
                    .unwrap_or(0);
                icons.plain_owned = false;
            }
        }
        if badge && icons.badge == 0 {
            icons.badge = icon_rgba(size, true)
                .map(|p| icon_from_rgba(&p, size))
                .unwrap_or(0);
        }
        let raw = if badge && icons.badge != 0 {
            icons.badge
        } else {
            icons.plain
        };
        HICON(raw as *mut std::ffi::c_void)
    })
}

fn destroy_icons() {
    ICONS.with(|icons| {
        let mut icons = icons.borrow_mut();
        // SAFETY: these icons were created by this thread and are no longer
        // used by the (already removed) tray icon.
        unsafe {
            if icons.badge != 0 {
                let _ = DestroyIcon(HICON(icons.badge as *mut _));
            }
            if icons.plain != 0 && icons.plain_owned {
                let _ = DestroyIcon(HICON(icons.plain as *mut _));
            }
        }
        *icons = Icons::default();
    });
}

/// Copies text into the fixed-size tooltip buffer, cutting at a character
/// boundary.
fn fill_tip(buf: &mut [u16; 128], text: &str) {
    buf.fill(0);
    let mut n = 0;
    for ch in text.chars() {
        let mut tmp = [0u16; 2];
        let enc = ch.encode_utf16(&mut tmp);
        if n + enc.len() > TIP_UNITS {
            break;
        }
        buf[n..n + enc.len()].copy_from_slice(enc);
        n += enc.len();
    }
}

/// Brings the notification area in line with the wanted state.
///
/// # Safety
/// Must be called on the background window's thread with its window handle.
unsafe fn sync_tray(window: HWND, force_add: bool) {
    let Some((want, shown, tip, unread)) =
        with_state(|s| (s.want_tray, s.shown, s.tip.clone(), s.unread))
    else {
        return;
    };
    let mut data = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: window,
        uID: 1,
        uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
        uCallbackMessage: WM_TRAY,
        ..Default::default()
    };
    if !want {
        if shown {
            let _ = Shell_NotifyIconW(NIM_DELETE, &data);
            with_state(|s| s.shown = false);
        }
        return;
    }
    data.hIcon = current_icon(unread > 0);
    fill_tip(
        &mut data.szTip,
        if tip.is_empty() { "MailForge" } else { &tip },
    );
    // Modify an icon we believe is there; add one otherwise. Fall back to
    // the other operation if Explorer disagrees.
    let (first, second) = if shown && !force_add {
        (NIM_MODIFY, NIM_ADD)
    } else {
        (NIM_ADD, NIM_MODIFY)
    };
    let ok =
        Shell_NotifyIconW(first, &data).as_bool() || Shell_NotifyIconW(second, &data).as_bool();
    with_state(|s| s.shown = ok);
}

/// # Safety
/// Must be called on the background window's thread with its window handle.
unsafe fn tray_menu(window: HWND) {
    let Ok(menu) = CreatePopupMenu() else { return };
    let _ = AppendMenuW(menu, MF_STRING, MENU_SHOW, w!("Open MailForge"));
    let _ = AppendMenuW(menu, MF_STRING, MENU_COMPOSE, w!("New message"));
    let _ = AppendMenuW(menu, MF_STRING, MENU_CHECK, w!("Check mail"));
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(menu, MF_STRING, MENU_EXIT, w!("Exit"));
    let _ = SetMenuDefaultItem(menu, MENU_SHOW as u32, 0);
    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    // Needed so the menu closes when the user clicks elsewhere.
    let _ = SetForegroundWindow(window);
    let choice = TrackPopupMenu(
        menu,
        TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
        pt.x,
        pt.y,
        0,
        window,
        None,
    );
    let _ = DestroyMenu(menu);
    match choice.0 as usize {
        MENU_SHOW => show_main(DesktopEvent::Show),
        MENU_COMPOSE => show_main(DesktopEvent::Compose),
        MENU_CHECK => emit(DesktopEvent::CheckMail),
        MENU_EXIT => {
            // The main window must be awake to process the exit.
            let main = main_window();
            if main != 0 && !is_visible(main) {
                let _ = ShowWindow(hwnd(main), SW_SHOWNOACTIVATE);
            }
            emit(DesktopEvent::Exit);
        }
        _ => {}
    }
}

// --------------------------------------------------------------------------------------
// Forwarded command lines
// --------------------------------------------------------------------------------------

/// Packs arguments as UTF-16, each followed by a NUL.
fn encode_args(args: &[String]) -> Vec<u16> {
    let mut out = Vec::new();
    for a in args {
        out.extend(a.encode_utf16().filter(|c| *c != 0));
        out.push(0);
    }
    out
}

/// Unpacks what [`encode_args`] produced. Tolerates a missing final NUL.
fn decode_args(units: &[u16]) -> Vec<String> {
    let units = units.strip_suffix(&[0]).unwrap_or(units);
    if units.is_empty() {
        return Vec::new();
    }
    units
        .split(|c| *c == 0)
        .map(String::from_utf16_lossy)
        .collect()
}

/// Reads our `WM_COPYDATA` payload, or `None` if it is not ours or malformed.
///
/// # Safety
/// `lparam` must be the `LPARAM` of a `WM_COPYDATA` message being handled
/// right now (the system keeps the data valid during the call).
unsafe fn read_copydata(lparam: LPARAM) -> Option<Vec<String>> {
    let cds = (lparam.0 as *const COPYDATASTRUCT).as_ref()?;
    if cds.dwData != COPYDATA_ARGS || cds.lpData.is_null() || cds.cbData % 2 != 0 {
        return None;
    }
    let len = cds.cbData as usize / 2;
    if len > MAX_ARGS_UNITS {
        return None;
    }
    // The pointer may not be 2-byte aligned; copy byte-wise.
    let bytes = std::slice::from_raw_parts(cds.lpData.cast::<u8>(), cds.cbData as usize);
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b))
        .collect();
    Some(decode_args(&units))
}

unsafe extern "system" fn wnd_proc(
    window: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let taskbar_created = TASKBAR_CREATED.load(Ordering::Relaxed);
    if taskbar_created != 0 && msg == taskbar_created {
        // Explorer restarted: the old icon is gone.
        with_state(|s| s.shown = false);
        sync_tray(window, true);
        return LRESULT(0);
    }
    match msg {
        WM_SHOW_MAIN => {
            show_main(DesktopEvent::Show);
            LRESULT(0)
        }
        WM_COPYDATA => match read_copydata(lparam) {
            Some(args) => {
                if args.is_empty() {
                    show_main(DesktopEvent::Show);
                } else {
                    show_main(DesktopEvent::Args(args));
                }
                LRESULT(1)
            }
            None => LRESULT(0),
        },
        WM_TRAY => {
            match lparam.0 as u32 {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => show_main(DesktopEvent::Show),
                WM_RBUTTONUP | WM_CONTEXTMENU => tray_menu(window),
                _ => {}
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if !is_visible(main_window()) {
                with_state(|s| (s.wake)());
            }
            LRESULT(0)
        }
        WM_UPDATE_TRAY => {
            sync_tray(window, false);
            LRESULT(0)
        }
        WM_QUIT_THREAD => {
            with_state(|s| s.want_tray = false);
            sync_tray(window, false);
            destroy_icons();
            let _ = DestroyWindow(window);
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(window, msg, wparam, lparam),
    }
}

/// Handle to the background message window. Dropping it removes the tray
/// icon and ends the thread.
pub struct Desktop {
    window: isize,
}

impl Desktop {
    /// Starts the background thread. `main_window` is the raw handle of the
    /// app window; `wake` is called after every event so the user interface
    /// runs and picks it up (it must work while the window is hidden).
    pub fn start(
        main_window: isize,
        tx: Sender<DesktopEvent>,
        wake: Box<dyn Fn() + Send>,
    ) -> Option<Desktop> {
        if let Ok(mut g) = STATE.lock() {
            *g = Some(State {
                tx,
                wake,
                main_window,
                want_tray: false,
                tip: String::new(),
                unread: 0,
                shown: false,
            });
        }
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<isize>();
        std::thread::Builder::new()
            .name("mailforge-desktop".into())
            .spawn(move || {
                // SAFETY: a standard window class, window and message loop,
                // all owned by this thread.
                unsafe {
                    TASKBAR_CREATED.store(
                        RegisterWindowMessageW(w!("TaskbarCreated")),
                        Ordering::Relaxed,
                    );
                    let module = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();
                    let class = WNDCLASSW {
                        lpfnWndProc: Some(wnd_proc),
                        hInstance: HINSTANCE(module.0),
                        lpszClassName: CLASS_NAME,
                        ..Default::default()
                    };
                    RegisterClassW(&class);
                    // A top-level (not message-only) window, so FindWindowW
                    // from a second copy and the TaskbarCreated broadcast
                    // both reach it. It is never shown.
                    let window = CreateWindowExW(
                        WS_EX_TOOLWINDOW,
                        CLASS_NAME,
                        w!("MailForge"),
                        WS_POPUP,
                        0,
                        0,
                        0,
                        0,
                        HWND::default(),
                        HMENU::default(),
                        HINSTANCE(module.0),
                        None,
                    );
                    let Ok(window) = window else {
                        let _ = ready_tx.send(0);
                        return;
                    };
                    // Let a lower-integrity second copy still hand over its
                    // arguments.
                    let _ = ChangeWindowMessageFilterEx(window, WM_COPYDATA, MSGFLT_ALLOW, None);
                    let _ = ready_tx.send(window.0 as isize);
                    // Snoozed mail and the like, while the window is hidden.
                    SetTimer(window, 1, 30_000, None);
                    let mut msg = MSG::default();
                    while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    destroy_icons();
                }
            })
            .ok()?;
        let window = ready_rx.recv().ok().filter(|w| *w != 0)?;
        Some(Desktop { window })
    }

    fn post(&self, msg: u32) {
        // SAFETY: posting to our own window; a stale handle just fails.
        unsafe {
            let _ = PostMessageW(hwnd(self.window), msg, WPARAM(0), LPARAM(0));
        }
    }

    /// Shows or removes the tray icon.
    pub fn set_tray(&self, on: bool) {
        with_state(|s| s.want_tray = on);
        self.post(WM_UPDATE_TRAY);
    }

    /// Sets the tray icon's hover text, e.g. "MailForge – 3 unread". At most
    /// 127 characters are shown; an empty text means "MailForge".
    pub fn set_tray_tooltip(&self, text: &str) {
        with_state(|s| s.tip = text.to_owned());
        self.post(WM_UPDATE_TRAY);
    }

    /// Switches the tray icon to the variant with a dot when there is unread
    /// mail, and back when `unread` is 0.
    pub fn set_tray_badge(&self, unread: u32) {
        let changed = with_state(|s| {
            let changed = (s.unread > 0) != (unread > 0);
            s.unread = unread;
            changed
        });
        if changed == Some(true) {
            self.post(WM_UPDATE_TRAY);
        }
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        self.post(WM_QUIT_THREAD);
    }
}

// --------------------------------------------------------------------------------------
// Single instance
// --------------------------------------------------------------------------------------

/// Exists for as long as this is the running copy of MailForge.
pub struct InstanceGuard(HANDLE);

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this value.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Tries to become the running copy without disturbing another one.
fn try_claim() -> Option<InstanceGuard> {
    // SAFETY: plain Win32 calls with valid strings.
    unsafe {
        let handle = CreateMutexW(None, false, MUTEX_NAME).ok()?;
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(handle);
            return None;
        }
        Some(InstanceGuard(handle))
    }
}

/// Hands `args` to the running copy (or just asks it to show itself when
/// `args` is empty). Returns false if no running copy's window was found.
fn forward_to_running(args: &[String]) -> bool {
    // SAFETY: plain Win32 calls; the COPYDATASTRUCT and its buffer live on
    // this stack frame for the whole (synchronous) SendMessageTimeoutW call.
    unsafe {
        let Ok(other) = FindWindowW(CLASS_NAME, PCWSTR::null()) else {
            return false;
        };
        if other.is_invalid() {
            return false;
        }
        // The user started this copy, so it may hand the right to take the
        // foreground over to the running one.
        let mut pid = 0u32;
        GetWindowThreadProcessId(other, Some(&mut pid));
        if pid != 0 {
            let _ = AllowSetForegroundWindow(pid);
        }
        if args.is_empty() {
            return PostMessageW(other, WM_SHOW_MAIN, WPARAM(0), LPARAM(0)).is_ok();
        }
        let mut units = encode_args(args);
        units.truncate(MAX_ARGS_UNITS);
        let cds = COPYDATASTRUCT {
            dwData: COPYDATA_ARGS,
            cbData: (units.len() * 2) as u32,
            lpData: units.as_mut_ptr().cast(),
        };
        let mut result = 0usize;
        let sent = SendMessageTimeoutW(
            other,
            WM_COPYDATA,
            WPARAM(0),
            LPARAM(&cds as *const COPYDATASTRUCT as isize),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            5000,
            Some(&mut result),
        );
        sent.0 != 0 && result != 0
    }
}

/// Claims the "running copy" role. Returns `None` when another copy already
/// has it; that copy then receives `args` (shown as
/// [`DesktopEvent::Args`]) or, if `args` is empty, is asked to show its
/// window. The caller should exit when `None` is returned.
pub fn single_instance(args: &[String]) -> Option<InstanceGuard> {
    if let Some(guard) = try_claim() {
        return Some(guard);
    }
    // The other copy may still be starting up and not have its window yet.
    for _ in 0..20 {
        if forward_to_running(args) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    None
}

// --------------------------------------------------------------------------------------
// Start with Windows
// --------------------------------------------------------------------------------------

const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE: &str = "MailForge";

/// The command stored in the Run key for this executable.
fn autostart_command() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    Some(format!("\"{}\" --tray", exe.display()))
}

/// Is MailForge set to start (in the tray) when the user signs in?
pub fn autostart_enabled() -> bool {
    reg::get_string(RUN_KEY, RUN_VALUE).is_some()
}

/// Adds or removes the per-user "start with Windows" entry.
pub fn set_autostart(on: bool) -> Result<(), String> {
    if on {
        let cmd = autostart_command().ok_or("Could not find the program path.")?;
        reg::set_string(RUN_KEY, RUN_VALUE, &cmd)
    } else {
        reg::delete_value(RUN_KEY, RUN_VALUE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_copy_claims_the_role() {
        // The test process itself plays "the running copy".
        let first = try_claim();
        if first.is_some() {
            assert!(try_claim().is_none(), "a second claim must fail");
            drop(first);
            let again = try_claim();
            assert!(
                again.is_some(),
                "the role is free again after the guard is dropped"
            );
        }
        // (If a real MailForge is running on this PC the role is taken:
        // nothing to check then, and nothing is disturbed.)
    }

    #[test]
    fn args_round_trip() {
        let args = vec![
            "mailto:dara@example.test?subject=%D8%B3%DA%B5%D8%A7%D9%88".to_string(),
            String::new(),
            "--tray".to_string(),
            "سڵاو 👋".to_string(),
        ];
        assert_eq!(decode_args(&encode_args(&args)), args);
        assert!(decode_args(&encode_args(&[])).is_empty());
        assert!(decode_args(&[]).is_empty());
        // No trailing NUL, embedded NULs dropped on the way in.
        let units: Vec<u16> = "a\0b".encode_utf16().collect();
        assert_eq!(decode_args(&units), vec!["a", "b"]);
        assert_eq!(decode_args(&encode_args(&["x\0y".into()])), vec!["xy"]);
        // Lone surrogates do not panic.
        assert_eq!(decode_args(&[0xD800, 0]).len(), 1);
    }

    #[test]
    fn tooltip_is_cut_at_a_character_boundary() {
        let mut buf = [1u16; 128];
        fill_tip(&mut buf, "MailForge – 3 unread");
        assert_eq!(crate::sys::from_wide(&buf), "MailForge – 3 unread");
        let long = "😀".repeat(100);
        fill_tip(&mut buf, &long);
        let text = crate::sys::from_wide(&buf);
        assert_eq!(text.chars().count(), 63, "63 pairs fit in 127 units");
        assert!(text.chars().all(|c| c == '😀'));
        assert_eq!(buf[127], 0);
    }

    #[test]
    fn badge_icon_has_a_dot() {
        let size = 32;
        let plain = icon_rgba(size, false).expect("icon decodes");
        let badged = icon_rgba(size, true).expect("icon decodes");
        assert_eq!(plain.len(), (size * size * 4) as usize);
        assert_ne!(plain, badged);
        // The centre of the dot is amber and opaque.
        let (x, y) = (23, 8);
        let i = ((y * size + x) * 4) as usize;
        assert_eq!(&badged[i..i + 4], &[255, 0xb8, 0x2e, 255]);
        // The lower-left corner is untouched.
        let j = ((28 * size + 4) * 4) as usize;
        assert_eq!(plain[j..j + 4], badged[j..j + 4]);
        // Odd input sizes are refused instead of crashing.
        assert_eq!(icon_from_rgba(&[0; 3], 1), 0);
        let mut tiny = vec![0u8; 4];
        add_badge(&mut tiny, 1);
    }
}
