//! Verification program for `webview` (MailForge; the Cargo package is still named `letterforge`).
//!
//! Opens a plain Win32 window, hosts a Reader and an Editor web view, and
//! checks the hardening. Loads nothing from the internet: every remote URL used
//! here is under the reserved `.test` TLD and must be blocked by the module.
//! Prints one PASS/FAIL line per check and exits on its own (watchdog: 30 s).

use std::collections::HashMap;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use letterforge::webview::{self, Document, Mode, WebEvent, WebView};
use windows::core::{w, HSTRING};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::*;

extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    // SAFETY: default processing for our own window.
    unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
}

fn create_window() -> HWND {
    // SAFETY: standard window class registration and creation on this thread.
    unsafe {
        let hinst = GetModuleHandleW(None).expect("module handle");
        let class = w!("MailForgeWebViewSpike");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(wndproc),
            hInstance: hinst.into(),
            lpszClassName: class,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            ..Default::default()
        };
        RegisterClassW(&wc);
        CreateWindowExW(
            WINDOW_EX_STYLE::default(),
            class,
            w!("MailForge WebView spike"),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            900,
            700,
            None,
            None,
            hinst,
            None,
        )
        .expect("create window")
    }
}

/// Pumps messages and collects events until `pred` matches one or the timeout passes.
fn wait_for(
    rx: &mpsc::Receiver<WebEvent>,
    log: &mut Vec<WebEvent>,
    timeout: Duration,
    mut pred: impl FnMut(&WebEvent) -> bool,
) -> Option<WebEvent> {
    let end = Instant::now() + timeout;
    loop {
        while let Ok(ev) = rx.try_recv() {
            log.push(ev.clone());
            if pred(&ev) {
                return Some(ev);
            }
        }
        if Instant::now() >= end {
            return None;
        }
        // SAFETY: message pumping on the UI thread.
        unsafe {
            let mut msg = MSG::default();
            while PeekMessageW(&mut msg, HWND::default(), 0, 0, PM_REMOVE).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            MsgWaitForMultipleObjectsEx(None, 20, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        }
    }
}

fn tiny_png() -> Vec<u8> {
    let mut out = Vec::new();
    let img = image::RgbaImage::from_pixel(4, 4, image::Rgba([200, 30, 30, 255]));
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
        .expect("encode png");
    out
}

struct Report {
    failures: u32,
}

impl Report {
    fn check(&mut self, name: &str, ok: bool, detail: impl AsRef<str>) {
        if ok {
            println!("PASS  {name}  {}", detail.as_ref());
        } else {
            self.failures += 1;
            println!("FAIL  {name}  {}", detail.as_ref());
        }
    }
}

fn main() {
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(30));
        println!("FAIL  watchdog: the spike did not finish within 30 s");
        std::process::exit(2);
    });
    let mut r = Report { failures: 0 };

    // 1. Runtime version.
    let version = webview::runtime_version();
    println!("INFO  WebView2 runtime: {version:?}");
    r.check("runtime installed", version.is_some(), "");
    if version.is_none() {
        std::process::exit(1);
    }

    let base = std::env::temp_dir().join("mailforge-webview-spike");
    let udf = base.join("udf");
    let _ = std::fs::create_dir_all(&base);
    let hwnd = create_window();
    let mut rect = RECT::default();
    // SAFETY: our own window.
    unsafe {
        let _ = GetClientRect(hwnd, &mut rect);
    }
    let (tx, rx) = mpsc::channel::<WebEvent>();
    let mut log = Vec::new();

    // 2. Reader.
    let t0 = Instant::now();
    let reader = WebView::create(hwnd.0 as isize, &udf, Mode::Reader, tx.clone(), Box::new(|| {}));
    let t_reader = t0.elapsed();
    let reader = match reader {
        Ok(v) => v,
        Err(e) => {
            r.check("create reader", false, e);
            std::process::exit(1);
        }
    };
    println!("INFO  reader created in {} ms (cold: includes environment/browser start)", t_reader.as_millis());
    reader.set_background(30, 31, 34);
    reader.set_bounds(0, 0, rect.right / 2, rect.bottom);

    let mut resources = HashMap::new();
    resources.insert("cid/logo".to_string(), ("image/png".to_string(), tiny_png()));
    let html = r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>Spike message</title>
<meta http-equiv="refresh" content="1;url=https://refresh.example.test/">
<style>body{background:url(https://tracker.example.test/bg.png);font-family:Segoe UI}</style></head>
<body><p>Hello reader. سڵاو</p>
<script>document.title='SCRIPT RAN'</script>
<img src="https://tracker.example.test/p.gif" width=1 height=1>
<img src="cid/logo" width=16 height=16 alt="logo">
<img src="data:image/gif;base64,R0lGODlhAQABAAAAACw=" width=1 height=1>
<iframe src="https://frame.example.test/"></iframe>
<p><a href="https://example.test/">a link</a> <a href="mailto:a@example.test">mail</a></p>
<p>"#
        .to_string()
        + &"Filler text for the PDF. ".repeat(200)
        + "</p></body></html>";
    reader.load(Document { html, resources, allow_remote: false, base_dir_rtl: false });
    let ready = wait_for(&rx, &mut log, Duration::from_secs(10), |e| matches!(e, WebEvent::Ready));
    r.check("reader Ready", ready.is_some(), "");
    // Let late requests (and the 1 s meta refresh) happen.
    wait_for(&rx, &mut log, Duration::from_millis(1800), |_| false);

    let title = reader.document_title();
    r.check("script did not run", title != "SCRIPT RAN" && title == "Spike message", format!("title = {title:?}"));
    let blocked: Vec<String> = log
        .iter()
        .filter_map(|e| if let WebEvent::Blocked(u) = e { Some(u.clone()) } else { None })
        .collect();
    println!("INFO  blocked: {blocked:?}");
    r.check("tracker <img> blocked + reported", blocked.iter().any(|u| u.contains("tracker.example.test/p.gif")), "");
    r.check("tracker CSS background blocked + reported", blocked.iter().any(|u| u.contains("tracker.example.test/bg.png")), "");
    let stats = reader.stats();
    println!("INFO  stats: {stats:?}");
    r.check("cid resource served from memory", stats.resources >= 1, format!("resources served = {}", stats.resources));
    r.check(
        "meta refresh cancelled, not reported as a click",
        blocked.iter().any(|u| u.contains("refresh.example.test"))
            && !log.iter().any(|e| matches!(e, WebEvent::LinkClicked(u) if u.contains("refresh"))),
        "",
    );
    println!(
        "INFO  iframe reported as blocked: {} (CSP frame-src 'none' may stop it before any request)",
        blocked.iter().any(|u| u.contains("frame.example.test"))
    );
    println!("INFO  data: URL seen by WebResourceRequested: {} (passed = {})", stats.passed > 0, stats.passed);

    // Programmatic navigation to the link must become LinkClicked + cancel.
    let doc_url = reader.source();
    // SAFETY: COM call on the live web view on this thread.
    let _ = unsafe { reader.raw().1.Navigate(&HSTRING::from("https://example.test/")) };
    let clicked = wait_for(&rx, &mut log, Duration::from_secs(5), |e| matches!(e, WebEvent::LinkClicked(_)));
    wait_for(&rx, &mut log, Duration::from_millis(300), |_| false);
    r.check(
        "navigation becomes LinkClicked and is cancelled",
        matches!(&clicked, Some(WebEvent::LinkClicked(u)) if u == "https://example.test/") && reader.source() == doc_url,
        format!("event = {clicked:?}, source = {}", reader.source()),
    );

    // 3. PDF.
    let pdf = base.join("out.pdf");
    let _ = std::fs::remove_file(&pdf);
    reader.print_to_pdf(&pdf);
    let done = wait_for(&rx, &mut log, Duration::from_secs(10), |e| matches!(e, WebEvent::PdfDone(_)));
    let size = std::fs::metadata(&pdf).map(|m| m.len()).unwrap_or(0);
    r.check(
        "print to PDF",
        matches!(done, Some(WebEvent::PdfDone(Ok(_)))) && size > 1024,
        format!("{} bytes at {}", size, pdf.display()),
    );

    // 4. Editor.
    let t1 = Instant::now();
    let editor = WebView::create(hwnd.0 as isize, &udf, Mode::Editor, tx.clone(), Box::new(|| {}));
    let t_editor = t1.elapsed();
    let editor = match editor {
        Ok(v) => v,
        Err(e) => {
            r.check("create editor", false, e);
            std::process::exit(1);
        }
    };
    println!("INFO  editor created in {} ms (warm: environment reused)", t_editor.as_millis());
    editor.set_background(30, 31, 34);
    editor.set_bounds(rect.right / 2, 0, rect.right - rect.right / 2, rect.bottom);
    let kurdish = "سڵاو لە هەمووان";
    editor.load(Document { html: webview::editor_html(kurdish, true, false, true), ..Default::default() });
    let ready = wait_for(&rx, &mut log, Duration::from_secs(10), |e| matches!(e, WebEvent::Ready));
    r.check("editor Ready", ready.is_some(), "");
    editor.exec("lf.insertText(' — test')");
    let msg = wait_for(&rx, &mut log, Duration::from_secs(5), |e| matches!(e, WebEvent::Message(m) if m.contains("\"change\"")));
    r.check("editor posts a change message", msg.is_some(), format!("{msg:?}"));
    editor.eval("lf.get()", 7);
    let res = wait_for(&rx, &mut log, Duration::from_secs(5), |e| matches!(e, WebEvent::ScriptResult(7, _)));
    let text = match &res {
        Some(WebEvent::ScriptResult(_, json)) => serde_json::from_str::<serde_json::Value>(json)
            .ok()
            .and_then(|v| v.get("text").and_then(|t| t.as_str()).map(str::to_string))
            .unwrap_or_default(),
        _ => String::new(),
    };
    r.check("editor get() has Kurdish + inserted text", text.contains(kurdish) && text.contains("— test"), format!("text = {text:?}"));

    // Editor ignores remote images and scripts injected by paste-like insertHtml.
    editor.exec("lf.insertHtml('<img src=\"https://tracker.example.test/e.png\" onerror=\"document.title=1\"><script>document.title=2</script>')");
    editor.eval("document.getElementById('ed').innerHTML", 8);
    let res = wait_for(&rx, &mut log, Duration::from_secs(5), |e| matches!(e, WebEvent::ScriptResult(8, _)));
    let inner = match res {
        Some(WebEvent::ScriptResult(_, j)) => j,
        _ => String::new(),
    };
    r.check("editor insertHtml strips script and on* attributes", !inner.contains("onerror") && !inner.contains("<script"), "");
    wait_for(&rx, &mut log, Duration::from_millis(500), |_| false);
    let eblocked = log.iter().any(|e| matches!(e, WebEvent::Blocked(u) if u.contains("e.png")));
    println!("INFO  editor remote image reported as blocked: {eblocked}");

    let failed: Vec<&WebEvent> = log.iter().filter(|e| matches!(e, WebEvent::Failed(_))).collect();
    println!("INFO  Failed events: {failed:?}");

    reader.close();
    editor.close();
    // SAFETY: our own window.
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
    println!("{}", if r.failures == 0 { "ALL PASS" } else { "SOME CHECKS FAILED" });
    std::process::exit(if r.failures == 0 { 0 } else { 1 });
}
