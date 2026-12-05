//! OAuth2 sign-in for mail accounts: the authorization code flow with PKCE
//! and a loopback redirect, as RFC 8252 recommends for desktop programs.
//!
//! The client ID (and the optional client secret Google issues for desktop
//! apps) come from the user's Settings; none is built in.

use crate::autoconfig::OAuthProvider;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The program's name as shown to users (browser page, User-Agent).
pub const APP_NAME: &str = "LetterForge";

/// How long [`sign_in`] waits for the user to finish in the browser.
const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(300);
/// Timeout for requests to the token endpoint.
const TOKEN_TIMEOUT: Duration = Duration::from_secs(20);

/// A provider's OAuth2 endpoints and the scopes mail access needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoints {
    pub auth_url: String,
    pub token_url: String,
    pub scopes: Vec<String>,
}

/// The endpoints and scopes for `p`. Microsoft uses the `common` tenant, so
/// both personal and work accounts can sign in.
pub fn endpoints(p: OAuthProvider) -> Endpoints {
    match p {
        OAuthProvider::Google => Endpoints {
            auth_url: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            token_url: "https://oauth2.googleapis.com/token".into(),
            scopes: vec!["https://mail.google.com/".into()],
        },
        OAuthProvider::Microsoft => Endpoints {
            auth_url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize".into(),
            token_url: "https://login.microsoftonline.com/common/oauth2/v2.0/token".into(),
            scopes: vec![
                "https://outlook.office.com/IMAP.AccessAsUser.All".into(),
                "https://outlook.office.com/SMTP.Send".into(),
                "offline_access".into(),
            ],
        },
    }
}

/// A PKCE code verifier and its S256 challenge (RFC 7636).
#[derive(Clone, Debug)]
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

const UNRESERVED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

/// A fresh verifier of 64 characters from the unreserved set, and its
/// challenge.
pub fn pkce() -> Pkce {
    let n = UNRESERVED.len(); // 66
    let limit = (256 / n * n) as u8; // reject bytes >= 198 to avoid bias
    let mut verifier = String::with_capacity(64);
    while verifier.len() < 64 {
        for b in crate::util::random_bytes(96) {
            if b < limit && verifier.len() < 64 {
                verifier.push(UNRESERVED[b as usize % n] as char);
            }
        }
    }
    let challenge = pkce_challenge(&verifier);
    Pkce { verifier, challenge }
}

/// The S256 challenge for a verifier: base64url (no padding) of its SHA-256.
pub fn pkce_challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Tokens from a successful sign-in or refresh.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// Unix seconds when the access token stops working.
    pub expires_at: i64,
}

/// One sign-in in progress: a loopback listener waiting for the browser.
pub struct Flow {
    listener: TcpListener,
    port: u16,
    state: String,
    pkce: Pkce,
    redirect_uri: String,
}

/// Fields of the browser's redirect.
#[derive(Default)]
struct Redirect {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

impl Flow {
    /// Opens a loopback listener on 127.0.0.1 (any free port) and returns the
    /// flow with the authorization URL to open in the browser.
    pub fn start(ep: &Endpoints, client_id: &str, login_hint: Option<&str>) -> Result<(Flow, String), String> {
        if client_id.trim().is_empty() {
            return Err("No OAuth client ID is set. Add one in Settings first.".into());
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("Could not open a local port for the sign-in reply: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("Could not prepare the local port for the sign-in reply: {e}"))?;
        let port = listener.local_addr().map_err(|e| format!("Could not read the local port: {e}"))?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}/");
        let state = crate::util::random_hex(16);
        let pkce = pkce();

        let mut url = url::Url::parse(&ep.auth_url)
            .map_err(|_| format!("The sign-in address is not valid: {}", ep.auth_url))?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", client_id.trim())
                .append_pair("redirect_uri", &redirect_uri)
                .append_pair("scope", &ep.scopes.join(" "))
                .append_pair("state", &state)
                .append_pair("code_challenge", &pkce.challenge)
                .append_pair("code_challenge_method", "S256");
            if let Some(h) = login_hint.map(str::trim).filter(|h| !h.is_empty()) {
                q.append_pair("login_hint", h);
            }
            if url_is_google(&ep.auth_url) {
                // Ask for a refresh token every time.
                q.append_pair("access_type", "offline").append_pair("prompt", "consent");
            }
        }
        let auth = url.to_string();
        Ok((Flow { listener, port, state, pkce, redirect_uri }, auth))
    }

    /// The loopback redirect URI, `http://127.0.0.1:<port>/`.
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// The PKCE code verifier to send with the code exchange.
    pub fn verifier(&self) -> &str {
        &self.pkce.verifier
    }

    /// The port the flow listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Waits for the browser to come back with an authorization code. Stops
    /// with an error after `timeout`, when `cancel` becomes true, when the
    /// provider reports an error, or when the reply's state does not match.
    pub fn wait_for_code(&self, timeout: Duration, cancel: &AtomicBool) -> Result<String, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err("Sign-in was cancelled.".into());
            }
            if Instant::now() >= deadline {
                return Err("Sign-in timed out. Please try again.".into());
            }
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if let Some(result) = self.handle(stream) {
                        return result;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(40));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("The local sign-in listener failed: {e}")),
            }
        }
    }

    /// Handles one browser connection. `None` means "not the redirect, keep
    /// waiting".
    fn handle(&self, mut stream: TcpStream) -> Option<Result<String, String>> {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let head = read_head(&mut stream)?;
        let line = head.lines().next().unwrap_or("");
        let mut parts = line.split_whitespace();
        let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if method != "GET" || path != "/" {
            respond(&mut stream, "404 Not Found", "Not found", "");
            return None;
        }
        let mut r = Redirect::default();
        for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
            match k.as_ref() {
                "code" => r.code = Some(v.into_owned()),
                "state" => r.state = Some(v.into_owned()),
                "error" => r.error = Some(v.into_owned()),
                "error_description" => r.error_description = Some(v.into_owned()),
                _ => {}
            }
        }
        if r.code.is_none() && r.error.is_none() {
            respond(&mut stream, "400 Bad Request", "Waiting for sign-in", "This page is not the sign-in reply.");
            return None;
        }
        if r.state.as_deref() != Some(self.state.as_str()) {
            respond(
                &mut stream,
                "400 Bad Request",
                "Sign-in failed",
                &format!("This reply does not belong to the sign-in {APP_NAME} started. Please try again."),
            );
            return Some(Err(
                "The sign-in reply did not match this request, so it was rejected for safety. Please try again.".into(),
            ));
        }
        if let Some(err) = r.error {
            let msg = describe_auth_error(&err, r.error_description.as_deref());
            respond(&mut stream, "200 OK", "Sign-in did not finish", &msg);
            return Some(Err(msg));
        }
        let code = r.code.unwrap_or_default();
        if code.is_empty() {
            respond(&mut stream, "400 Bad Request", "Sign-in failed", "The reply had no authorization code.");
            return Some(Err("The sign-in reply had no authorization code.".into()));
        }
        respond(
            &mut stream,
            "200 OK",
            "Signed in",
            &format!("You can close this tab and return to {APP_NAME}."),
        );
        Some(Ok(code))
    }
}

fn url_is_google(u: &str) -> bool {
    url::Url::parse(u)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.eq_ignore_ascii_case("accounts.google.com")))
        .unwrap_or(false)
}

fn describe_auth_error(err: &str, desc: Option<&str>) -> String {
    let base = match err {
        "access_denied" => "Sign-in was cancelled or permission was not granted.".to_string(),
        "invalid_client" | "unauthorized_client" => {
            "The provider did not accept the client ID in Settings.".to_string()
        }
        "invalid_scope" => "The provider did not allow access to mail for this client ID.".to_string(),
        other => format!("The sign-in page reported an error ({other})."),
    };
    match desc.map(str::trim).filter(|d| !d.is_empty()) {
        Some(d) => format!("{base} {d}"),
        None => base,
    }
}

/// Reads an HTTP request head (up to the blank line, at most 16 KB).
fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if buf.len() > 16 * 1024 {
            return None;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return None,
        }
    }
    if buf.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&buf).into_owned())
    }
}

fn respond(stream: &mut TcpStream, status: &str, title: &str, message: &str) {
    let title = crate::util::html_escape(title);
    let message = crate::util::html_escape(message);
    let body = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{title} - {APP_NAME}</title>\
         <style>body{{font-family:Segoe UI,sans-serif;margin:15vh auto;max-width:32em;text-align:center;color:#222}}</style>\
         </head><body><h1>{title}</h1><p>{message}</p></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

// ---------------------------------------------------------------------------
// Token endpoint

/// Only https, or plain http to this computer (for tests and local proxies).
fn check_token_url(token_url: &str) -> Result<(), String> {
    let u = url::Url::parse(token_url).map_err(|_| format!("The token address is not valid: {token_url}"))?;
    let local = matches!(u.host_str(), Some("127.0.0.1") | Some("localhost") | Some("[::1]"));
    match u.scheme() {
        "https" => Ok(()),
        "http" if local => Ok(()),
        _ => Err(format!("Refusing to send sign-in data over an unencrypted connection: {token_url}")),
    }
}

fn post_form(token_url: &str, fields: &[(&str, &str)]) -> Result<String, String> {
    check_token_url(token_url)?;
    let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish();
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(TOKEN_TIMEOUT)
        .timeout(TOKEN_TIMEOUT)
        .redirects(0)
        .user_agent(APP_NAME)
        .build();
    let r = agent
        .post(token_url)
        .set("Content-Type", "application/x-www-form-urlencoded")
        .set("Accept", "application/json")
        .send_string(&body);
    let resp = match r {
        Ok(resp) => resp,
        // Error answers carry a JSON body that parse_token_response explains.
        Err(ureq::Error::Status(code, resp)) => {
            let mut s = String::new();
            let _ = resp.into_reader().take(1 << 20).read_to_string(&mut s);
            if s.trim().is_empty() {
                return Err(format!("The sign-in server answered with error {code}."));
            }
            return Ok(s);
        }
        Err(e) => return Err(format!("Could not reach the sign-in server: {e}")),
    };
    let mut s = String::new();
    resp.into_reader()
        .take(1 << 20)
        .read_to_string(&mut s)
        .map_err(|e| format!("Could not read the sign-in server's answer: {e}"))?;
    Ok(s)
}

/// Parses a token endpoint answer. Error answers such as
/// `{"error":"invalid_grant"}` become readable messages.
pub fn parse_token_response(body: &str, now: i64) -> Result<Tokens, String> {
    let v: serde_json::Value = serde_json::from_str(body)
        .map_err(|_| "The sign-in server sent an answer that could not be read.".to_string())?;
    if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
        let desc = v.get("error_description").and_then(|d| d.as_str()).map(str::trim).filter(|d| !d.is_empty());
        let base = match err {
            "invalid_grant" => "Your sign-in has expired or was revoked. Please sign in again.".to_string(),
            "invalid_client" | "unauthorized_client" => {
                "The provider did not accept the client ID or client secret in Settings.".to_string()
            }
            "invalid_scope" => "The provider did not allow access to mail for this client ID.".to_string(),
            "access_denied" => "Permission was not granted.".to_string(),
            other => format!("The sign-in server reported an error ({other})."),
        };
        return Err(match desc {
            Some(d) => format!("{base} ({d})"),
            None => base,
        });
    }
    let access_token = v
        .get("access_token")
        .and_then(|t| t.as_str())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| "The sign-in server's answer had no access token.".to_string())?
        .to_string();
    let refresh_token = v.get("refresh_token").and_then(|t| t.as_str()).filter(|t| !t.is_empty()).map(str::to_string);
    let expires_in = match v.get("expires_in") {
        Some(serde_json::Value::Number(n)) => n.as_i64().unwrap_or(3600),
        Some(serde_json::Value::String(s)) => s.trim().parse().unwrap_or(3600),
        _ => 3600,
    }
    .clamp(0, 10 * 365 * 86_400);
    Ok(Tokens { access_token, refresh_token, expires_at: now + expires_in })
}

/// Exchanges an authorization code for tokens. `client_secret` is sent only
/// when given.
pub fn exchange_code(
    token_url: &str,
    client_id: &str,
    client_secret: Option<&str>,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
) -> Result<Tokens, String> {
    let mut f = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", client_id),
        ("code_verifier", verifier),
    ];
    if let Some(s) = client_secret.filter(|s| !s.is_empty()) {
        f.push(("client_secret", s));
    }
    let body = post_form(token_url, &f)?;
    parse_token_response(&body, crate::util::now())
}

/// Gets a new access token with a refresh token. If the answer has no new
/// refresh token the old one is kept.
pub fn refresh(
    token_url: &str,
    client_id: &str,
    client_secret: Option<&str>,
    refresh_token: &str,
    scopes: &[String],
) -> Result<Tokens, String> {
    let scope = scopes.join(" ");
    let mut f = vec![("grant_type", "refresh_token"), ("refresh_token", refresh_token), ("client_id", client_id)];
    if let Some(s) = client_secret.filter(|s| !s.is_empty()) {
        f.push(("client_secret", s));
    }
    if !scope.is_empty() {
        f.push(("scope", &scope));
    }
    let body = post_form(token_url, &f)?;
    let mut t = parse_token_response(&body, crate::util::now())?;
    if t.refresh_token.is_none() {
        t.refresh_token = Some(refresh_token.to_string());
    }
    Ok(t)
}

/// The SASL XOAUTH2 initial response, not yet base64-encoded:
/// `user=U\x01auth=Bearer T\x01\x01`.
pub fn xoauth2(user: &str, access_token: &str) -> String {
    format!("user={user}\x01auth=Bearer {access_token}\x01\x01")
}

/// The whole sign-in: opens the browser with `open_browser`, waits up to five
/// minutes for the reply, and exchanges the code for tokens.
pub fn sign_in(
    provider: OAuthProvider,
    client_id: &str,
    client_secret: Option<&str>,
    login_hint: Option<&str>,
    open_browser: &dyn Fn(&str) -> Result<(), String>,
    cancel: &AtomicBool,
) -> Result<Tokens, String> {
    sign_in_with(&endpoints(provider), client_id, client_secret, login_hint, open_browser, cancel, SIGN_IN_TIMEOUT)
}

/// [`sign_in`] with explicit endpoints and timeout.
pub fn sign_in_with(
    ep: &Endpoints,
    client_id: &str,
    client_secret: Option<&str>,
    login_hint: Option<&str>,
    open_browser: &dyn Fn(&str) -> Result<(), String>,
    cancel: &AtomicBool,
    timeout: Duration,
) -> Result<Tokens, String> {
    let (flow, url) = Flow::start(ep, client_id, login_hint)?;
    open_browser(&url).map_err(|e| format!("Could not open the browser for sign-in: {e}"))?;
    let code = flow.wait_for_code(timeout, cancel)?;
    exchange_code(&ep.token_url, client_id.trim(), client_secret, &code, flow.verifier(), flow.redirect_uri())
}

// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::mpsc;

    fn query_of(url: &str) -> HashMap<String, String> {
        url::Url::parse(url).unwrap().query_pairs().into_owned().collect()
    }

    /// Plays the browser: GET `target` on the loopback server, returns the body.
    fn browse(port: u16, target: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(s, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    fn test_ep() -> Endpoints {
        Endpoints {
            auth_url: "https://auth.example.test/authorize".into(),
            token_url: "https://auth.example.test/token".into(),
            scopes: vec!["mail".into(), "offline_access".into()],
        }
    }

    /// A one-shot mock token endpoint. Returns its URL and a receiver for
    /// the posted form.
    fn mock_token_server(status: &'static str, body: &'static str) -> (String, mpsc::Receiver<(String, HashMap<String, String>)>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let (head, body_start) = loop {
                let n = s.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break (String::from_utf8_lossy(&buf[..i]).into_owned(), i + 4);
                }
            };
            let len: usize = head
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                .unwrap_or(0);
            while buf.len() < body_start + len {
                let n = s.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
            }
            let form: HashMap<String, String> =
                url::form_urlencoded::parse(&buf[body_start..body_start + len]).into_owned().collect();
            tx.send((head, form)).unwrap();
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).unwrap();
        });
        (format!("http://127.0.0.1:{port}/token"), rx)
    }

    #[test]
    fn rfc7636_vector() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let p = pkce();
        assert_eq!(p.verifier.len(), 64);
        assert!(p.verifier.bytes().all(|b| UNRESERVED.contains(&b)));
        assert_eq!(p.challenge, pkce_challenge(&p.verifier));
        assert_ne!(pkce().verifier, p.verifier);
    }

    #[test]
    fn endpoints_are_right() {
        let g = endpoints(OAuthProvider::Google);
        assert_eq!(g.token_url, "https://oauth2.googleapis.com/token");
        assert_eq!(g.scopes, vec!["https://mail.google.com/"]);
        let m = endpoints(OAuthProvider::Microsoft);
        assert!(m.auth_url.contains("/common/"));
        assert!(m.scopes.iter().any(|s| s == "offline_access"));
    }

    #[test]
    fn authorization_url_has_every_parameter() {
        let (flow, url) = Flow::start(&endpoints(OAuthProvider::Google), "cid-123", Some("ann@example.test")).unwrap();
        assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
        let q = query_of(&url);
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], "cid-123");
        assert_eq!(q["redirect_uri"], flow.redirect_uri());
        assert_eq!(flow.redirect_uri(), format!("http://127.0.0.1:{}/", flow.port()));
        assert_eq!(q["scope"], "https://mail.google.com/");
        assert_eq!(q["state"].len(), 32);
        assert_eq!(q["code_challenge"], pkce_challenge(flow.verifier()));
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["login_hint"], "ann@example.test");
        assert_eq!(q["access_type"], "offline");
        assert_eq!(q["prompt"], "consent");

        let (_, url) = Flow::start(&endpoints(OAuthProvider::Microsoft), "cid", None).unwrap();
        let q = query_of(&url);
        assert_eq!(
            q["scope"],
            "https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send offline_access"
        );
        assert!(!q.contains_key("access_type") && !q.contains_key("login_hint"));

        assert!(Flow::start(&test_ep(), "  ", None).is_err());
    }

    #[test]
    fn flow_returns_code() {
        let (flow, url) = Flow::start(&test_ep(), "cid", None).unwrap();
        let state = query_of(&url)["state"].clone();
        let port = flow.port();
        let h = std::thread::spawn(move || {
            let fav = browse(port, "/favicon.ico");
            assert!(fav.starts_with("HTTP/1.1 404"));
            browse(port, &format!("/?code=abc%2F123&state={state}&scope=x"))
        });
        let cancel = AtomicBool::new(false);
        let code = flow.wait_for_code(Duration::from_secs(10), &cancel).unwrap();
        assert_eq!(code, "abc/123");
        let page = h.join().unwrap();
        assert!(page.starts_with("HTTP/1.1 200"));
        assert!(page.contains(&format!("You can close this tab and return to {APP_NAME}.")));
    }

    #[test]
    fn flow_rejects_wrong_state() {
        let (flow, _) = Flow::start(&test_ep(), "cid", None).unwrap();
        let port = flow.port();
        let h = std::thread::spawn(move || browse(port, "/?code=abc&state=forged"));
        let e = flow.wait_for_code(Duration::from_secs(10), &AtomicBool::new(false)).unwrap_err();
        assert!(e.contains("did not match"), "{e}");
        assert!(h.join().unwrap().starts_with("HTTP/1.1 400"));
    }

    #[test]
    fn flow_reports_access_denied() {
        let (flow, url) = Flow::start(&test_ep(), "cid", None).unwrap();
        let state = query_of(&url)["state"].clone();
        let port = flow.port();
        let h = std::thread::spawn(move || {
            browse(port, &format!("/?error=access_denied&error_description=The+user+said+no&state={state}"))
        });
        let e = flow.wait_for_code(Duration::from_secs(10), &AtomicBool::new(false)).unwrap_err();
        assert_eq!(e, "Sign-in was cancelled or permission was not granted. The user said no");
        assert!(h.join().unwrap().contains("The user said no"));
    }

    #[test]
    fn flow_cancel_and_timeout() {
        let (flow, _) = Flow::start(&test_ep(), "cid", None).unwrap();
        let cancel = std::sync::Arc::new(AtomicBool::new(false));
        let c2 = cancel.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            c2.store(true, Ordering::SeqCst);
        });
        let t = Instant::now();
        let e = flow.wait_for_code(Duration::from_secs(30), &cancel).unwrap_err();
        assert_eq!(e, "Sign-in was cancelled.");
        assert!(t.elapsed() < Duration::from_secs(5));

        let e = flow.wait_for_code(Duration::from_millis(100), &AtomicBool::new(false)).unwrap_err();
        assert!(e.contains("timed out"));
    }

    #[test]
    fn exchange_code_posts_the_form() {
        let (url, rx) = mock_token_server(
            "200 OK",
            r#"{"access_token":"at-1","refresh_token":"rt-1","expires_in":3599,"token_type":"Bearer"}"#,
        );
        let before = crate::util::now();
        let t = exchange_code(&url, "cid", None, "the code", "ver", "http://127.0.0.1:5/").unwrap();
        assert_eq!(t.access_token, "at-1");
        assert_eq!(t.refresh_token.as_deref(), Some("rt-1"));
        assert!(t.expires_at >= before + 3599 && t.expires_at <= crate::util::now() + 3599);
        let (head, f) = rx.recv().unwrap();
        assert!(head.starts_with("POST /token "));
        assert!(head.to_ascii_lowercase().contains("content-type: application/x-www-form-urlencoded"));
        assert_eq!(f["grant_type"], "authorization_code");
        assert_eq!(f["code"], "the code");
        assert_eq!(f["code_verifier"], "ver");
        assert_eq!(f["redirect_uri"], "http://127.0.0.1:5/");
        assert_eq!(f["client_id"], "cid");
        assert!(!f.contains_key("client_secret"));

        let (url, rx) = mock_token_server("200 OK", r#"{"access_token":"at-2","expires_in":"60"}"#);
        let t = exchange_code(&url, "cid", Some("sec"), "c", "v", "http://127.0.0.1:5/").unwrap();
        assert_eq!(t.refresh_token, None);
        assert_eq!(rx.recv().unwrap().1["client_secret"], "sec");
    }

    #[test]
    fn exchange_code_error_is_readable() {
        let (url, _rx) = mock_token_server(
            "400 Bad Request",
            r#"{"error":"invalid_grant","error_description":"Bad Request"}"#,
        );
        let e = exchange_code(&url, "cid", None, "c", "v", "http://127.0.0.1:5/").unwrap_err();
        assert_eq!(e, "Your sign-in has expired or was revoked. Please sign in again. (Bad Request)");
        assert!(exchange_code("http://example.test/token", "c", None, "c", "v", "r").unwrap_err().contains("unencrypted"));
    }

    #[test]
    fn refresh_keeps_old_refresh_token() {
        let (url, rx) = mock_token_server("200 OK", r#"{"access_token":"new","expires_in":3600}"#);
        let scopes = vec!["a".to_string(), "b".to_string()];
        let t = refresh(&url, "cid", Some("sec"), "old-rt", &scopes).unwrap();
        assert_eq!(t.access_token, "new");
        assert_eq!(t.refresh_token.as_deref(), Some("old-rt"));
        let f = rx.recv().unwrap().1;
        assert_eq!(f["grant_type"], "refresh_token");
        assert_eq!(f["refresh_token"], "old-rt");
        assert_eq!(f["client_id"], "cid");
        assert_eq!(f["client_secret"], "sec");
        assert_eq!(f["scope"], "a b");

        let (url, _rx) = mock_token_server("200 OK", r#"{"access_token":"n","refresh_token":"rotated"}"#);
        let t = refresh(&url, "cid", None, "old", &[]).unwrap();
        assert_eq!(t.refresh_token.as_deref(), Some("rotated"));
    }

    #[test]
    fn token_response_parsing() {
        let t = parse_token_response(r#"{"access_token":"x","expires_in":10}"#, 1000).unwrap();
        assert_eq!(t, Tokens { access_token: "x".into(), refresh_token: None, expires_at: 1010 });
        assert_eq!(parse_token_response(r#"{"access_token":"x"}"#, 0).unwrap().expires_at, 3600);
        assert!(parse_token_response("not json", 0).is_err());
        assert!(parse_token_response(r#"{"token_type":"Bearer"}"#, 0).unwrap_err().contains("no access token"));
        assert_eq!(
            parse_token_response(r#"{"error":"invalid_grant"}"#, 0).unwrap_err(),
            "Your sign-in has expired or was revoked. Please sign in again."
        );
        assert!(parse_token_response(r#"{"error":"weird"}"#, 0).unwrap_err().contains("weird"));
    }

    #[test]
    fn xoauth2_format() {
        assert_eq!(xoauth2("ann@example.test", "tok"), "user=ann@example.test\x01auth=Bearer tok\x01\x01");
    }

    #[test]
    fn sign_in_end_to_end() {
        let (token_url, rx) =
            mock_token_server("200 OK", r#"{"access_token":"AT","refresh_token":"RT","expires_in":3600}"#);
        let ep = Endpoints { token_url, ..test_ep() };
        let seen = std::sync::Mutex::new(None::<(String, std::thread::JoinHandle<String>)>);
        let open = |url: &str| -> Result<(), String> {
            let q = query_of(url);
            let redirect = q["redirect_uri"].clone();
            let port: u16 = url::Url::parse(&redirect).unwrap().port().unwrap();
            let target = format!("/?state={}&code=CODE-1", q["state"]);
            let h = std::thread::spawn(move || browse(port, &target));
            *seen.lock().unwrap() = Some((url.to_string(), h));
            Ok(())
        };
        let t = sign_in_with(&ep, "cid", None, Some("ann@example.test"), &open, &AtomicBool::new(false), Duration::from_secs(10))
            .unwrap();
        assert_eq!(t.access_token, "AT");
        assert_eq!(t.refresh_token.as_deref(), Some("RT"));
        let (auth_url, h) = seen.lock().unwrap().take().unwrap();
        assert!(h.join().unwrap().contains("return to"));
        let f = rx.recv().unwrap().1;
        let q = query_of(&auth_url);
        assert_eq!(f["code"], "CODE-1");
        assert_eq!(f["redirect_uri"], q["redirect_uri"]);
        assert_eq!(pkce_challenge(&f["code_verifier"]), q["code_challenge"]);

        let fail = |_: &str| -> Result<(), String> { Err("no browser".into()) };
        let e = sign_in_with(&ep, "cid", None, None, &fail, &AtomicBool::new(false), Duration::from_secs(1)).unwrap_err();
        assert!(e.contains("no browser"));
        let e = sign_in(OAuthProvider::Google, "", None, None, &fail, &AtomicBool::new(false)).unwrap_err();
        assert!(e.contains("client ID"));
    }
}
