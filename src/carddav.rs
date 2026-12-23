//! A small, blocking CardDAV client (RFC 6352 over WebDAV, RFC 4918).
//!
//! It finds the user's address books, lists cards with their ETags, fetches
//! them in batches, and creates, updates and deletes single cards with
//! optimistic locking (`If-Match` / `If-None-Match`). [`plan_sync`] works
//! out what to download and what to drop locally by comparing ETags.
//!
//! Redirects are followed by hand (up to five) so that WebDAV methods keep
//! their method and body; credentials are never sent after a redirect from
//! `https` to plain `http`, or to another site.

use base64::Engine as _;
use quick_xml::events::Event;
use quick_xml::name::ResolveResult;
use quick_xml::reader::NsReader;
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;
use url::Url;

const NS_DAV: &str = "DAV:";
const NS_CARDDAV: &str = "urn:ietf:params:xml:ns:carddav";
const NS_CS: &str = "http://calendarserver.org/ns/";

/// Largest response body accepted (multistatus listings of big books).
const MAX_BODY: u64 = 64 * 1024 * 1024;
/// Cards per `addressbook-multiget` REPORT.
const BATCH: usize = 50;

/// How to authenticate to the server.
#[derive(Clone, Debug)]
pub enum Auth {
    /// HTTP Basic with a user name and (app) password.
    Basic { user: String, password: String },
    /// An OAuth 2 access token.
    Bearer(String),
}

/// One address-book collection on the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressBook {
    /// Absolute URL of the collection.
    pub href: String,
    /// Display name (falls back to the last path segment).
    pub name: String,
    /// `getctag` (calendarserver extension), changes whenever any card does.
    pub ctag: Option<String>,
    /// RFC 6578 sync token, when the server offers one.
    pub sync_token: Option<String>,
}

/// One vCard as stored on the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// The card's URL as it was requested (absolute or as given).
    pub href: String,
    /// The ETag, quotes included, as the server sent it (may be empty).
    pub etag: String,
    /// The vCard text.
    pub vcard: String,
}

/// A connection to one CardDAV account.
pub struct CardDav {
    agent: ureq::Agent,
    base: Url,
    auth_header: String,
}

/// What [`plan_sync`] decided.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncPlan {
    /// Remote hrefs that are new or changed and must be fetched.
    pub fetch: Vec<String>,
    /// Local hrefs that no longer exist on the server.
    pub delete_local: Vec<String>,
}

/// Compares the local `(href, etag)` list with the server's and returns what
/// to fetch (new or changed ETag) and what to delete locally (gone from the
/// server). Hrefs are compared by their percent-decoded path, so
/// `/a%40b.vcf`, `/a@b.vcf` and `https://host/a@b.vcf` are the same card.
pub fn plan_sync(local: &[(String, String)], remote: &[(String, String)]) -> SyncPlan {
    use std::collections::{HashMap, HashSet};
    let local_map: HashMap<String, &str> =
        local.iter().map(|(h, e)| (href_key(h), e.as_str())).collect();
    let remote_keys: HashSet<String> = remote.iter().map(|(h, _)| href_key(h)).collect();
    let mut plan = SyncPlan::default();
    let mut seen = HashSet::new();
    for (h, e) in remote {
        let k = href_key(h);
        if !seen.insert(k.clone()) {
            continue;
        }
        match local_map.get(&k) {
            Some(le) if etag_eq(le, e) && !e.is_empty() => {}
            _ => plan.fetch.push(h.clone()),
        }
    }
    let mut seen = HashSet::new();
    for (h, _) in local {
        let k = href_key(h);
        if !remote_keys.contains(&k) && seen.insert(k) {
            plan.delete_local.push(h.clone());
        }
    }
    plan
}

fn etag_eq(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.trim().trim_start_matches("W/").trim_matches('"').to_string();
    norm(a) == norm(b)
}

/// Comparison key for an href: the path, percent-decoded, without a trailing
/// slash.
fn href_key(href: &str) -> String {
    let h = href.trim();
    let path = match Url::parse(h) {
        Ok(u) => u.path().to_string(),
        Err(_) => h.to_string(),
    };
    let dec = percent_decode(&path);
    let t = dec.trim_end_matches('/');
    if t.is_empty() { "/".to_string() } else { t.to_string() }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) =
                (b.get(i + 1).and_then(|&c| hex(c)), b.get(i + 2).and_then(|&c| hex(c)))
            {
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

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

// ---------------------------------------------------------------------------
// XML
// ---------------------------------------------------------------------------

/// A namespace-resolved XML element (enough of a DOM for multistatus).
#[derive(Debug, Default)]
struct El {
    ns: String,
    name: String,
    text: String,
    children: Vec<El>,
}

impl El {
    fn is(&self, ns: &str, name: &str) -> bool {
        self.ns == ns && self.name == name
    }
    fn child(&self, ns: &str, name: &str) -> Option<&El> {
        self.children.iter().find(|c| c.is(ns, name))
    }
    fn all<'a>(&'a self, ns: &'a str, name: &'a str) -> impl Iterator<Item = &'a El> + 'a {
        self.children.iter().filter(move |c| c.is(ns, name))
    }
}

fn parse_xml(s: &str) -> Result<El, String> {
    let s = s.strip_prefix('\u{feff}').unwrap_or(s);
    let mut r = NsReader::from_str(s);
    let mut stack: Vec<El> = vec![El::default()];
    let mut run = crate::xmltext::TextRun::default();
    let ns_of = |res: &ResolveResult| match res {
        ResolveResult::Bound(ns) => String::from_utf8_lossy(ns.as_ref()).into_owned(),
        _ => String::new(),
    };
    loop {
        let ev = r.read_resolved_event();
        match &ev {
            Ok((_, Event::Text(t))) => {
                // The reader works on a `&str`, so the text is always UTF-8.
                let _ = run.push_text(t);
                continue;
            }
            Ok((_, Event::GeneralRef(g))) => {
                if run.push_ref(g).is_none() {
                    run.push_unresolved(g);
                }
                continue;
            }
            _ => {
                if let (Some(txt), Some(top)) = (run.take(), stack.last_mut()) {
                    top.text.push_str(&txt);
                }
            }
        }
        match ev {
            Ok((res, Event::Start(e))) => {
                let el = El {
                    ns: ns_of(&res),
                    name: String::from_utf8_lossy(e.local_name().as_ref()).into_owned(),
                    ..Default::default()
                };
                stack.push(el);
            }
            Ok((res, Event::Empty(e))) => {
                let el = El {
                    ns: ns_of(&res),
                    name: String::from_utf8_lossy(e.local_name().as_ref()).into_owned(),
                    ..Default::default()
                };
                if let Some(top) = stack.last_mut() {
                    top.children.push(el);
                }
            }
            Ok((_, Event::End(_))) => {
                if stack.len() > 1 {
                    if let Some(done) = stack.pop() {
                        if let Some(top) = stack.last_mut() {
                            top.children.push(done);
                        }
                    }
                }
            }
            Ok((_, Event::CData(c))) => {
                if let Some(top) = stack.last_mut() {
                    top.text.push_str(&String::from_utf8_lossy(&c.into_inner()));
                }
            }
            Ok((_, Event::Eof)) => break,
            Ok(_) => {}
            Err(e) => return Err(format!("The server sent XML that could not be read: {e}")),
        }
    }
    // Close anything left open (truncated documents).
    while stack.len() > 1 {
        if let Some(done) = stack.pop() {
            if let Some(top) = stack.last_mut() {
                top.children.push(done);
            }
        }
    }
    stack.pop().ok_or_else(|| "Empty XML document.".to_string())
}

/// One `<response>` of a multistatus, keeping only properties from
/// successful (2xx) propstats.
#[derive(Debug, Default)]
struct DavResponse {
    href: String,
    status: Option<u16>,
    props: Vec<El>,
}

impl DavResponse {
    fn prop(&self, ns: &str, name: &str) -> Option<&El> {
        self.props.iter().find(|p| p.is(ns, name))
    }
    fn prop_text(&self, ns: &str, name: &str) -> Option<String> {
        self.prop(ns, name)
            .map(|p| p.text.trim().to_string())
            .filter(|t| !t.is_empty())
    }
    fn resourcetype_has(&self, ns: &str, name: &str) -> bool {
        self.prop(NS_DAV, "resourcetype")
            .map(|rt| rt.child(ns, name).is_some())
            .unwrap_or(false)
    }
    /// `<href>` children of a property such as current-user-principal.
    fn prop_hrefs(&self, ns: &str, name: &str) -> Vec<String> {
        self.prop(ns, name)
            .map(|p| {
                p.all(NS_DAV, "href")
                    .map(|h| h.text.trim().to_string())
                    .filter(|t| !t.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn status_code(s: &str) -> Option<u16> {
    s.split_whitespace().nth(1).and_then(|c| c.parse().ok())
}

fn parse_multistatus(xml: &str) -> Result<Vec<DavResponse>, String> {
    let root = parse_xml(xml)?;
    let ms = root
        .child(NS_DAV, "multistatus")
        .ok_or_else(|| "The server's answer was not a WebDAV multistatus.".to_string())?;
    let mut out = Vec::new();
    for r in ms.all(NS_DAV, "response") {
        let Some(href) = r.child(NS_DAV, "href").map(|h| h.text.trim().to_string()) else {
            continue;
        };
        let mut resp = DavResponse {
            href,
            status: r.child(NS_DAV, "status").and_then(|s| status_code(&s.text)),
            props: Vec::new(),
        };
        for ps in r.all(NS_DAV, "propstat") {
            let ok = match ps.child(NS_DAV, "status").and_then(|s| status_code(&s.text)) {
                Some(code) => (200..300).contains(&code),
                None => true,
            };
            if !ok {
                continue;
            }
            if let Some(prop) = ps.child(NS_DAV, "prop") {
                for p in &prop.children {
                    resp.props.push(El {
                        ns: p.ns.clone(),
                        name: p.name.clone(),
                        text: p.text.clone(),
                        children: p.children.iter().map(clone_el).collect(),
                    });
                }
            }
        }
        out.push(resp);
    }
    Ok(out)
}

fn clone_el(e: &El) -> El {
    El {
        ns: e.ns.clone(),
        name: e.name.clone(),
        text: e.text.clone(),
        children: e.children.iter().map(clone_el).collect(),
    }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

struct Resp {
    status: u16,
    etag: Option<String>,
    body: String,
    /// URL after redirects; relative hrefs resolve against it.
    url: Url,
}

fn status_error(code: u16, what: &str) -> String {
    match code {
        401 => format!("The server rejected the user name or password (HTTP 401) while {what}."),
        403 => format!("The server refused access (HTTP 403) while {what}."),
        404 | 410 => format!("The server could not find the address (HTTP {code}) while {what}."),
        405 | 501 => format!("The server does not support this (HTTP {code}) while {what}."),
        412 => format!(
            "The contact was changed or removed on the server since the last sync (HTTP 412) while {what}. Sync and try again."
        ),
        413 => format!("The server refused it as too large (HTTP 413) while {what}."),
        500..=599 => format!("The server had an internal problem (HTTP {code}) while {what}."),
        _ => format!("The server answered HTTP {code} while {what}."),
    }
}

const PROPFIND_DISCOVER: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav" xmlns:cs="http://calendarserver.org/ns/">
  <d:prop>
    <d:resourcetype/>
    <d:displayname/>
    <cs:getctag/>
    <d:sync-token/>
    <d:current-user-principal/>
    <card:addressbook-home-set/>
  </d:prop>
</d:propfind>"#;

const PROPFIND_LIST: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:resourcetype/>
    <d:getetag/>
    <d:getcontenttype/>
  </d:prop>
</d:propfind>"#;

impl CardDav {
    /// Prepares a client. `server_url` may be just the server
    /// (`https://dav.example.test`) or the full URL of an address book.
    /// Connect, read and write timeouts are 15 seconds each.
    pub fn new(server_url: &str, auth: Auth) -> Result<Self, String> {
        let s = server_url.trim();
        let s = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
        let base = Url::parse(&s).map_err(|e| format!("\"{server_url}\" is not a valid server address: {e}."))?;
        if base.scheme() != "https" && base.scheme() != "http" {
            return Err(format!("\"{server_url}\" must start with https:// or http://."));
        }
        if base.host_str().unwrap_or("").is_empty() {
            return Err(format!("\"{server_url}\" has no host name."));
        }
        let tls = native_tls::TlsConnector::new()
            .map_err(|e| format!("Could not set up secure connections: {e}."))?;
        let t = Duration::from_secs(15);
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(t)
            .timeout_read(t)
            .timeout_write(t)
            .redirects(0)
            .user_agent(concat!("MailForge/", env!("CARGO_PKG_VERSION")))
            .tls_connector(Arc::new(tls))
            .build();
        let auth_header = match auth {
            Auth::Basic { user, password } => format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
            ),
            Auth::Bearer(token) => format!("Bearer {}", token.trim()),
        };
        Ok(CardDav { agent, base, auth_header })
    }

    fn resolve(&self, href: &str) -> Result<Url, String> {
        self.base
            .join(href.trim())
            .map_err(|e| format!("\"{href}\" is not a valid address: {e}."))
    }

    /// Sends one request, following up to five redirects by hand.
    fn send(
        &self,
        method: &str,
        url: &Url,
        headers: &[(&str, &str)],
        body: Option<&str>,
        what: &str,
    ) -> Result<Resp, String> {
        let mut url = url.clone();
        let mut send_auth = true;
        for _ in 0..6 {
            let mut req = self.agent.request(method, url.as_str());
            if send_auth {
                req = req.set("Authorization", &self.auth_header);
            }
            for (k, v) in headers {
                req = req.set(k, v);
            }
            let result = match body {
                Some(b) => req.send_string(b),
                None => req.call(),
            };
            let resp = match result {
                Ok(r) => r,
                Err(ureq::Error::Status(_, r)) => r,
                Err(ureq::Error::Transport(t)) => {
                    return Err(format!(
                        "Could not reach {} while {what}: {t}.",
                        url.host_str().unwrap_or("the server")
                    ))
                }
            };
            let status = resp.status();
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let Some(loc) = resp.header("Location") {
                    let next = url
                        .join(loc.trim())
                        .map_err(|_| format!("The server redirected to an invalid address while {what}."))?;
                    // The password stays with the site it was entered for.
                    let site = |u: &Url| u.host_str().map(|h| crate::html::site_of(h).unwrap_or_else(|| h.to_string()));
                    if (url.scheme() == "https" && next.scheme() != "https") || site(&url) != site(&next) {
                        send_auth = false;
                    }
                    url = next;
                    continue;
                }
            }
            let etag = resp.header("ETag").map(|s| s.to_string());
            let mut bytes = Vec::new();
            resp.into_reader()
                .take(MAX_BODY)
                .read_to_end(&mut bytes)
                .map_err(|e| format!("The connection broke while {what}: {e}."))?;
            return Ok(Resp {
                status,
                etag,
                body: String::from_utf8_lossy(&bytes).into_owned(),
                url,
            });
        }
        Err(format!("Too many redirects while {what}."))
    }

    fn propfind(&self, url: &Url, depth: &str, body: &str, what: &str) -> Result<(Url, Vec<DavResponse>), String> {
        let r = self.send(
            "PROPFIND",
            url,
            &[("Depth", depth), ("Content-Type", "application/xml; charset=utf-8")],
            Some(body),
            what,
        )?;
        if r.status != 207 && r.status != 200 {
            return Err(status_error(r.status, what));
        }
        Ok((r.url, parse_multistatus(&r.body)?))
    }

    /// Finds the user's address books. Tries the given URL itself, then
    /// `/.well-known/carddav`, then follows current-user-principal →
    /// addressbook-home-set and lists the home with depth 1. Only
    /// collections whose resource type includes CardDAV `addressbook` are
    /// returned.
    pub fn discover(&self) -> Result<Vec<AddressBook>, String> {
        let mut books: Vec<AddressBook> = Vec::new();
        let mut principals: Vec<Url> = Vec::new();
        let mut homes: Vec<Url> = Vec::new();
        let mut errors: Vec<String> = Vec::new();

        let absorb = |at: &Url, rs: &[DavResponse], books: &mut Vec<AddressBook>, principals: &mut Vec<Url>, homes: &mut Vec<Url>| {
            for r in rs {
                let Ok(href) = at.join(&r.href) else { continue };
                if r.resourcetype_has(NS_CARDDAV, "addressbook") {
                    push_book(books, book_from(r, &href));
                }
                for p in r.prop_hrefs(NS_DAV, "current-user-principal") {
                    if let Ok(u) = at.join(&p) {
                        push_url(principals, u);
                    }
                }
                for h in r.prop_hrefs(NS_CARDDAV, "addressbook-home-set") {
                    if let Ok(u) = at.join(&h) {
                        push_url(homes, u);
                    }
                }
            }
        };

        // 1. The URL we were given.
        match self.propfind(&self.base, "0", PROPFIND_DISCOVER, "looking for address books") {
            Ok((at, rs)) => absorb(&at, &rs, &mut books, &mut principals, &mut homes),
            Err(e) if e.contains("HTTP 401") => return Err(e),
            Err(e) => errors.push(e),
        }
        if !books.is_empty() {
            return Ok(books);
        }

        // 2. The well-known location.
        if principals.is_empty() && homes.is_empty() {
            if let Ok(wk) = self.base.join("/.well-known/carddav") {
                match self.propfind(&wk, "0", PROPFIND_DISCOVER, "looking for address books") {
                    Ok((at, rs)) => absorb(&at, &rs, &mut books, &mut principals, &mut homes),
                    Err(e) if e.contains("HTTP 401") => return Err(e),
                    Err(e) => errors.push(e),
                }
            }
        }

        // 3. Principal → home set.
        if homes.is_empty() {
            for p in principals.clone() {
                match self.propfind(&p, "0", PROPFIND_DISCOVER, "reading the account details") {
                    Ok((at, rs)) => absorb(&at, &rs, &mut books, &mut principals, &mut homes),
                    Err(e) => errors.push(e),
                }
            }
        }

        // 4. List each home (or, failing everything, the given URL).
        if homes.is_empty() {
            homes.push(self.base.clone());
        }
        for h in &homes {
            match self.propfind(h, "1", PROPFIND_DISCOVER, "listing address books") {
                Ok((at, rs)) => {
                    for r in &rs {
                        let Ok(href) = at.join(&r.href) else { continue };
                        if r.resourcetype_has(NS_CARDDAV, "addressbook") {
                            push_book(&mut books, book_from(r, &href));
                        }
                    }
                }
                Err(e) => errors.push(e),
            }
        }
        if books.is_empty() {
            if errors.is_empty() {
                return Err("No address books were found on this server.".into());
            }
            return Err(format!("No address books were found. {}", errors.join(" ")));
        }
        Ok(books)
    }

    /// Lists the cards in a book as `(absolute href, etag)`. The collection
    /// itself, sub-collections and entries that are clearly not vCards are
    /// skipped.
    pub fn list(&self, book: &AddressBook) -> Result<Vec<(String, String)>, String> {
        let url = self.resolve(&book.href)?;
        let (at, rs) = self.propfind(&url, "1", PROPFIND_LIST, "listing contacts")?;
        let own = href_key(url.as_str());
        let own_final = href_key(at.as_str());
        let mut out = Vec::new();
        for r in rs {
            let Ok(href) = at.join(&r.href) else { continue };
            let key = href_key(href.as_str());
            if key == own || key == own_final || r.resourcetype_has(NS_DAV, "collection") {
                continue;
            }
            if let Some(ct) = r.prop_text(NS_DAV, "getcontenttype") {
                let ct = ct.to_ascii_lowercase();
                let vcf = key.to_ascii_lowercase().ends_with(".vcf");
                if !ct.contains("vcard") && !ct.contains("directory") && !vcf {
                    continue;
                }
            }
            if matches!(r.status, Some(c) if !(200..300).contains(&c)) {
                continue;
            }
            out.push((href.to_string(), r.prop_text(NS_DAV, "getetag").unwrap_or_default()));
        }
        Ok(out)
    }

    /// Downloads cards with `addressbook-multiget` REPORTs of 50 at a time.
    /// If the server rejects REPORT, or leaves cards out, those are fetched
    /// one by one with GET. Cards that no longer exist are skipped.
    pub fn fetch(&self, book: &AddressBook, hrefs: &[String]) -> Result<Vec<Card>, String> {
        let mut out = Vec::new();
        let mut report_works = true;
        for chunk in hrefs.chunks(BATCH) {
            let mut missing: Vec<&String> = chunk.iter().collect();
            if report_works {
                match self.multiget(book, chunk) {
                    Ok(cards) => {
                        let got: std::collections::HashSet<String> =
                            cards.iter().map(|c| href_key(&c.href)).collect();
                        missing.retain(|h| !got.contains(&href_key(h)));
                        out.extend(cards);
                    }
                    Err(_) => report_works = false,
                }
            }
            for h in missing {
                if let Some(card) = self.get(h)? {
                    out.push(card);
                }
            }
        }
        Ok(out)
    }

    fn multiget(&self, book: &AddressBook, hrefs: &[String]) -> Result<Vec<Card>, String> {
        let url = self.resolve(&book.href)?;
        let mut wanted: Vec<(String, &String)> = Vec::new();
        let mut body = String::from(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<card:addressbook-multiget xmlns:d=\"DAV:\" xmlns:card=\"urn:ietf:params:xml:ns:carddav\">\n  <d:prop><d:getetag/><card:address-data/></d:prop>\n",
        );
        for h in hrefs {
            let u = self.resolve(h)?;
            body.push_str(&format!("  <d:href>{}</d:href>\n", xml_escape(u.path())));
            wanted.push((href_key(u.as_str()), h));
        }
        body.push_str("</card:addressbook-multiget>");
        let r = self.send(
            "REPORT",
            &url,
            &[("Depth", "1"), ("Content-Type", "application/xml; charset=utf-8")],
            Some(&body),
            "downloading contacts",
        )?;
        if r.status != 207 {
            return Err(status_error(r.status, "downloading contacts"));
        }
        let mut out = Vec::new();
        for resp in parse_multistatus(&r.body)? {
            let Some(data) = resp.prop(NS_CARDDAV, "address-data") else { continue };
            if data.text.trim().is_empty() {
                continue;
            }
            let Ok(abs) = r.url.join(&resp.href) else { continue };
            let key = href_key(abs.as_str());
            let href = wanted
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, h)| (*h).clone())
                .unwrap_or_else(|| abs.to_string());
            out.push(Card {
                href,
                etag: resp.prop_text(NS_DAV, "getetag").unwrap_or_default(),
                vcard: data.text.clone(),
            });
        }
        Ok(out)
    }

    fn get(&self, href: &str) -> Result<Option<Card>, String> {
        let url = self.resolve(href)?;
        let r = self.send("GET", &url, &[("Accept", "text/vcard")], None, "downloading a contact")?;
        match r.status {
            200..=299 => Ok(Some(Card {
                href: href.to_string(),
                etag: r.etag.unwrap_or_default(),
                vcard: r.body,
            })),
            404 | 410 => Ok(None),
            c => Err(status_error(c, "downloading a contact")),
        }
    }

    /// Uploads a card. With `etag`, the update only succeeds if the card is
    /// unchanged on the server (`If-Match`); without, it only succeeds if
    /// the card does not exist yet (`If-None-Match: *`). Returns the new
    /// ETag when the server reports one.
    pub fn put(&self, href: &str, vcard: &str, etag: Option<&str>) -> Result<Option<String>, String> {
        let url = self.resolve(href)?;
        let quoted;
        let cond = match etag {
            Some(e) => {
                quoted = quote_etag(e);
                ("If-Match", quoted.as_str())
            }
            None => ("If-None-Match", "*"),
        };
        let what = if etag.is_some() { "saving a contact" } else { "creating a contact" };
        let r = self.send(
            "PUT",
            &url,
            &[("Content-Type", "text/vcard; charset=utf-8"), cond],
            Some(vcard),
            what,
        )?;
        match r.status {
            200..=299 => Ok(r.etag),
            412 if etag.is_none() => Err(
                "A contact already exists at this address on the server (HTTP 412).".to_string(),
            ),
            c => Err(status_error(c, what)),
        }
    }

    /// Deletes a card, only if unchanged when `etag` is given. A card that
    /// is already gone counts as deleted.
    pub fn delete(&self, href: &str, etag: Option<&str>) -> Result<(), String> {
        let url = self.resolve(href)?;
        let quoted;
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(e) = etag {
            quoted = quote_etag(e);
            headers.push(("If-Match", quoted.as_str()));
        }
        let r = self.send("DELETE", &url, &headers, None, "deleting a contact")?;
        match r.status {
            200..=299 | 404 | 410 => Ok(()),
            c => Err(status_error(c, "deleting a contact")),
        }
    }
}

fn quote_etag(e: &str) -> String {
    let e = e.trim();
    if e.starts_with('"') || e.starts_with("W/") {
        e.to_string()
    } else {
        format!("\"{e}\"")
    }
}

fn book_from(r: &DavResponse, href: &Url) -> AddressBook {
    let name = r.prop_text(NS_DAV, "displayname").unwrap_or_else(|| {
        let key = href_key(href.as_str());
        key.rsplit('/').next().unwrap_or("Contacts").to_string()
    });
    AddressBook {
        href: href.to_string(),
        name,
        ctag: r.prop_text(NS_CS, "getctag"),
        sync_token: r.prop_text(NS_DAV, "sync-token"),
    }
}

fn push_book(books: &mut Vec<AddressBook>, b: AddressBook) {
    if !books.iter().any(|x| href_key(&x.href) == href_key(&b.href)) {
        books.push(b);
    }
}

fn push_url(v: &mut Vec<Url>, u: Url) {
    if !v.iter().any(|x| href_key(x.as_str()) == href_key(u.as_str())) {
        v.push(u);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::sync::Mutex;

    #[derive(Clone, Debug)]
    struct Req {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: String,
    }

    impl Req {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    fn read_request(s: &mut TcpStream) -> Option<Req> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let head_end = loop {
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p;
            }
            let n = s.read(&mut tmp).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let mut lines = head.split("\r\n");
        let mut first = lines.next()?.split(' ');
        let method = first.next()?.to_string();
        let path = first.next()?.to_string();
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .collect();
        let len: usize = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        let mut body = buf[head_end + 4..].to_vec();
        while body.len() < len {
            let n = s.read(&mut tmp).ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        Some(Req { method, path, headers, body: String::from_utf8_lossy(&body).into_owned() })
    }

    type Reply = (u16, Vec<(String, String)>, String);

    /// Starts a one-request-per-connection HTTP/1.1 server on 127.0.0.1.
    fn serve(
        handler: impl Fn(&Req) -> Reply + Send + Sync + 'static,
    ) -> (String, Arc<Mutex<Vec<Req>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = log.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let Some(req) = read_request(&mut s) else { continue };
                log2.lock().unwrap().push(req.clone());
                let (code, headers, body) = handler(&req);
                let mut resp = format!(
                    "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str("\r\n");
                let _ = s.write_all(resp.as_bytes());
                let _ = s.write_all(body.as_bytes());
                let _ = s.flush();
            }
        });
        (format!("http://127.0.0.1:{port}"), log)
    }

    const AUTH: &str = "Basic YWxpY2U6c2VjcmV0"; // alice:secret
    const BOOK: &str = "/dav/addressbooks/alice/contacts/";

    struct Mock {
        cards: Mutex<BTreeMap<String, (String, String)>>, // encoded path → (etag, vcard)
        counter: Mutex<u32>,
        report_fails: bool,
    }

    fn card(name: &str, email: &str) -> String {
        crate::vcard::write_vcard(&crate::vcard::Contact {
            uid: format!("uid-{email}"),
            full_name: name.into(),
            emails: vec![email.into()],
            ..Default::default()
        })
    }

    fn mock(report_fails: bool) -> (String, Arc<Mutex<Vec<Req>>>) {
        let mut cards = BTreeMap::new();
        cards.insert(format!("{BOOK}alice.vcf"), ("\"a1\"".to_string(), card("Alice Example", "alice@example.test")));
        cards.insert(format!("{BOOK}s%C3%A1ra.vcf"), ("\"s1\"".to_string(), card("سارا علي", "sara@example.test")));
        let m = Arc::new(Mock { cards: Mutex::new(cards), counter: Mutex::new(1), report_fails });
        serve(move |r| handle(&m, r))
    }

    fn ms(body: &str) -> Reply {
        (207, vec![("Content-Type".into(), "application/xml; charset=utf-8".into())], body.to_string())
    }

    fn handle(m: &Mock, r: &Req) -> Reply {
        if r.header("Authorization") != Some(AUTH) {
            return (401, vec![("WWW-Authenticate".into(), "Basic realm=\"x\"".into())], String::new());
        }
        let depth = r.header("Depth").unwrap_or("0");
        match (r.method.as_str(), r.path.as_str()) {
            ("PROPFIND", "/") => ms(r#"<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"><D:response><D:href>/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat><D:propstat><D:prop><D:current-user-principal/></D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat></D:response></D:multistatus>"#),
            ("PROPFIND", "/.well-known/carddav") => (301, vec![("Location".into(), "/dav/".into())], String::new()),
            ("PROPFIND", "/dav/") => ms(r#"<multistatus xmlns="DAV:"><response><href>/dav/</href><propstat><prop><current-user-principal><href>/dav/principals/alice/</href></current-user-principal></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>"#),
            ("PROPFIND", "/dav/principals/alice/") => ms(r#"<d:multistatus xmlns:d="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav"><d:response><d:href>/dav/principals/alice/</d:href><d:propstat><d:prop><C:addressbook-home-set><d:href>/dav/addressbooks/alice/</d:href></C:addressbook-home-set></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#),
            ("PROPFIND", "/dav/addressbooks/alice/") => ms(r#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav" xmlns:cs="http://calendarserver.org/ns/">
 <d:response><d:href>/dav/addressbooks/alice/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
 <d:response><d:href>/dav/addressbooks/alice/contacts/</d:href><d:propstat><d:prop>
   <d:resourcetype><d:collection/><card:addressbook/></d:resourcetype><d:displayname>Contacts</d:displayname>
   <cs:getctag>ctag-1</cs:getctag><d:sync-token>http://example.test/sync/7</d:sync-token>
 </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
 <d:response><d:href>family%20book/</d:href>
   <d:propstat><d:prop><d:resourcetype><d:collection/><addressbook xmlns="urn:ietf:params:xml:ns:carddav"/></d:resourcetype><d:displayname>خێزان &amp; Family</d:displayname></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
   <d:propstat><d:prop><cs:getctag>should-not-appear</cs:getctag></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat></d:response>
 <d:response><d:href>/dav/addressbooks/alice/cal/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><c:calendar xmlns:c="urn:ietf:params:xml:ns:caldav"/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>
</d:multistatus>"#),
            ("PROPFIND", BOOK) => {
                let mut x = String::from(r#"<d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav"><d:response><d:href>/dav/addressbooks/alice/contacts/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><card:addressbook/></d:resourcetype><d:displayname>Contacts</d:displayname></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"#);
                if depth == "1" {
                    for (path, (etag, _)) in m.cards.lock().unwrap().iter() {
                        x.push_str(&format!(r#"<d:response><d:href>{path}</d:href><d:propstat><d:prop><d:resourcetype/><d:getetag>{}</d:getetag><d:getcontenttype>text/vcard; charset=utf-8</d:getcontenttype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"#, etag.replace('"', "&quot;")));
                    }
                    x.push_str(r#"<d:response><d:href>/dav/addressbooks/alice/contacts/readme.txt</d:href><d:propstat><d:prop><d:getetag>"r"</d:getetag><d:getcontenttype>text/plain</d:getcontenttype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"#);
                }
                x.push_str("</d:multistatus>");
                ms(&x)
            }
            ("REPORT", BOOK) => {
                if m.report_fails {
                    return (501, vec![], String::new());
                }
                let cards = m.cards.lock().unwrap();
                let mut x = String::from(r#"<D:multistatus xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:carddav">"#);
                for piece in r.body.split("href>").skip(1).step_by(2) {
                    let href = piece.split("</").next().unwrap_or("");
                    match cards.get(href) {
                        Some((etag, v)) => x.push_str(&format!(
                            "<D:response><D:href>{href}</D:href><D:propstat><D:prop><D:getetag>{etag}</D:getetag><C:address-data>{}</C:address-data></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                            v.replace('&', "&amp;").replace('<', "&lt;").replace('\r', "&#13;")
                        )),
                        None => x.push_str(&format!("<D:response><D:href>{href}</D:href><D:status>HTTP/1.1 404 Not Found</D:status></D:response>")),
                    }
                }
                x.push_str("</D:multistatus>");
                ms(&x)
            }
            ("GET", p) => match m.cards.lock().unwrap().get(p) {
                Some((etag, v)) => (200, vec![("ETag".into(), etag.clone())], v.clone()),
                None => (404, vec![], String::new()),
            },
            ("PUT", p) => {
                let mut cards = m.cards.lock().unwrap();
                let existing = cards.get(p).map(|(e, _)| e.clone());
                if r.header("If-None-Match") == Some("*") && existing.is_some() {
                    return (412, vec![], String::new());
                }
                if let Some(want) = r.header("If-Match") {
                    if existing.as_deref() != Some(want) {
                        return (412, vec![], String::new());
                    }
                }
                let mut n = m.counter.lock().unwrap();
                *n += 1;
                let etag = format!("\"e{n}\"");
                cards.insert(p.to_string(), (etag.clone(), r.body.clone()));
                (if existing.is_some() { 204 } else { 201 }, vec![("ETag".into(), etag)], String::new())
            }
            ("DELETE", p) => {
                let mut cards = m.cards.lock().unwrap();
                let Some((etag, _)) = cards.get(p).cloned() else { return (404, vec![], String::new()) };
                if let Some(want) = r.header("If-Match") {
                    if want != etag {
                        return (412, vec![], String::new());
                    }
                }
                cards.remove(p);
                (204, vec![], String::new())
            }
            _ => (404, vec![], String::new()),
        }
    }

    fn basic() -> Auth {
        Auth::Basic { user: "alice".into(), password: "secret".into() }
    }

    #[test]
    fn discover_list_fetch_put_delete() {
        let (base, log) = mock(false);
        let dav = CardDav::new(&base, basic()).unwrap();

        let books = dav.discover().unwrap();
        assert_eq!(books.len(), 2, "{books:?}");
        let contacts = &books[0];
        assert_eq!(contacts.href, format!("{base}{BOOK}"));
        assert_eq!(contacts.name, "Contacts");
        assert_eq!(contacts.ctag.as_deref(), Some("ctag-1"));
        assert_eq!(contacts.sync_token.as_deref(), Some("http://example.test/sync/7"));
        assert_eq!(books[1].href, format!("{base}/dav/addressbooks/alice/family%20book/"));
        assert_eq!(books[1].name, "خێزان & Family");
        assert_eq!(books[1].ctag, None);
        // The well-known redirect was followed with the same method.
        assert!(log.lock().unwrap().iter().any(|r| r.method == "PROPFIND" && r.path == "/dav/"));

        let listed = dav.list(contacts).unwrap();
        assert_eq!(listed.len(), 2, "{listed:?}");
        assert_eq!(listed[0], (format!("{base}{BOOK}alice.vcf"), "\"a1\"".to_string()));
        assert_eq!(listed[1].0, format!("{base}{BOOK}s%C3%A1ra.vcf"));

        let hrefs: Vec<String> = listed.iter().map(|(h, _)| h.clone()).collect();
        let cards = dav.fetch(contacts, &hrefs).unwrap();
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[1].href, hrefs[1]);
        assert_eq!(cards[1].etag, "\"s1\"");
        let sara = crate::vcard::parse_vcards(&cards[1].vcard);
        assert_eq!(sara[0].full_name, "سارا علي");
        assert!(cards[1].vcard.contains("\r\n"), "CR survived XML: {:?}", cards[1].vcard);
        assert!(!log.lock().unwrap().iter().any(|r| r.method == "GET"));

        // Create, refuse duplicate create, update with the right etag.
        let new_href = format!("{BOOK}bob.vcf");
        let v = card("Bob Example", "bob@example.test");
        let e1 = dav.put(&new_href, &v, None).unwrap().unwrap();
        assert!(dav.put(&new_href, &v, None).unwrap_err().contains("already exists"));
        assert!(dav.put(&new_href, &v, Some("\"stale\"")).unwrap_err().contains("412"));
        let e2 = dav.put(&new_href, &v, Some(e1.trim_matches('"'))).unwrap().unwrap();
        assert_ne!(e1, e2);
        assert_eq!(dav.list(contacts).unwrap().len(), 3);

        // Delete with a stale etag fails; with the right one succeeds.
        assert!(dav.delete(&new_href, Some(&e1)).is_err());
        dav.delete(&new_href, Some(&e2)).unwrap();
        dav.delete(&new_href, None).unwrap(); // already gone is fine
        assert_eq!(dav.list(contacts).unwrap().len(), 2);

        let log = log.lock().unwrap();
        assert!(log.iter().all(|r| r.header("Authorization") == Some(AUTH)));
        let put = log.iter().find(|r| r.method == "PUT").unwrap();
        assert_eq!(put.header("If-None-Match"), Some("*"));
        assert!(put.body.contains("Bob Example"));
    }

    #[test]
    fn fetch_falls_back_to_get() {
        let (base, log) = mock(true);
        let dav = CardDav::new(&base, basic()).unwrap();
        let book = AddressBook { href: format!("{base}{BOOK}"), name: "c".into(), ctag: None, sync_token: None };
        let hrefs = vec![
            format!("{BOOK}alice.vcf"),
            format!("{BOOK}sára.vcf"), // unencoded; the client encodes it
            format!("{BOOK}gone.vcf"),
        ];
        let cards = dav.fetch(&book, &hrefs).unwrap();
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].etag, "\"a1\"");
        assert_eq!(cards[1].href, hrefs[1]);
        assert!(cards[1].vcard.contains("سارا علي"));
        assert_eq!(log.lock().unwrap().iter().filter(|r| r.method == "REPORT").count(), 1);
    }

    #[test]
    fn direct_addressbook_url_and_bad_password() {
        let (base, _log) = mock(false);
        let dav = CardDav::new(&format!("{base}{BOOK}"), basic()).unwrap();
        let books = dav.discover().unwrap();
        assert_eq!(books.len(), 1);
        assert_eq!(books[0].href, format!("{base}{BOOK}"));

        let bad = CardDav::new(&base, Auth::Basic { user: "alice".into(), password: "nope".into() }).unwrap();
        let err = bad.discover().unwrap_err();
        assert!(err.contains("password"), "{err}");

        let bearer = CardDav::new(&base, Auth::Bearer("tok".into())).unwrap();
        assert!(bearer.discover().is_err());

        assert!(CardDav::new("ftp://example.test", basic()).is_err());
        assert!(CardDav::new("https://", basic()).is_err());
        // Nothing listening: a plain error, no panic.
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let dead = CardDav::new(&format!("http://127.0.0.1:{port}"), basic()).unwrap();
        assert!(dead.discover().is_err());
    }

    #[test]
    fn multistatus_prefixes_and_garbage() {
        assert!(parse_multistatus("not xml <<<").is_err() || parse_multistatus("not xml <<<").unwrap().is_empty());
        assert!(parse_multistatus("<html><body>Login</body></html>").is_err());
        let rs = parse_multistatus(r#"<A:multistatus xmlns:A="DAV:"><A:response><A:href>/x%40y.vcf</A:href><A:propstat><A:prop><A:getetag>"1"</A:getetag></A:prop></A:propstat></A:response></A:multistatus>"#).unwrap();
        assert_eq!(rs.len(), 1);
        assert_eq!(rs[0].prop_text(NS_DAV, "getetag").as_deref(), Some("\"1\""));
    }

    #[test]
    fn sync_plans() {
        let s = |v: &[(&str, &str)]| v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect::<Vec<_>>();
        // Nothing local: fetch everything.
        let p = plan_sync(&[], &s(&[("/b/1.vcf", "\"a\""), ("/b/2.vcf", "\"b\"")]));
        assert_eq!(p.fetch, vec!["/b/1.vcf", "/b/2.vcf"]);
        assert!(p.delete_local.is_empty());
        // Unchanged, changed, new, deleted; percent-encoding and absolute URLs.
        let local = s(&[
            ("/b/same.vcf", "\"1\""),
            ("/b/changed.vcf", "\"1\""),
            ("/b/gone.vcf", "\"1\""),
            ("https://dav.example.test/b/j%C3%AEn.vcf", "\"1\""),
        ]);
        let remote = s(&[
            ("/b/same.vcf", "1"),
            ("/b/changed.vcf", "\"2\""),
            ("/b/new.vcf", "\"1\""),
            ("/b/jîn.vcf", "\"1\""),
        ]);
        let p = plan_sync(&local, &remote);
        assert_eq!(p.fetch, vec!["/b/changed.vcf", "/b/new.vcf"]);
        assert_eq!(p.delete_local, vec!["/b/gone.vcf"]);
        // Remote empty: delete everything local.
        let p = plan_sync(&local, &[]);
        assert_eq!(p.delete_local.len(), 4);
        assert!(p.fetch.is_empty());
        // Missing etags always refetch.
        let p = plan_sync(&s(&[("/a", "")]), &s(&[("/a", "")]));
        assert_eq!(p.fetch, vec!["/a"]);
    }

    #[test]
    fn the_password_does_not_follow_a_redirect_to_another_site() {
        let (other, seen) = serve(|_| (404, vec![], String::new()));
        let target = other.replace("127.0.0.1", "localhost");
        let (base, first) = serve(move |_| (302, vec![("Location".into(), format!("{target}/dav/"))], String::new()));
        let _ = CardDav::new(&base, basic()).unwrap().discover();
        assert!(first.lock().unwrap().iter().any(|r| r.header("Authorization") == Some(AUTH)));
        assert!(seen.lock().unwrap().iter().all(|r| r.header("Authorization").is_none()));
    }
}
