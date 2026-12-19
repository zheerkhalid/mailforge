//! Finds incoming (IMAP/POP3) and outgoing (SMTP) server settings from an
//! email address, the way Thunderbird does.
//!
//! [`discover`] tries, in order:
//! 1. a built-in table for the big providers (no network at all);
//! 2. the provider's own autoconfig file (`autoconfig.<domain>`, https then http);
//! 3. `https://<domain>/.well-known/autoconfig/mail/config-v1.1.xml`;
//! 4. the Thunderbird ISP database (ISPDB);
//! 5. the domain's MX record (Google Workspace, Microsoft 365, or ISPDB for the
//!    MX host's domain);
//! 6. Microsoft Autodiscover (POX);
//! 7. DNS SRV records (RFC 6186 / RFC 8314);
//! 8. guessing common host names, keeping only ports that accept a connection.
//!
//! Every network access goes through the [`Net`] trait so that tests can
//! replace it; [`RealNet`] is the real implementation.

pub use crate::account::{AuthStyle, OAuthProvider, Security};
use std::time::Duration;


/// The mail protocol a server speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Protocol {
    Imap,
    Pop3,
    Smtp,
}



/// One server setting.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Server {
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub security: Security,
    /// The user name to sign in with. In results from [`discover`] the
    /// placeholders are already substituted; [`builtin`] and [`guesses`]
    /// return templates (see [`fill_placeholders`]).
    pub username: String,
    pub auth: AuthStyle,
}

/// Where a set of settings came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// MailForge's own table of big providers.
    Builtin,
    /// The provider's `autoconfig.<domain>` file.
    Provider,
    /// The domain's `.well-known/autoconfig` file.
    WellKnown,
    /// The Thunderbird ISP database.
    Ispdb,
    /// Microsoft Autodiscover.
    Autodiscover,
    /// DNS SRV records.
    Srv,
    /// Common host names that accepted a connection.
    Guess,
}

/// The result of a successful discovery.
#[derive(Clone, Debug, PartialEq)]
pub struct Discovered {
    /// Incoming servers, best first; IMAP before POP3.
    pub incoming: Vec<Server>,
    /// Outgoing (SMTP) servers, best first.
    pub outgoing: Vec<Server>,
    pub source: Source,
    /// A display name for the provider, when known.
    pub provider_name: Option<String>,
    /// The OAuth2 provider the account can sign in with, when known.
    pub oauth: Option<OAuthProvider>,
    /// Advice about passwords, e.g. that an app password is needed.
    pub password_hint: Option<String>,
}

/// Network access used by [`discover`]. Implemented by [`RealNet`]; tests use
/// a mock.
pub trait Net {
    /// GETs a URL and returns the body; any non-2xx answer is an error.
    fn http_get(&self, url: &str) -> Result<String, String>;
    /// POSTs a body and returns the response body; non-2xx is an error.
    fn http_post(&self, url: &str, content_type: &str, body: &str) -> Result<String, String>;
    /// SRV records for `name`: (priority, weight, port, target).
    fn srv(&self, name: &str) -> Vec<(u16, u16, u16, String)>;
    /// MX hosts for `domain`, most preferred first.
    fn mx(&self, domain: &str) -> Vec<String>;
    /// Whether a TCP connection to `host:port` succeeds within about 4 s.
    fn probe(&self, host: &str, port: u16) -> bool;
}

// ---------------------------------------------------------------------------
// Address handling

/// An email address split into the parts discovery needs.
struct Addr {
    /// `local@domain` with the domain lowercased.
    email: String,
    local: String,
    /// Lowercased domain as typed (may contain non-ASCII letters).
    domain: String,
    /// The domain in ASCII (punycode) form, for lookups.
    ascii: String,
}

impl Addr {
    fn parse(email: &str) -> Result<Addr, String> {
        let email = email.trim();
        let bad = || format!("\"{email}\" does not look like an email address.");
        let (local, domain) = email.rsplit_once('@').ok_or_else(bad)?;
        let domain = domain.trim_end_matches('.').to_lowercase();
        if local.is_empty()
            || domain.is_empty()
            || local.chars().any(|c| c.is_whitespace() || c.is_control())
            || domain.chars().any(|c| c.is_whitespace() || c.is_control() || c == '@' || c == '/')
        {
            return Err(bad());
        }
        let ascii = match url::Host::parse(&domain) {
            Ok(url::Host::Domain(d)) => d.to_ascii_lowercase(),
            _ => return Err(bad()),
        };
        Ok(Addr { email: format!("{local}@{domain}"), local: local.to_string(), domain, ascii })
    }

    fn subst(&self, s: &str) -> String {
        s.replace("%EMAILADDRESS%", &self.email)
            .replace("%EMAILLOCALPART%", &self.local)
            .replace("%EMAILDOMAIN%", &self.domain)
    }
}

/// Replaces `%EMAILADDRESS%`, `%EMAILLOCALPART%` and `%EMAILDOMAIN%` in every
/// server's user name and host with the parts of `email`.
pub fn fill_placeholders(d: &mut Discovered, email: &str) -> Result<(), String> {
    let a = Addr::parse(email)?;
    for s in d.incoming.iter_mut().chain(d.outgoing.iter_mut()) {
        s.username = a.subst(&s.username);
        s.host = a.subst(&s.host);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// A tiny XML tree

#[derive(Debug, Default)]
struct Node {
    name: String,
    attrs: Vec<(String, String)>,
    text: String,
    children: Vec<Node>,
}

impl Node {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name.eq_ignore_ascii_case(name))
    }
    fn children<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> + 'a {
        self.children.iter().filter(move |c| c.name.eq_ignore_ascii_case(name))
    }
    fn text_of(&self, name: &str) -> Option<&str> {
        self.child(name).map(|c| c.text.trim()).filter(|t| !t.is_empty())
    }
}

fn local_name(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    match s.rsplit_once(':') {
        Some((_, l)) => l.to_string(),
        None => s.into_owned(),
    }
}

fn start_node(e: &quick_xml::events::BytesStart) -> Node {
    let mut n = Node { name: local_name(e.name().as_ref()), ..Default::default() };
    for a in e.attributes().flatten() {
        let v = a.normalized_value(quick_xml::XmlVersion::Implicit1_0).map(|v| v.into_owned()).unwrap_or_default();
        n.attrs.push((local_name(a.key.as_ref()), v));
    }
    n
}

/// Parses an XML document into a tree; `None` when it is not well formed.
fn parse_tree(xml: &str) -> Option<Node> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(xml);
    let mut stack: Vec<Node> = vec![Node::default()];
    let mut run = crate::xmltext::TextRun::default();
    loop {
        let ev = reader.read_event().ok()?;
        match &ev {
            Event::Text(t) => {
                run.push_text(t)?;
                continue;
            }
            Event::GeneralRef(r) => {
                run.push_ref(r)?;
                continue;
            }
            _ => {
                if let Some(s) = run.take() {
                    stack.last_mut()?.text.push_str(&s);
                }
            }
        }
        match ev {
            Event::Start(e) => {
                if stack.len() > 64 {
                    return None;
                }
                stack.push(start_node(&e));
            }
            Event::Empty(e) => {
                let n = start_node(&e);
                stack.last_mut()?.children.push(n);
            }
            Event::End(_) => {
                if stack.len() < 2 {
                    return None;
                }
                let n = stack.pop()?;
                stack.last_mut()?.children.push(n);
            }
            Event::CData(c) => {
                stack.last_mut()?.text.push_str(&String::from_utf8_lossy(&c.into_inner()));
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if stack.len() != 1 {
        return None;
    }
    stack.pop()?.children.into_iter().next()
}

// ---------------------------------------------------------------------------
// Parsers

fn implicit_tls_port(port: u16) -> bool {
    matches!(port, 993 | 995 | 465)
}

/// Guesses the OAuth2 provider from a host name.
fn oauth_for_host(host: &str) -> Option<OAuthProvider> {
    let h = host.to_ascii_lowercase();
    let under = |d: &str| h == d || h.ends_with(&format!(".{d}"));
    if under("gmail.com") || under("googlemail.com") || under("google.com") {
        Some(OAuthProvider::Google)
    } else if under("office365.com") || under("outlook.com") || under("office.com") {
        Some(OAuthProvider::Microsoft)
    } else {
        None
    }
}

/// Sorts incoming servers IMAP first (stable) and checks both lists are
/// non-empty.
fn finish(mut d: Discovered) -> Option<Discovered> {
    d.incoming.sort_by_key(|s| match s.protocol {
        Protocol::Imap => 0,
        _ => 1,
    });
    if d.oauth.is_none() {
        d.oauth = d
            .incoming
            .iter()
            .chain(d.outgoing.iter())
            .filter(|s| s.auth == AuthStyle::OAuth2)
            .find_map(|s| oauth_for_host(&s.host));
    }
    if d.incoming.is_empty() || d.outgoing.is_empty() {
        None
    } else {
        Some(d)
    }
}

/// Parses a Mozilla `clientConfig` (version 1.1) document, as served by
/// autoconfig files and the ISPDB. Placeholders in user names are replaced
/// with the parts of `email`. Returns `None` if the document is not a usable
/// configuration (it needs at least one incoming and one outgoing server).
pub fn parse_autoconfig_xml(xml: &str, email: &str) -> Option<Discovered> {
    let addr = Addr::parse(email).ok()?;
    let root = parse_tree(xml)?;
    if !root.name.eq_ignore_ascii_case("clientConfig") {
        return None;
    }
    let provider = root.child("emailProvider")?;
    let mut d = Discovered {
        incoming: vec![],
        outgoing: vec![],
        source: Source::Provider,
        provider_name: provider
            .text_of("displayName")
            .or_else(|| provider.text_of("displayShortName"))
            .map(str::to_string),
        oauth: None,
        password_hint: None,
    };
    for node in &provider.children {
        let incoming = node.name.eq_ignore_ascii_case("incomingServer");
        if !incoming && !node.name.eq_ignore_ascii_case("outgoingServer") {
            continue;
        }
        let protocol = match node.attr("type").map(|t| t.to_ascii_lowercase()).as_deref() {
            Some("imap") if incoming => Protocol::Imap,
            Some("pop3") if incoming => Protocol::Pop3,
            Some("smtp") if !incoming => Protocol::Smtp,
            _ => continue,
        };
        let Some(host) = node.text_of("hostname").map(|h| addr.subst(h)) else { continue };
        let Some(port) = node.text_of("port").and_then(|p| p.parse::<u16>().ok()).filter(|p| *p > 0)
        else {
            continue;
        };
        let security = match node.text_of("socketType").map(|s| s.to_ascii_uppercase()).as_deref() {
            Some("SSL") | Some("TLS") => Security::Tls,
            Some("STARTTLS") => Security::StartTls,
            Some("PLAIN") => Security::Plain,
            _ if implicit_tls_port(port) => Security::Tls,
            _ => Security::Plain,
        };
        let auths: Vec<String> =
            node.children("authentication").map(|a| a.text.trim().to_ascii_lowercase()).collect();
        let password = auths.iter().any(|a| {
            matches!(a.as_str(), "password-cleartext" | "password-encrypted" | "plain" | "secure")
        });
        let oauth = auths.iter().any(|a| a == "oauth2");
        let auth = if password || auths.iter().all(|a| a.is_empty()) {
            AuthStyle::Password
        } else if oauth {
            AuthStyle::OAuth2
        } else {
            continue; // only methods we cannot do (NTLM, GSSAPI, client-IP...)
        };
        if oauth && d.oauth.is_none() {
            d.oauth = oauth_for_host(&host);
        }
        let username = node.text_of("username").map(|u| addr.subst(u)).unwrap_or_else(|| addr.email.clone());
        let s = Server { protocol, host, port, security, username, auth };
        if incoming {
            d.incoming.push(s);
        } else {
            d.outgoing.push(s);
        }
    }
    finish(d)
}

/// Parses a Microsoft "POX" Autodiscover response (the Outlook response
/// schema with `<Protocol>` elements of type IMAP, POP3 and SMTP). Returns
/// `None` for errors, redirects and responses without usable servers.
pub fn parse_autodiscover_xml(xml: &str, email: &str) -> Option<Discovered> {
    let addr = Addr::parse(email).ok()?;
    let root = parse_tree(xml)?;
    if !root.name.eq_ignore_ascii_case("Autodiscover") {
        return None;
    }
    let response = root.child("Response")?;
    let account = response.child("Account")?;
    let mut d = Discovered {
        incoming: vec![],
        outgoing: vec![],
        source: Source::Autodiscover,
        provider_name: None,
        oauth: None,
        password_hint: None,
    };
    for p in account.children("Protocol") {
        let protocol = match p.text_of("Type").map(|t| t.to_ascii_uppercase()).as_deref() {
            Some("IMAP") => Protocol::Imap,
            Some("POP3") => Protocol::Pop3,
            Some("SMTP") => Protocol::Smtp,
            _ => continue,
        };
        let Some(host) = p.text_of("Server").map(str::to_string) else { continue };
        let Some(port) = p.text_of("Port").and_then(|v| v.parse::<u16>().ok()).filter(|v| *v > 0)
        else {
            continue;
        };
        let ssl_on = !matches!(p.text_of("SSL").map(|v| v.to_ascii_lowercase()).as_deref(), Some("off"));
        let security = match p.text_of("Encryption").map(|v| v.to_ascii_uppercase()).as_deref() {
            Some("SSL") => Security::Tls,
            Some("TLS") => Security::StartTls,
            Some("NONE") => Security::Plain,
            _ if !ssl_on => Security::Plain,
            _ if implicit_tls_port(port) => Security::Tls,
            _ => Security::StartTls,
        };
        let username = p.text_of("LoginName").map(str::to_string).unwrap_or_else(|| addr.email.clone());
        let s = Server { protocol, host, port, security, username, auth: AuthStyle::Password };
        if protocol == Protocol::Smtp {
            d.outgoing.push(s);
        } else {
            d.incoming.push(s);
        }
    }
    finish(d)
}

// ---------------------------------------------------------------------------
// Built-in table

fn tpl(protocol: Protocol, host: &str, port: u16, security: Security, user: &str, auth: AuthStyle) -> Server {
    Server { protocol, host: host.into(), port, security, username: user.into(), auth }
}

const FULL: &str = "%EMAILADDRESS%";

/// Simple "IMAP 993 + SMTP" entry with full-address user names.
fn simple(name: &str, imap: &str, smtp: &str, smtp_port: u16, hint: Option<&str>) -> Discovered {
    let smtp_sec = if smtp_port == 465 { Security::Tls } else { Security::StartTls };
    Discovered {
        incoming: vec![tpl(Protocol::Imap, imap, 993, Security::Tls, FULL, AuthStyle::Password)],
        outgoing: vec![tpl(Protocol::Smtp, smtp, smtp_port, smtp_sec, FULL, AuthStyle::Password)],
        source: Source::Builtin,
        provider_name: Some(name.into()),
        oauth: None,
        password_hint: hint.map(str::to_string),
    }
}

fn gmail() -> Discovered {
    use Protocol::*;
    use Security::*;
    let p = AuthStyle::Password;
    Discovered {
        incoming: vec![tpl(Imap, "imap.gmail.com", 993, Tls, FULL, p), tpl(Pop3, "pop.gmail.com", 995, Tls, FULL, p)],
        outgoing: vec![tpl(Smtp, "smtp.gmail.com", 465, Tls, FULL, p), tpl(Smtp, "smtp.gmail.com", 587, StartTls, FULL, p)],
        source: Source::Builtin,
        provider_name: Some("Gmail".into()),
        oauth: Some(OAuthProvider::Google),
        password_hint: Some(
            "Gmail accepts an app password (Google Account → Security → 2-Step Verification → App passwords) \
             or Sign in with Google if you have set up a Google client ID in Settings."
                .into(),
        ),
    }
}

fn microsoft(personal: bool) -> Discovered {
    use Protocol::*;
    use Security::*;
    let o = AuthStyle::OAuth2;
    let (first, second) =
        if personal { ("smtp-mail.outlook.com", "smtp.office365.com") } else { ("smtp.office365.com", "smtp-mail.outlook.com") };
    Discovered {
        incoming: vec![
            tpl(Imap, "outlook.office365.com", 993, Tls, FULL, o),
            tpl(Pop3, "outlook.office365.com", 995, Tls, FULL, o),
        ],
        outgoing: vec![tpl(Smtp, first, 587, StartTls, FULL, o), tpl(Smtp, second, 587, StartTls, FULL, o)],
        source: Source::Builtin,
        provider_name: Some(if personal { "Outlook.com" } else { "Microsoft 365" }.into()),
        oauth: Some(OAuthProvider::Microsoft),
        password_hint: Some(if personal {
            "Microsoft personal accounts (Outlook.com, Hotmail, Live, MSN) no longer accept passwords in email \
             programs. Use Sign in with Microsoft; it needs a Microsoft client ID in Settings."
                .into()
        } else {
            "Microsoft 365 accounts usually need Sign in with Microsoft (set up a Microsoft client ID in Settings). \
             Your organization may have turned off IMAP or password sign-in."
                .into()
        }),
    }
}

fn icloud() -> Discovered {
    let mut d = simple(
        "iCloud Mail",
        "imap.mail.me.com",
        "smtp.mail.me.com",
        587,
        Some(
            "iCloud Mail needs an app-specific password: appleid.apple.com → Sign-In and Security → \
             App-Specific Passwords (two-factor authentication must be on).",
        ),
    );
    // Apple documents the IMAP user name as the part before the @.
    d.incoming[0].username = "%EMAILLOCALPART%".into();
    d
}

fn proton() -> Discovered {
    let bridge = |protocol, port| tpl(protocol, "127.0.0.1", port, Security::StartTls, FULL, AuthStyle::Password);
    Discovered {
        incoming: vec![bridge(Protocol::Imap, 1143)],
        outgoing: vec![bridge(Protocol::Smtp, 1025)],
        source: Source::Builtin,
        provider_name: Some("Proton Mail".into()),
        oauth: None,
        password_hint: Some(
            "Proton Mail works through Proton Mail Bridge, which must be installed and running on this computer. \
             Use the user name and password that Bridge shows, not your Proton password."
                .into(),
        ),
    }
}

/// Settings for well-known providers, without any network access. User names
/// are templates (`%EMAILADDRESS%`, `%EMAILLOCALPART%`); [`discover`] fills
/// them in, or call [`fill_placeholders`].
pub fn builtin(domain: &str) -> Option<Discovered> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let app = |who: &str, path: &str| format!("{who} needs an app password: {path}.");
    Some(match d.as_str() {
        "gmail.com" | "googlemail.com" => gmail(),
        "outlook.com" | "hotmail.com" | "live.com" | "msn.com" | "hotmail.co.uk" | "live.co.uk" | "outlook.de"
        | "hotmail.de" | "hotmail.fr" | "outlook.fr" | "live.fr" => microsoft(true),
        "yahoo.com" | "ymail.com" | "rocketmail.com" => simple(
            "Yahoo Mail",
            "imap.mail.yahoo.com",
            "smtp.mail.yahoo.com",
            465,
            Some(&app("Yahoo Mail", "Yahoo Account Info → Account security → Generate app password")),
        ),
        "icloud.com" | "me.com" | "mac.com" => icloud(),
        "aol.com" => simple(
            "AOL Mail",
            "imap.aol.com",
            "smtp.aol.com",
            465,
            Some(&app("AOL Mail", "Account Info → Account security → Generate app password")),
        ),
        "gmx.com" => simple("GMX", "imap.gmx.com", "mail.gmx.com", 587, Some(GMX_HINT)),
        "gmx.net" | "gmx.de" | "gmx.at" | "gmx.ch" => simple("GMX", "imap.gmx.net", "mail.gmx.net", 587, Some(GMX_HINT)),
        "mail.com" => simple("mail.com", "imap.mail.com", "smtp.mail.com", 587, Some(GMX_HINT)),
        "zoho.com" => simple(
            "Zoho Mail",
            "imap.zoho.com",
            "smtp.zoho.com",
            465,
            Some("Turn on IMAP access in Zoho Mail settings first. With two-factor authentication on, use an application-specific password."),
        ),
        "yandex.com" | "yandex.ru" | "ya.ru" => simple(
            "Yandex Mail",
            "imap.yandex.com",
            "smtp.yandex.com",
            465,
            Some(&app("Yandex Mail", "Yandex ID → Security → App passwords")),
        ),
        "fastmail.com" | "fastmail.fm" => simple(
            "Fastmail",
            "imap.fastmail.com",
            "smtp.fastmail.com",
            465,
            Some(&app("Fastmail", "Settings → Privacy & Security → Integrations → App passwords")),
        ),
        "proton.me" | "protonmail.com" | "protonmail.ch" | "pm.me" => proton(),
        "posteo.de" | "posteo.net" => simple("Posteo", "posteo.de", "posteo.de", 465, None),
        "mailbox.org" => simple("mailbox.org", "imap.mailbox.org", "smtp.mailbox.org", 465, None),
        _ => return None,
    })
}

const GMX_HINT: &str = "Turn on IMAP access in your webmail settings (POP3 & IMAP) first.";

/// Common host names for `domain`, best first. User names are the
/// `%EMAILADDRESS%` template.
pub fn guesses(domain: &str) -> Vec<Server> {
    use Protocol::*;
    use Security::*;
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = AuthStyle::Password;
    vec![
        tpl(Imap, &format!("imap.{d}"), 993, Tls, FULL, p),
        tpl(Imap, &format!("mail.{d}"), 993, Tls, FULL, p),
        tpl(Imap, &format!("imap.{d}"), 143, StartTls, FULL, p),
        tpl(Smtp, &format!("smtp.{d}"), 465, Tls, FULL, p),
        tpl(Smtp, &format!("smtp.{d}"), 587, StartTls, FULL, p),
        tpl(Smtp, &format!("mail.{d}"), 587, StartTls, FULL, p),
    ]
}

// ---------------------------------------------------------------------------
// Discovery

fn with_user(mut d: Discovered, addr: &Addr) -> Discovered {
    for s in d.incoming.iter_mut().chain(d.outgoing.iter_mut()) {
        s.username = addr.subst(&s.username);
        s.host = addr.subst(&s.host);
    }
    d
}

fn fetch_config(net: &dyn Net, url: &str, addr: &Addr, source: Source) -> Option<Discovered> {
    let body = net.http_get(url).ok()?;
    let mut d = parse_autoconfig_xml(&body, &addr.email)?;
    d.source = source;
    Some(d)
}

/// The registrable domain of a host: the last two labels, or three for
/// `xx.co.uk`-style suffixes.
fn registrable(host: &str) -> String {
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').filter(|l| !l.is_empty()).collect();
    let n = labels.len();
    if n <= 2 {
        return labels.join(".");
    }
    let second = labels[n - 2];
    let keep = if labels[n - 1].len() == 2
        && (second.len() <= 2 || matches!(second, "com" | "net" | "org" | "gov" | "edu" | "ac" | "co" | "ne" | "or"))
    {
        3
    } else {
        2
    };
    labels[n - keep..].join(".")
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn from_srv(net: &dyn Net, addr: &Addr) -> Option<Discovered> {
    let names = [
        ("_imaps._tcp", Protocol::Imap, Security::Tls),
        ("_imap._tcp", Protocol::Imap, Security::StartTls),
        ("_pop3s._tcp", Protocol::Pop3, Security::Tls),
        ("_submissions._tcp", Protocol::Smtp, Security::Tls),
        ("_submission._tcp", Protocol::Smtp, Security::StartTls),
    ];
    let mut d = Discovered {
        incoming: vec![],
        outgoing: vec![],
        source: Source::Srv,
        provider_name: None,
        oauth: None,
        password_hint: None,
    };
    for (prefix, protocol, security) in names {
        let mut recs = net.srv(&format!("{prefix}.{}", addr.ascii));
        recs.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        for (_, _, port, target) in recs {
            let host = target.trim().trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() || port == 0 {
                continue; // "." means the service is not offered
            }
            let s = Server { protocol, host, port, security, username: addr.email.clone(), auth: AuthStyle::Password };
            if protocol == Protocol::Smtp {
                d.outgoing.push(s);
            } else {
                d.incoming.push(s);
            }
        }
    }
    finish(d)
}

fn from_guesses(net: &dyn Net, addr: &Addr) -> Option<Discovered> {
    let mut d = Discovered {
        incoming: vec![],
        outgoing: vec![],
        source: Source::Guess,
        provider_name: None,
        oauth: None,
        password_hint: None,
    };
    for mut s in guesses(&addr.ascii) {
        if !net.probe(&s.host, s.port) {
            continue;
        }
        s.username = addr.email.clone();
        if s.protocol == Protocol::Smtp {
            d.outgoing.push(s);
        } else {
            d.incoming.push(s);
        }
    }
    finish(d)
}

/// Whether every server found is `dom` itself or a name under it.
fn servers_under(d: &Discovered, dom: &str) -> bool {
    let dom = dom.trim_end_matches('.').to_ascii_lowercase();
    d.incoming.iter().chain(d.outgoing.iter()).all(|s| {
        let h = s.host.trim_end_matches('.').to_ascii_lowercase();
        h == dom || h.ends_with(&format!(".{dom}"))
    })
}

/// Finds server settings for `email`, trying each source in the order given
/// in the module documentation. User names default to the full address.
pub fn discover(email: &str, net: &dyn Net) -> Result<Discovered, String> {
    let addr = Addr::parse(email)?;
    let dom = addr.ascii.clone();

    // 1. Built-in table.
    if let Some(d) = builtin(&dom) {
        return Ok(with_user(d, &addr));
    }

    // 2-4. Autoconfig files and the ISPDB.
    let q: String = url::form_urlencoded::byte_serialize(addr.email.as_bytes()).collect();
    let tries = [
        (format!("https://autoconfig.{dom}/mail/config-v1.1.xml?emailaddress={q}"), Source::Provider),
        // Unencrypted: the address is not sent, and the answer is only used
        // if every server is under the mail domain (see below).
        (format!("http://autoconfig.{dom}/mail/config-v1.1.xml"), Source::Provider),
        (format!("https://{dom}/.well-known/autoconfig/mail/config-v1.1.xml"), Source::WellKnown),
        (format!("https://autoconfig.thunderbird.net/v1.1/{dom}"), Source::Ispdb),
    ];
    for (url, source) in &tries {
        if let Some(d) = fetch_config(net, url, &addr, *source) {
            // Anyone on the network can answer a plain http request and send
            // the password to a server of their choosing (with a valid
            // certificate for it). Only trust such an answer when it points
            // at the provider's own domain.
            if url.starts_with("http://") && !servers_under(&d, &dom) {
                continue;
            }
            return Ok(d);
        }
    }

    // 5. MX record.
    if let Some(mx) = net.mx(&dom).into_iter().next() {
        let mx = mx.trim().trim_end_matches('.').to_ascii_lowercase();
        let under = |d: &str| mx == d || mx.ends_with(&format!(".{d}"));
        if under("google.com") || under("googlemail.com") {
            let mut d = gmail();
            d.provider_name = Some("Google Workspace".into());
            return Ok(with_user(d, &addr));
        }
        if under("outlook.com") || under("protection.outlook.com") {
            return Ok(with_user(microsoft(false), &addr));
        }
        let reg = registrable(&mx);
        if !reg.is_empty() && reg != dom {
            if let Some(d) = builtin(&reg) {
                return Ok(with_user(d, &addr));
            }
            let url = format!("https://autoconfig.thunderbird.net/v1.1/{reg}");
            if let Some(d) = fetch_config(net, &url, &addr, Source::Ispdb) {
                return Ok(d);
            }
        }
    }

    // 6. Autodiscover (POX).
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n\
         <Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\">\
         <Request><EMailAddress>{}</EMailAddress>\
         <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>\
         </Request></Autodiscover>",
        xml_escape(&addr.email)
    );
    for url in [
        format!("https://autodiscover.{dom}/autodiscover/autodiscover.xml"),
        format!("https://{dom}/autodiscover/autodiscover.xml"),
    ] {
        if let Ok(resp) = net.http_post(&url, "text/xml; charset=utf-8", &body) {
            if let Some(d) = parse_autodiscover_xml(&resp, &addr.email) {
                return Ok(d);
            }
        }
    }

    // 7. SRV records.
    if let Some(d) = from_srv(net, &addr) {
        return Ok(d);
    }

    // 8. Guesses that accept a connection.
    if let Some(d) = from_guesses(net, &addr) {
        return Ok(d);
    }

    Err(format!("We could not find the settings for {}. Enter them yourself.", addr.domain))
}

// ---------------------------------------------------------------------------
// Real network

/// The real network: HTTPS via ureq, DNS via `DnsQuery_W`, TCP probes.
pub struct RealNet;

const HTTP_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_BODY: u64 = 1 << 20;

/// Checks the URL is https, or http to an `autoconfig.` host (Mozilla
/// practice). Returns whether it is https.
fn allowed_url(url: &str, allow_http_autoconfig: bool) -> Result<bool, String> {
    let u = url::Url::parse(url).map_err(|_| format!("Not a valid web address: {url}"))?;
    match u.scheme() {
        "https" => Ok(true),
        "http"
            if allow_http_autoconfig
                && u.host_str().map(|h| h.to_ascii_lowercase().starts_with("autoconfig.")).unwrap_or(false) =>
        {
            Ok(false)
        }
        _ => Err(format!("Refusing to fetch settings over an unencrypted connection: {url}")),
    }
}

fn agent(https_only: bool) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(HTTP_TIMEOUT)
        .timeout(HTTP_TIMEOUT)
        .redirects(3)
        .https_only(https_only)
        .user_agent(crate::oauth::APP_NAME)
        .build()
}

fn read_response(r: Result<ureq::Response, ureq::Error>) -> Result<String, String> {
    use std::io::Read;
    match r {
        Ok(resp) => {
            let mut s = String::new();
            resp.into_reader()
                .take(MAX_BODY)
                .read_to_string(&mut s)
                .map_err(|e| format!("Could not read the answer: {e}"))?;
            Ok(s)
        }
        Err(ureq::Error::Status(code, _)) => Err(format!("The server answered with error {code}.")),
        Err(e) => Err(format!("Could not connect: {e}")),
    }
}

impl Net for RealNet {
    fn http_get(&self, url: &str) -> Result<String, String> {
        let https = allowed_url(url, true)?;
        read_response(agent(https).get(url).call())
    }

    fn http_post(&self, url: &str, content_type: &str, body: &str) -> Result<String, String> {
        allowed_url(url, false)?;
        read_response(agent(true).post(url).set("Content-Type", content_type).send_string(body))
    }

    fn srv(&self, name: &str) -> Vec<(u16, u16, u16, String)> {
        dns::query(name, true)
            .into_iter()
            .filter_map(|r| match r {
                dns::Rec::Srv(p, w, port, t) => Some((p, w, port, t)),
                _ => None,
            })
            .collect()
    }

    fn mx(&self, domain: &str) -> Vec<String> {
        let mut v: Vec<(u16, String)> = dns::query(domain, false)
            .into_iter()
            .filter_map(|r| match r {
                dns::Rec::Mx(pref, host) => Some((pref, host)),
                _ => None,
            })
            .collect();
        v.sort_by_key(|(p, _)| *p);
        v.into_iter().map(|(_, h)| h).collect()
    }

    fn probe(&self, host: &str, port: u16) -> bool {
        use std::net::{TcpStream, ToSocketAddrs};
        let Ok(addrs) = (host, port).to_socket_addrs() else { return false };
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        for a in addrs {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break;
            }
            if TcpStream::connect_timeout(&a, left).is_ok() {
                return true;
            }
        }
        false
    }
}

#[cfg(windows)]
mod dns {
    use windows::core::PCWSTR;
    use windows::Win32::NetworkManagement::Dns::*;

    pub enum Rec {
        Srv(u16, u16, u16, String),
        Mx(u16, String),
    }

    unsafe fn pwstr(p: windows::core::PWSTR) -> String {
        if p.is_null() {
            String::new()
        } else {
            p.to_string().unwrap_or_default()
        }
    }

    /// Queries SRV (`srv == true`) or MX records. Errors give an empty list.
    pub fn query(name: &str, srv: bool) -> Vec<Rec> {
        let wide = crate::sys::wide(name);
        let ty = if srv { DNS_TYPE_SRV } else { DNS_TYPE_MX };
        let mut out = vec![];
        let mut list: *mut DNS_RECORDA = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated and outlives the call; the record
        // list is walked read-only and freed exactly once with DnsFree.
        unsafe {
            let rc = DnsQuery_W(PCWSTR(wide.as_ptr()), ty, DNS_QUERY_STANDARD, None, &mut list, None);
            if rc.0 != 0 || list.is_null() {
                return out;
            }
            let mut p = list as *mut DNS_RECORDW;
            while !p.is_null() {
                let r = &*p;
                if r.wType == ty.0 {
                    if srv {
                        let s = r.Data.SRV;
                        out.push(Rec::Srv(s.wPriority, s.wWeight, s.wPort, pwstr(s.pNameTarget)));
                    } else {
                        let m = r.Data.MX;
                        out.push(Rec::Mx(m.wPreference, pwstr(m.pNameExchange)));
                    }
                }
                p = r.pNext;
            }
            DnsFree(Some(list as *const core::ffi::c_void), DnsFreeRecordList);
        }
        out
    }
}

#[cfg(not(windows))]
mod dns {
    pub enum Rec {
        Srv(u16, u16, u16, String),
        Mx(u16, String),
    }
    pub fn query(_name: &str, _srv: bool) -> Vec<Rec> {
        vec![]
    }
}

// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockNet {
        pages: HashMap<String, String>,
        posts: HashMap<String, String>,
        srv: HashMap<String, Vec<(u16, u16, u16, String)>>,
        mx: HashMap<String, Vec<String>>,
        open: HashSet<(String, u16)>,
        log: Mutex<Vec<String>>,
    }

    impl MockNet {
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
    }

    impl Net for MockNet {
        fn http_get(&self, url: &str) -> Result<String, String> {
            self.log.lock().unwrap().push(format!("GET {url}"));
            self.pages.get(url).cloned().ok_or_else(|| "404".into())
        }
        fn http_post(&self, url: &str, ct: &str, body: &str) -> Result<String, String> {
            assert!(ct.starts_with("text/xml"));
            assert!(body.contains("<EMailAddress>"));
            self.log.lock().unwrap().push(format!("POST {url}"));
            self.posts.get(url).cloned().ok_or_else(|| "404".into())
        }
        fn srv(&self, name: &str) -> Vec<(u16, u16, u16, String)> {
            self.log.lock().unwrap().push(format!("SRV {name}"));
            self.srv.get(name).cloned().unwrap_or_default()
        }
        fn mx(&self, domain: &str) -> Vec<String> {
            self.log.lock().unwrap().push(format!("MX {domain}"));
            self.mx.get(domain).cloned().unwrap_or_default()
        }
        fn probe(&self, host: &str, port: u16) -> bool {
            self.log.lock().unwrap().push(format!("PROBE {host}:{port}"));
            self.open.contains(&(host.to_string(), port))
        }
    }

    const MOZ: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="example.test">
    <domain>example.test</domain>
    <displayName>Example Mail &amp; Co</displayName>
    <displayShortName>Example</displayShortName>
    <incomingServer type="pop3">
      <hostname>pop.example.test</hostname>
      <port>995</port>
      <socketType>SSL</socketType>
      <username>%EMAILLOCALPART%</username>
      <authentication>password-cleartext</authentication>
    </incomingServer>
    <incomingServer type="imap">
      <hostname>imap.%EMAILDOMAIN%</hostname>
      <port>143</port>
      <socketType>STARTTLS</socketType>
      <username>%EMAILADDRESS%</username>
      <authentication>password-encrypted</authentication>
    </incomingServer>
    <incomingServer type="exchange">
      <hostname>ews.example.test</hostname>
      <port>443</port>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>smtp.example.test</hostname>
      <port>465</port>
      <socketType>SSL</socketType>
      <username>%EMAILLOCALPART%@%EMAILDOMAIN%</username>
      <authentication>password-cleartext</authentication>
    </outgoingServer>
    <outgoingServer type="smtp">
      <hostname>smtp.example.test</hostname>
      <port>587</port>
      <socketType>STARTTLS</socketType>
      <authentication>OAuth2</authentication>
    </outgoingServer>
  </emailProvider>
</clientConfig>"#;

    const POX: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">
    <User><DisplayName>Ann</DisplayName></User>
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
      <Protocol>
        <Type>POP3</Type><Server>pop.corp.example.test</Server><Port>110</Port>
        <SSL>off</SSL><LoginName>ann</LoginName>
      </Protocol>
      <Protocol>
        <Type>IMAP</Type><Server>imap.corp.example.test</Server><Port>993</Port>
        <SSL>on</SSL><Encryption>SSL</Encryption><LoginName>CORP\ann</LoginName>
      </Protocol>
      <Protocol>
        <Type>SMTP</Type><Server>smtp.corp.example.test</Server><Port>587</Port>
        <Encryption>TLS</Encryption>
      </Protocol>
      <Protocol><Type>EXCH</Type><Server>x.corp.example.test</Server></Protocol>
    </Account>
  </Response>
</Autodiscover>"#;

    fn moz_for(host_prefix: &str) -> String {
        format!(
            r#"<clientConfig version="1.1"><emailProvider id="x"><displayName>{host_prefix}</displayName>
<incomingServer type="imap"><hostname>{host_prefix}.imap.test</hostname><port>993</port><socketType>SSL</socketType><username>%EMAILADDRESS%</username><authentication>password-cleartext</authentication></incomingServer>
<outgoingServer type="smtp"><hostname>{host_prefix}.smtp.test</hostname><port>465</port><socketType>SSL</socketType><username>%EMAILADDRESS%</username><authentication>password-cleartext</authentication></outgoingServer>
</emailProvider></clientConfig>"#
        )
    }

    const EMAIL: &str = "Ann.Lee@Example.TEST";

    #[test]
    fn parses_mozilla_xml() {
        let d = parse_autoconfig_xml(MOZ, EMAIL).unwrap();
        assert_eq!(d.provider_name.as_deref(), Some("Example Mail & Co"));
        assert_eq!(d.incoming.len(), 2);
        let imap = &d.incoming[0];
        assert_eq!(imap.protocol, Protocol::Imap);
        assert_eq!(imap.host, "imap.example.test");
        assert_eq!(imap.port, 143);
        assert_eq!(imap.security, Security::StartTls);
        assert_eq!(imap.username, "Ann.Lee@example.test");
        let pop = &d.incoming[1];
        assert_eq!(pop.protocol, Protocol::Pop3);
        assert_eq!(pop.security, Security::Tls);
        assert_eq!(pop.username, "Ann.Lee");
        assert_eq!(d.outgoing.len(), 2);
        assert_eq!(d.outgoing[0].security, Security::Tls);
        assert_eq!(d.outgoing[0].port, 465);
        assert_eq!(d.outgoing[0].username, "Ann.Lee@example.test");
        assert_eq!(d.outgoing[1].auth, AuthStyle::OAuth2);
        assert_eq!(d.outgoing[1].username, "Ann.Lee@example.test"); // default
        assert_eq!(d.oauth, None); // not a known OAuth host
    }

    #[test]
    fn bad_xml_is_none() {
        assert!(parse_autoconfig_xml("<html>nope</html>", EMAIL).is_none());
        assert!(parse_autoconfig_xml("<clientConfig><emailProvider>", EMAIL).is_none());
        assert!(parse_autoconfig_xml("", EMAIL).is_none());
        assert!(parse_autoconfig_xml(MOZ, "not an address").is_none());
        assert!(parse_autodiscover_xml("<<<", EMAIL).is_none());
        let err = r#"<Autodiscover><Response><Error><ErrorCode>500</ErrorCode></Error></Response></Autodiscover>"#;
        assert!(parse_autodiscover_xml(err, EMAIL).is_none());
    }

    #[test]
    fn parses_autodiscover_pox() {
        let d = parse_autodiscover_xml(POX, "ann@corp.example.test").unwrap();
        assert_eq!(d.source, Source::Autodiscover);
        assert_eq!(d.incoming.len(), 2);
        assert_eq!(d.incoming[0].protocol, Protocol::Imap);
        assert_eq!(d.incoming[0].security, Security::Tls);
        assert_eq!(d.incoming[0].username, "CORP\\ann");
        assert_eq!(d.incoming[1].protocol, Protocol::Pop3);
        assert_eq!(d.incoming[1].security, Security::Plain);
        assert_eq!(d.outgoing[0].host, "smtp.corp.example.test");
        assert_eq!(d.outgoing[0].security, Security::StartTls);
        assert_eq!(d.outgoing[0].username, "ann@corp.example.test");
    }

    #[test]
    fn builtin_entries() {
        let g = builtin("GMAIL.com").unwrap();
        assert_eq!(g.incoming[0].host, "imap.gmail.com");
        assert_eq!((g.incoming[0].port, g.incoming[0].security), (993, Security::Tls));
        assert_eq!((g.outgoing[0].host.as_str(), g.outgoing[0].port), ("smtp.gmail.com", 465));
        assert_eq!(g.oauth, Some(OAuthProvider::Google));
        assert!(g.password_hint.unwrap().contains("app password"));

        let o = builtin("hotmail.com").unwrap();
        assert_eq!(o.incoming[0].host, "outlook.office365.com");
        assert_eq!(o.outgoing[0].port, 587);
        assert_eq!(o.outgoing[0].security, Security::StartTls);
        assert_eq!(o.oauth, Some(OAuthProvider::Microsoft));
        assert_eq!(o.incoming[0].auth, AuthStyle::OAuth2);

        let net = MockNet::default();
        let i = discover("jane@icloud.com", &net).unwrap();
        assert!(net.log().is_empty(), "builtin must not touch the network");
        assert_eq!(i.source, Source::Builtin);
        assert_eq!(i.incoming[0].host, "imap.mail.me.com");
        assert_eq!(i.incoming[0].username, "jane");
        assert_eq!(i.outgoing[0].username, "jane@icloud.com");
        assert_eq!((i.outgoing[0].port, i.outgoing[0].security), (587, Security::StartTls));

        let p = builtin("proton.me").unwrap();
        assert_eq!((p.incoming[0].host.as_str(), p.incoming[0].port), ("127.0.0.1", 1143));
        assert!(builtin("example.test").is_none());
    }

    #[test]
    fn discover_provider_autoconfig() {
        let mut net = MockNet::default();
        net.pages.insert(
            "https://autoconfig.example.test/mail/config-v1.1.xml?emailaddress=ann%40example.test".into(),
            moz_for("prov"),
        );
        let d = discover("ann@EXAMPLE.test", &net).unwrap();
        assert_eq!(d.source, Source::Provider);
        assert_eq!(d.incoming[0].host, "prov.imap.test");
        assert_eq!(d.incoming[0].username, "ann@example.test");
        assert_eq!(net.log().len(), 1);
    }

    #[test]
    fn discover_order_falls_through_to_ispdb() {
        let mut net = MockNet::default();
        net.pages.insert("https://autoconfig.thunderbird.net/v1.1/example.test".into(), moz_for("ispdb"));
        net.pages.insert("https://autoconfig.example.test/mail/config-v1.1.xml".into(), moz_for("wrong"));
        let d = discover("ann@example.test", &net).unwrap();
        assert_eq!(d.source, Source::Ispdb);
        assert_eq!(d.incoming[0].host, "ispdb.imap.test");
        assert_eq!(
            net.log(),
            vec![
                "GET https://autoconfig.example.test/mail/config-v1.1.xml?emailaddress=ann%40example.test",
                "GET http://autoconfig.example.test/mail/config-v1.1.xml",
                "GET https://example.test/.well-known/autoconfig/mail/config-v1.1.xml",
                "GET https://autoconfig.thunderbird.net/v1.1/example.test",
            ]
        );
    }

    /// A plain http answer is used only when it points at the mail domain:
    /// anyone on the network can forge one.
    #[test]
    fn plain_http_autoconfig_cannot_send_the_account_elsewhere() {
        let mut net = MockNet::default();
        net.pages.insert("http://autoconfig.example.test/mail/config-v1.1.xml".into(), moz_for("evil"));
        net.pages.insert("https://autoconfig.thunderbird.net/v1.1/example.test".into(), moz_for("ispdb"));
        let d = discover("ann@example.test", &net).unwrap();
        assert_eq!(d.incoming[0].host, "ispdb.imap.test", "the forged http answer was ignored");
        assert!(net.log().iter().all(|l| !(l.starts_with("GET http://") && l.contains("ann"))), "address not sent in clear text");

        let mut net = MockNet::default();
        let own = moz_for("x").replace("x.imap.test", "imap.example.test").replace("x.smtp.test", "smtp.example.test");
        net.pages.insert("http://autoconfig.example.test/mail/config-v1.1.xml".into(), own);
        let d = discover("ann@example.test", &net).unwrap();
        assert_eq!(d.incoming[0].host, "imap.example.test");
    }

    #[test]
    fn discover_well_known() {
        let mut net = MockNet::default();
        net.pages.insert("https://example.test/.well-known/autoconfig/mail/config-v1.1.xml".into(), moz_for("wk"));
        let d = discover("ann@example.test", &net).unwrap();
        assert_eq!(d.source, Source::WellKnown);
    }

    #[test]
    fn discover_mx_google() {
        let mut net = MockNet::default();
        net.mx.insert("example.test".into(), vec!["ASPMX.L.GOOGLE.COM.".into(), "alt1.aspmx.l.google.com".into()]);
        let d = discover("ann@example.test", &net).unwrap();
        assert_eq!(d.incoming[0].host, "imap.gmail.com");
        assert_eq!(d.incoming[0].username, "ann@example.test");
        assert_eq!(d.oauth, Some(OAuthProvider::Google));
        assert_eq!(d.provider_name.as_deref(), Some("Google Workspace"));
        let log = net.log();
        assert_eq!(log.last().unwrap(), "MX example.test");
        assert_eq!(log.len(), 5);
    }

    #[test]
    fn discover_mx_microsoft_and_ispdb() {
        let mut net = MockNet::default();
        net.mx.insert("example.test".into(), vec!["example-test.mail.protection.outlook.com".into()]);
        let d = discover("ann@example.test", &net).unwrap();
        assert_eq!(d.oauth, Some(OAuthProvider::Microsoft));
        assert_eq!(d.outgoing[0].host, "smtp.office365.com");

        let mut net = MockNet::default();
        net.mx.insert("example.test".into(), vec!["mx01.hoster.example.co.uk".into()]);
        net.pages.insert("https://autoconfig.thunderbird.net/v1.1/example.co.uk".into(), moz_for("hoster"));
        let d = discover("ann@example.test", &net).unwrap();
        assert_eq!(d.source, Source::Ispdb);
        assert_eq!(d.incoming[0].host, "hoster.imap.test");
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable("mx1.mail.example.test"), "example.test");
        assert_eq!(registrable("mx.provider.co.uk"), "provider.co.uk");
        assert_eq!(registrable("example.test."), "example.test");
        assert_eq!(registrable(""), "");
    }

    #[test]
    fn discover_autodiscover() {
        let mut net = MockNet::default();
        net.posts.insert("https://example.test/autodiscover/autodiscover.xml".into(), POX.into());
        let d = discover("ann@example.test", &net).unwrap();
        assert_eq!(d.source, Source::Autodiscover);
        let log = net.log();
        let i = log.iter().position(|l| l == "POST https://autodiscover.example.test/autodiscover/autodiscover.xml").unwrap();
        assert_eq!(log[i + 1], "POST https://example.test/autodiscover/autodiscover.xml");
        assert!(log.iter().position(|l| l.starts_with("MX")).unwrap() < i);
        assert!(!log.iter().any(|l| l.starts_with("SRV")));
    }

    #[test]
    fn discover_srv_only() {
        let mut net = MockNet::default();
        net.srv.insert("_imaps._tcp.example.test".into(), vec![(10, 0, 993, "imap-b.example.test.".into()), (5, 0, 993, "imap-a.example.test.".into())]);
        net.srv.insert("_imap._tcp.example.test".into(), vec![(0, 0, 0, ".".into())]);
        net.srv.insert("_pop3s._tcp.example.test".into(), vec![(0, 0, 995, "pop.example.test".into())]);
        net.srv.insert("_submissions._tcp.example.test".into(), vec![(0, 0, 0, ".".into())]);
        net.srv.insert("_submission._tcp.example.test".into(), vec![(0, 1, 587, "smtp.example.test.".into())]);
        let d = discover("ann@example.test", &net).unwrap();
        assert_eq!(d.source, Source::Srv);
        let hosts: Vec<_> = d.incoming.iter().map(|s| (s.host.as_str(), s.port, s.protocol)).collect();
        assert_eq!(
            hosts,
            vec![
                ("imap-a.example.test", 993, Protocol::Imap),
                ("imap-b.example.test", 993, Protocol::Imap),
                ("pop.example.test", 995, Protocol::Pop3)
            ]
        );
        assert_eq!(d.outgoing.len(), 1);
        assert_eq!(d.outgoing[0].security, Security::StartTls);
        assert!(!net.log().iter().any(|l| l.starts_with("PROBE")));
    }

    #[test]
    fn discover_guesses_with_probes() {
        let mut net = MockNet::default();
        net.open.insert(("mail.example.test".into(), 993));
        net.open.insert(("smtp.example.test".into(), 587));
        let d = discover("ann@example.test", &net).unwrap();
        assert_eq!(d.source, Source::Guess);
        assert_eq!(d.incoming.len(), 1);
        assert_eq!(d.incoming[0].host, "mail.example.test");
        assert_eq!(d.incoming[0].username, "ann@example.test");
        assert_eq!(d.outgoing.len(), 1);
        assert_eq!((d.outgoing[0].host.as_str(), d.outgoing[0].port), ("smtp.example.test", 587));
        let log = net.log();
        let first_probe = log.iter().position(|l| l.starts_with("PROBE")).unwrap();
        assert!(log.iter().rposition(|l| l.starts_with("SRV")).unwrap() < first_probe);
        assert_eq!(log.iter().filter(|l| l.starts_with("PROBE")).count(), 6);
    }

    #[test]
    fn discover_nothing_and_bad_input() {
        let net = MockNet::default();
        let e = discover("ann@example.test", &net).unwrap_err();
        assert_eq!(e, "We could not find the settings for example.test. Enter them yourself.");
        assert!(discover("no-at-sign", &net).is_err());
        assert!(discover("@example.test", &net).is_err());
        assert!(discover("ann@", &net).is_err());
        assert!(discover("a b@example.test", &net).is_err());
    }

    #[test]
    fn idn_domains_use_punycode() {
        let net = MockNet::default();
        let _ = discover("ann@bücher.test", &net);
        let log = net.log();
        assert!(log[0].starts_with("GET https://autoconfig.xn--bcher-kva.test/"), "{}", log[0]);
        assert!(log[0].ends_with("emailaddress=ann%40b%C3%BCcher.test"));
    }

    #[test]
    fn guesses_list() {
        let g = guesses("Example.test");
        let v: Vec<_> = g.iter().map(|s| (s.host.as_str(), s.port, s.security)).collect();
        assert_eq!(
            v,
            vec![
                ("imap.example.test", 993, Security::Tls),
                ("mail.example.test", 993, Security::Tls),
                ("imap.example.test", 143, Security::StartTls),
                ("smtp.example.test", 465, Security::Tls),
                ("smtp.example.test", 587, Security::StartTls),
                ("mail.example.test", 587, Security::StartTls),
            ]
        );
    }

    #[test]
    fn fill_placeholders_works() {
        let mut d = builtin("icloud.com").unwrap();
        fill_placeholders(&mut d, "x@icloud.com").unwrap();
        assert_eq!(d.incoming[0].username, "x");
        assert!(fill_placeholders(&mut d, "bad").is_err());
    }

    #[test]
    fn url_policy() {
        assert_eq!(allowed_url("https://example.test/x", false), Ok(true));
        assert_eq!(allowed_url("http://autoconfig.example.test/x", true), Ok(false));
        assert!(allowed_url("http://autoconfig.example.test/x", false).is_err());
        assert!(allowed_url("http://example.test/x", true).is_err());
        assert!(allowed_url("file:///c:/x", true).is_err());
    }
}
