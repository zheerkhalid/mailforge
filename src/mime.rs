//! Reading messages: turns raw RFC 5322 bytes into what the program shows.
//!
//! Parsing itself is done by `mail-parser` (fuzzed, used in production by a
//! mail server); this module picks out what MailForge needs and adds the
//! pieces it does not cover: Authentication-Results, List-Unsubscribe,
//! calendar parts and OpenPGP markers.

use mail_parser::{Address, HeaderValue, MessageParser, MimeHeaders, PartType};

/// Messages bigger than this are not parsed for display (they can still be
/// saved or opened as .eml).
pub const MAX_PARSE: usize = 150 * 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mailbox {
    pub name: String,
    pub email: String,
}

impl Mailbox {
    /// The name, or the address when there is no name.
    pub fn display(&self) -> &str {
        if self.name.trim().is_empty() {
            &self.email
        } else {
            &self.name
        }
    }

    pub fn full(&self) -> String {
        crate::account::format_mailbox(&self.name, &self.email)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attachment {
    /// mail-parser part id, used to read the bytes again later.
    pub part: u32,
    pub name: String,
    pub mime: String,
    pub size: usize,
    pub content_id: Option<String>,
    /// Marked inline by the sender (images inside the text).
    pub inline: bool,
}

impl Attachment {
    pub fn is_image(&self) -> bool {
        self.mime.starts_with("image/")
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Verdict {
    #[default]
    None,
    Pass,
    Fail,
    /// softfail, neutral, temperror, permerror, policy…
    Other,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthResults {
    pub dkim: Verdict,
    /// The d= domain of a passing DKIM signature.
    pub dkim_domain: Option<String>,
    pub spf: Verdict,
    pub dmarc: Verdict,
}

/// What the trust badge says about the sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// DMARC passed, or DKIM passed for the sender's own domain.
    Verified,
    /// The server could not confirm the sender.
    Unverified,
    /// DMARC or DKIM/SPF failed: the sender may be forged.
    Failed,
    /// No Authentication-Results header.
    Unknown,
}

impl AuthResults {
    pub fn trust(&self, from_domain: &str) -> Trust {
        if self.dmarc == Verdict::Fail {
            return Trust::Failed;
        }
        if self.dmarc == Verdict::Pass {
            return Trust::Verified;
        }
        if self.dkim == Verdict::Pass {
            if let Some(d) = &self.dkim_domain {
                let d = d.to_ascii_lowercase();
                if from_domain == d || from_domain.ends_with(&format!(".{d}")) {
                    return Trust::Verified;
                }
            }
        }
        if self.dkim == Verdict::Fail && self.spf == Verdict::Fail {
            return Trust::Failed;
        }
        if self.dkim == Verdict::None && self.spf == Verdict::None && self.dmarc == Verdict::None {
            return Trust::Unknown;
        }
        Trust::Unverified
    }

    /// One line for the database: "dkim=pass;spf=fail;dmarc=none;d=example.test".
    pub fn encode(&self) -> String {
        let v = |x: Verdict| match x {
            Verdict::None => "none",
            Verdict::Pass => "pass",
            Verdict::Fail => "fail",
            Verdict::Other => "other",
        };
        format!(
            "dkim={};spf={};dmarc={};d={}",
            v(self.dkim),
            v(self.spf),
            v(self.dmarc),
            self.dkim_domain.clone().unwrap_or_default()
        )
    }

    pub fn decode(s: &str) -> AuthResults {
        let mut a = AuthResults::default();
        for part in s.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                let verdict = match v {
                    "pass" => Verdict::Pass,
                    "fail" => Verdict::Fail,
                    "other" => Verdict::Other,
                    _ => Verdict::None,
                };
                match k {
                    "dkim" => a.dkim = verdict,
                    "spf" => a.spf = verdict,
                    "dmarc" => a.dmarc = verdict,
                    "d" if !v.is_empty() => a.dkim_domain = Some(v.to_string()),
                    _ => {}
                }
            }
        }
        a
    }
}

fn verdict_of(word: &str) -> Verdict {
    match word.to_ascii_lowercase().as_str() {
        "pass" => Verdict::Pass,
        "fail" | "hardfail" => Verdict::Fail,
        "" => Verdict::None,
        _ => Verdict::Other,
    }
}

/// Reads Authentication-Results headers (RFC 8601). Only the topmost header
/// is used: lower ones may have been added by the sender to look trustworthy.
pub fn parse_auth_results(headers: &[String]) -> AuthResults {
    let mut a = AuthResults::default();
    let Some(h) = headers.first() else { return a };
    // Drop comments in parentheses.
    let mut clean = String::with_capacity(h.len());
    let mut depth = 0;
    for c in h.chars() {
        match c {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            _ if depth == 0 => clean.push(c),
            _ => {}
        }
    }
    for clause in clean.split(';').skip(1) {
        let clause = clause.trim();
        let mut words = clause.split_whitespace();
        let Some(first) = words.next() else { continue };
        let Some((method, result)) = first.split_once('=') else { continue };
        let verdict = verdict_of(result);
        match method.to_ascii_lowercase().as_str() {
            "dkim" => {
                let domain = clause
                    .split_whitespace()
                    .find_map(|w| w.strip_prefix("header.d=").or_else(|| w.strip_prefix("header.i=@")))
                    .map(|d| d.trim_matches(|c| c == '"' || c == ';').to_ascii_lowercase());
                // One passing signature is enough.
                if a.dkim != Verdict::Pass {
                    a.dkim = verdict;
                    if verdict == Verdict::Pass {
                        a.dkim_domain = domain;
                    }
                }
            }
            "spf" => a.spf = verdict,
            "dmarc" => a.dmarc = verdict,
            _ => {}
        }
    }
    a
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unsubscribe {
    pub mailto: Option<String>,
    pub https: Option<String>,
    /// RFC 8058: a POST to the https link unsubscribes without a web page.
    pub one_click: bool,
}

impl Unsubscribe {
    pub fn is_some(&self) -> bool {
        self.mailto.is_some() || self.https.is_some()
    }
}

pub fn parse_list_unsubscribe(value: &str, post: Option<&str>) -> Unsubscribe {
    let mut u = Unsubscribe::default();
    for piece in value.split(',') {
        let p = piece.trim().trim_start_matches('<').trim_end_matches('>').trim();
        let lower = p.to_ascii_lowercase();
        if lower.starts_with("mailto:") && u.mailto.is_none() {
            u.mailto = Some(p.to_string());
        } else if lower.starts_with("https://") && u.https.is_none() {
            u.https = Some(p.to_string());
        }
    }
    u.one_click = u.https.is_some()
        && post.is_some_and(|p| p.replace(' ', "").eq_ignore_ascii_case("List-Unsubscribe=One-Click"));
    u
}

#[derive(Clone, Debug, Default)]
pub struct Parsed {
    pub subject: String,
    pub from: Option<Mailbox>,
    pub sender: Option<Mailbox>,
    pub to: Vec<Mailbox>,
    pub cc: Vec<Mailbox>,
    pub bcc: Vec<Mailbox>,
    pub reply_to: Vec<Mailbox>,
    /// Unix seconds (0 when missing).
    pub date: i64,
    /// Without angle brackets.
    pub message_id: String,
    pub in_reply_to: Vec<String>,
    pub references: Vec<String>,
    pub text: Option<String>,
    pub html: Option<String>,
    pub attachments: Vec<Attachment>,
    pub unsubscribe: Unsubscribe,
    pub list_id: Option<String>,
    pub auth: AuthResults,
    /// A text/calendar part (meeting invitation).
    pub calendar: Option<String>,
    /// OpenPGP: multipart/encrypted or an inline PGP MESSAGE.
    pub encrypted: bool,
    /// OpenPGP: multipart/signed or an inline signed message.
    pub signed: bool,
    /// Server spam filters marked it (X-Spam-Flag: YES, X-Spam-Status: Yes…).
    pub spam_flag: bool,
    pub snippet: String,
    /// Raw header lines "Name: value", in order.
    pub headers: Vec<(String, String)>,
}

impl Parsed {
    pub fn all_recipients(&self) -> Vec<String> {
        self.to
            .iter()
            .chain(self.cc.iter())
            .chain(self.bcc.iter())
            .map(|m| m.email.to_lowercase())
            .collect()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    }

    /// Attachments the reader lists (not the images placed inside the text).
    pub fn listed_attachments(&self) -> Vec<&Attachment> {
        let html = self.html.as_deref().unwrap_or("");
        self.attachments
            .iter()
            .filter(|a| match &a.content_id {
                Some(cid) if a.is_image() => !html.contains(&format!("cid:{cid}")),
                _ => true,
            })
            .collect()
    }
}

fn mailboxes(addr: Option<&Address>) -> Vec<Mailbox> {
    let Some(addr) = addr else { return Vec::new() };
    addr.iter()
        .filter_map(|a| {
            let email = a.address.as_deref().unwrap_or("").trim().to_string();
            let name = a.name.as_deref().unwrap_or("").trim().trim_matches('"').to_string();
            if email.is_empty() && name.is_empty() {
                None
            } else {
                Some(Mailbox { name, email })
            }
        })
        .collect()
}

fn ids(v: &HeaderValue) -> Vec<String> {
    match v {
        HeaderValue::Text(t) => vec![t.trim().trim_matches(|c| c == '<' || c == '>').to_string()],
        HeaderValue::TextList(l) => l
            .iter()
            .map(|t| t.trim().trim_matches(|c| c == '<' || c == '>').to_string())
            .collect(),
        _ => Vec::new(),
    }
    .into_iter()
    .filter(|s| !s.is_empty())
    .collect()
}

/// A short preview line from the text of a message.
pub fn make_snippet(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('>') || l.is_empty() || l == "--" {
            if l == "--" {
                break;
            }
            continue;
        }
        // "On Tue, Alice wrote:" before a quote.
        if l.ends_with("wrote:") && l.len() < 200 {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(l);
        if out.len() > 400 {
            break;
        }
    }
    crate::util::ellipsize(&crate::util::squash_ws(&out), 200)
}

/// Parses a message. Returns `None` only for input that is not mail at all.
pub fn parse(raw: &[u8]) -> Option<Parsed> {
    if raw.len() > MAX_PARSE {
        return None;
    }
    let Some(msg) = MessageParser::default().parse(raw) else {
        // Not even a header line: show whatever text there is.
        if raw.is_empty() {
            return None;
        }
        let text = String::from_utf8_lossy(raw).to_string();
        return Some(Parsed { snippet: make_snippet(&text), text: Some(text), ..Default::default() });
    };
    let mut p = Parsed {
        subject: msg.subject().unwrap_or("").trim().to_string(),
        from: mailboxes(msg.from()).into_iter().next(),
        sender: mailboxes(msg.sender()).into_iter().next(),
        to: mailboxes(msg.to()),
        cc: mailboxes(msg.cc()),
        bcc: mailboxes(msg.bcc()),
        reply_to: mailboxes(msg.reply_to()),
        date: msg.date().map(|d| d.to_timestamp()).unwrap_or(0),
        message_id: msg.message_id().unwrap_or("").trim().to_string(),
        in_reply_to: ids(msg.in_reply_to()),
        references: ids(msg.references()),
        ..Default::default()
    };
    p.headers = msg
        .headers_raw()
        .map(|(n, v)| (n.to_string(), crate::util::squash_ws(v)))
        .collect();

    // Bodies. mail-parser converts between text and HTML when only one
    // exists; keep only the ones that are really in the message.
    let mut text = None;
    let mut html = None;
    for part in msg.text_bodies() {
        if let PartType::Text(t) = &part.body {
            text = Some(t.to_string());
            break;
        }
    }
    for part in msg.html_bodies() {
        if let PartType::Html(h) = &part.body {
            html = Some(h.to_string());
            break;
        }
    }
    p.text = text;
    p.html = html;

    // Attachments, calendar parts and OpenPGP markers.
    for part in msg.parts.iter() {
        let ct = part.content_type();
        let (ty, sub) = ct
            .map(|c| {
                (
                    c.c_type.to_ascii_lowercase(),
                    c.c_subtype.as_deref().unwrap_or("").to_ascii_lowercase(),
                )
            })
            .unwrap_or_default();
        if ty == "multipart" && sub == "encrypted" {
            p.encrypted = true;
        }
        if ty == "multipart" && sub == "signed" {
            p.signed = true;
        }
        if ty == "text" && sub == "calendar" && p.calendar.is_none() {
            if let Some(t) = part.text_contents() {
                p.calendar = Some(t.to_string());
            } else {
                p.calendar = Some(String::from_utf8_lossy(part.contents()).to_string());
            }
        }
    }
    for id in &msg.attachments {
        let Some(part) = msg.parts.get(*id as usize) else { continue };
        let mime = part
            .content_type()
            .map(|c| match &c.c_subtype {
                Some(s) => format!("{}/{}", c.c_type, s),
                None => c.c_type.to_string(),
            })
            .unwrap_or_else(|| "application/octet-stream".into())
            .to_ascii_lowercase();
        if mime == "application/pgp-encrypted" || mime == "application/pgp-signature" {
            continue;
        }
        // Bidirectional controls would let "photo<RLO>gpj.exe" display as
        // "photoexe.jpg"; they never belong in a file name.
        let given = part
            .attachment_name()
            .map(|n| n.chars().filter(|c| !crate::util::is_bidi_control(*c)).collect::<String>());
        let name = match given {
            Some(n) if !n.trim().is_empty() => n.trim().to_string(),
            _ => match &part.body {
                PartType::Message(m) => format!(
                    "{}.eml",
                    crate::util::safe_file_name(m.subject().unwrap_or("message"))
                ),
                _ if mime == "text/calendar" => "invite.ics".into(),
                _ => {
                    let ext = mime.rsplit('/').next().unwrap_or("bin");
                    format!("attachment.{ext}")
                }
            },
        };
        let size = match &part.body {
            PartType::Message(m) => m.raw_message.len(),
            _ => part.contents().len(),
        };
        let inline = part
            .content_disposition()
            .map(|d| d.c_type.eq_ignore_ascii_case("inline"))
            .unwrap_or(false);
        p.attachments.push(Attachment {
            part: *id,
            name,
            mime,
            size,
            content_id: part
                .content_id()
                .map(|c| c.trim().trim_matches(|c| c == '<' || c == '>').to_string()),
            inline,
        });
    }

    let body_text = p.text.clone().unwrap_or_else(|| {
        p.html.as_deref().map(crate::html::to_text).unwrap_or_default()
    });
    if body_text.contains("-----BEGIN PGP MESSAGE-----") {
        p.encrypted = true;
    }
    if body_text.contains("-----BEGIN PGP SIGNED MESSAGE-----") {
        p.signed = true;
    }
    p.snippet = if p.encrypted {
        "Encrypted message".into()
    } else {
        make_snippet(&body_text)
    };

    let auth: Vec<String> = p
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("Authentication-Results"))
        .map(|(_, v)| v.clone())
        .collect();
    p.auth = parse_auth_results(&auth);
    if let Some(v) = p.header("List-Unsubscribe") {
        let v = v.to_string();
        p.unsubscribe = parse_list_unsubscribe(&v, p.header("List-Unsubscribe-Post"));
    }
    p.list_id = p.header("List-Id").map(|s| s.to_string());
    p.spam_flag = p.header("X-Spam-Flag").is_some_and(|v| v.eq_ignore_ascii_case("yes"))
        || p
            .header("X-Spam-Status")
            .is_some_and(|v| v.to_ascii_lowercase().starts_with("yes"));
    Some(p)
}

/// The decoded bytes of one attachment.
pub fn attachment_bytes(raw: &[u8], part: u32) -> Option<Vec<u8>> {
    let msg = MessageParser::default().parse(raw)?;
    let p = msg.parts.get(part as usize)?;
    Some(match &p.body {
        PartType::Message(m) => m.raw_message.to_vec(),
        _ => p.contents().to_vec(),
    })
}

/// The header block of a raw message (up to the first blank line).
pub fn header_block(raw: &[u8]) -> &[u8] {
    for i in 0..raw.len().saturating_sub(1) {
        if raw[i] == b'\n' && (raw[i + 1] == b'\n' || (raw[i + 1] == b'\r' && raw.get(i + 2) == Some(&b'\n'))) {
            return &raw[..=i];
        }
    }
    raw
}

/// File types that can run code when opened: warn before opening them.
///
/// The name is judged as it will be written to disk ([`crate::util::safe_file_name`]),
/// so tricks such as "run.exe." or "run.exe " (Windows drops the trailing dot
/// and space) are seen for what they are.
pub fn risky_extension(name: &str) -> bool {
    const RISKY: [&str; 72] = [
        "exe", "com", "scr", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "ws",
        "wsc", "sct", "ps1", "ps1xml", "ps2", "ps2xml", "psc1", "psc2", "psd1", "psm1", "msh",
        "msh1", "msh2", "mshxml", "msh1xml", "msh2xml", "msi", "msp", "mst", "msu", "hta", "cpl",
        "msc", "jar", "jnlp", "lnk", "url", "website", "reg", "inf", "scf", "iso", "img", "vhd",
        "vhdx", "docm", "xlsm", "pptm", "dotm", "xlam", "ppam", "xll", "html", "htm", "mht",
        "mhtml", "xhtml", "svg", "chm", "appx", "msix", "appxbundle", "msixbundle", "application",
        "appref-ms", "gadget", "settingcontent-ms", "library-ms", "diagcab",
    ];
    let lower = crate::util::safe_file_name(name).to_lowercase();
    let ext = lower.rsplit('.').next().unwrap_or("");
    RISKY.contains(&ext) || double_extension(&lower)
}

/// "invoice.pdf.exe": a harmless-looking name hiding the real type.
pub fn double_extension(name: &str) -> bool {
    let name = crate::util::safe_file_name(name).to_lowercase();
    let parts: Vec<&str> = name.rsplitn(3, '.').collect();
    parts.len() == 3
        && ["pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt", "zip"].contains(&parts[1])
        && !["pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt", "zip", "gz", "asc", "sig", "p7s", "eml"]
            .contains(&parts[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    const MULTI: &str = "From: =?UTF-8?B?2pjbjNin2LEg2Kbbldit2YXbldiv?= <zhyar@example.test>\r\n\
To: Alice <alice@example.test>, bob@example.test\r\n\
Cc: \"Example, Carol\" <carol@example.test>\r\n\
Subject: =?UTF-8?Q?Quarterly_report_=E2=80=93_draft?=\r\n\
Date: Sat, 05 Dec 2026 13:04:05 +0000\r\n\
Message-ID: <abc123@example.test>\r\n\
In-Reply-To: <parent@example.test>\r\n\
References: <root@example.test> <parent@example.test>\r\n\
Authentication-Results: mx.example.test; dkim=pass header.d=example.test; spf=pass smtp.mailfrom=example.test; dmarc=pass header.from=example.test\r\n\
List-Unsubscribe: <mailto:leave@lists.example.test>, <https://lists.example.test/u/123>\r\n\
List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"outer\"\r\n\
\r\n\
--outer\r\n\
Content-Type: multipart/alternative; boundary=\"inner\"\r\n\
\r\n\
--inner\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\
\r\n\
Hello Alice,=0D=0A=0D=0AThe report is attached.\r\n\
--inner\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<p>Hello <b>Alice</b>,</p><p>The report is attached.</p><img src=\"cid:logo@x\">\r\n\
--inner--\r\n\
--outer\r\n\
Content-Type: image/png; name=\"logo.png\"\r\n\
Content-ID: <logo@x>\r\n\
Content-Disposition: inline\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
iVBORw0KGgo=\r\n\
--outer\r\n\
Content-Type: application/pdf; name=\"=?UTF-8?B?2LHYp9m+24bYsdiqLnBkZg==?=\"\r\n\
Content-Disposition: attachment; filename*=UTF-8''%D8%B1%D8%A7%D9%BE%DB%86%D8%B1%D8%AA.pdf\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
JVBERi0xLjQK\r\n\
--outer--\r\n";

    #[test]
    fn parses_a_full_multipart_message() {
        let p = parse(MULTI.as_bytes()).expect("parsed");
        assert_eq!(p.subject, "Quarterly report – draft");
        let from = p.from.clone().unwrap();
        assert_eq!(from.email, "zhyar@example.test");
        assert_eq!(from.name, "ژیار ئەحمەد");
        assert_eq!(p.to.len(), 2);
        assert_eq!(p.to[1].email, "bob@example.test");
        assert_eq!(p.cc[0].name, "Example, Carol");
        assert_eq!(p.date, crate::util::timestamp(2026, 12, 5, 13, 4, 5));
        assert_eq!(p.message_id, "abc123@example.test");
        assert_eq!(p.in_reply_to, vec!["parent@example.test"]);
        assert_eq!(p.references, vec!["root@example.test", "parent@example.test"]);
        assert!(p.text.as_deref().unwrap().contains("The report is attached."));
        assert!(p.html.as_deref().unwrap().contains("<b>Alice</b>"));
        assert_eq!(p.attachments.len(), 2);
        let pdf = p.attachments.iter().find(|a| a.mime == "application/pdf").unwrap();
        assert_eq!(pdf.name, "ڕاپۆرت.pdf".replace('ڕ', "ر"));
        assert_eq!(attachment_bytes(MULTI.as_bytes(), pdf.part).unwrap(), b"%PDF-1.4\n");
        // The inline logo is shown in the text, not listed.
        let listed = p.listed_attachments();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].mime, "application/pdf");
        assert_eq!(p.auth.trust("example.test"), Trust::Verified);
        assert!(p.unsubscribe.one_click);
        assert_eq!(p.unsubscribe.https.as_deref(), Some("https://lists.example.test/u/123"));
        assert_eq!(p.unsubscribe.mailto.as_deref(), Some("mailto:leave@lists.example.test"));
        assert_eq!(p.snippet, "Hello Alice, The report is attached.");
    }

    #[test]
    fn broken_and_unusual_messages_do_not_fail() {
        // No headers at all.
        let p = parse(b"just some text\r\n").unwrap();
        assert_eq!(p.subject, "");
        // Missing closing boundary, bad base64, unknown charset.
        let raw = b"Subject: broken\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain; charset=x-unknown\r\n\r\nhello\r\n--x\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n!!!not base64\r\n";
        let p = parse(raw).unwrap();
        assert_eq!(p.subject, "broken");
        assert!(p.text.unwrap_or_default().contains("hello"));
        // Latin-1 header without encoded words and an ISO-8859-6 (Arabic) body.
        let raw = b"Subject: =?ISO-8859-6?B?x+Tl2eTl?=\r\nContent-Type: text/plain; charset=iso-8859-6\r\n\r\n\xc7\xe4\xe5\xd9\xe4\xe5\r\n";
        let p = parse(raw).unwrap();
        assert_eq!(p.subject, "المعلم");
        assert_eq!(p.text.unwrap().trim(), "المعلم");
        // Deeply nested multiparts.
        let mut raw = String::from("Subject: deep\r\n");
        for i in 0..60 {
            raw.push_str(&format!("Content-Type: multipart/mixed; boundary=b{i}\r\n\r\n--b{i}\r\n"));
        }
        raw.push_str("Content-Type: text/plain\r\n\r\ndeep text\r\n");
        assert!(parse(raw.as_bytes()).is_some());
    }

    /// Random damage to real-looking messages: parsing, the HTML pipeline and
    /// attachment reading must neither panic nor hang. Runs on a 1 MB stack,
    /// like the main thread on Windows.
    #[test]
    fn fuzzed_messages_do_not_panic_or_hang() {
        let h = std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(|| {
                let seeds: Vec<Vec<u8>> = vec![
                    MULTI.as_bytes().to_vec(),
                    b"Subject: =?windows-1256?B?x+Tj2uTj?=\r\nContent-Type: multipart/alternative; boundary=\"a\"\r\n\r\n--a\r\nContent-Type: text/html; charset=windows-1256\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<p dir=3Drtl><b>=C7=E1=E3=DA=E1=E3</b><img src=3D\"cid:i@x\"><a href=3D\"https://x.test\">www.bank.test</a></p>\r\n--a\r\nContent-Type: image/png\r\nContent-ID: <i@x>\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n--a--\r\n".to_vec(),
                    b"Content-Type: message/rfc822\r\n\r\nSubject: inner\r\nContent-Type: text/calendar\r\n\r\nBEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20261205T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n".to_vec(),
                ];
                let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
                let mut rnd = move || {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x
                };
                let specials: &[&[u8]] = &[b"\r\n", b"--", b"=?", b"?=", b"<", b">", b"\"", b";", b"boundary=", b"Content-Type: multipart/mixed; boundary=z\r\n\r\n--z\r\n", b"=\r\n", b"\x00", b"\xff\xfe", b"<div>", b"</style>", b"url(", b"cid:", b"\\"];
                let start = std::time::Instant::now();
                for round in 0..1500 {
                    let mut m = seeds[round % seeds.len()].clone();
                    for _ in 0..(1 + rnd() % 8) {
                        let pos = (rnd() as usize) % (m.len() + 1);
                        match rnd() % 4 {
                            0 => m.truncate(pos),
                            1 => {
                                let s = specials[(rnd() as usize) % specials.len()];
                                m.splice(pos..pos, s.iter().copied());
                            }
                            2 if pos < m.len() => m[pos] = rnd() as u8,
                            _ => {
                                let end = (pos + (rnd() as usize % 64)).min(m.len());
                                m.drain(pos..end);
                            }
                        }
                    }
                    if let Some(p) = parse(&m) {
                        if let Some(html) = &p.html {
                            let prepared = crate::html::prepare(html, &Default::default(), round % 2 == 0);
                            let _ = crate::html::blocks(&prepared.html);
                        }
                        for a in &p.attachments {
                            let _ = attachment_bytes(&m, a.part);
                            let _ = risky_extension(&a.name);
                            let _ = crate::util::safe_file_name(&a.name);
                        }
                        let _ = p.calendar.as_deref().map(crate::ics::parse_invite);
                    }
                    let _ = crate::pgp::find_signed(&m);
                    let _ = crate::pgp::find_encrypted(&m);
                }
                start.elapsed()
            })
            .unwrap();
        let took = h.join().expect("no panic or stack overflow");
        assert!(took < std::time::Duration::from_secs(60), "{took:?}");
    }

    #[test]
    fn hostile_structure_does_not_crash() {
        let h = std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(|| {
                // Thousands of nested multiparts and attached messages.
                for kind in ["multipart/mixed; boundary=b{i}", "message/rfc822"] {
                    let mut raw = String::from("Subject: deep\r\n");
                    for i in 0..5000 {
                        raw.push_str(&format!("Content-Type: {}\r\n\r\n", kind.replace("{i}", &i.to_string())));
                        if kind.starts_with("multipart") {
                            raw.push_str(&format!("--b{i}\r\n"));
                        }
                    }
                    raw.push_str("Content-Type: text/plain\r\n\r\ndeep text\r\n");
                    let _ = parse(raw.as_bytes());
                }
                // Many parts, a huge header and a long line.
                let mut raw = String::from("Subject: many\r\nContent-Type: multipart/mixed; boundary=m\r\n\r\n");
                for i in 0..20_000 {
                    raw.push_str(&format!("--m\r\nContent-Type: application/octet-stream; name=\"f{i}.exe.\"\r\n\r\nx\r\n"));
                }
                raw.push_str("--m--\r\n");
                let p = parse(raw.as_bytes()).unwrap();
                assert!(p.attachments.iter().take(5).all(|a| risky_extension(&a.name)));
                let raw = format!("Subject: {}\r\nTo: {}\r\n\r\n{}", "s".repeat(1 << 20), "a@b.test, ".repeat(50_000), "x".repeat(4 << 20));
                assert!(parse(raw.as_bytes()).is_some());
            })
            .unwrap();
        h.join().expect("no panic or stack overflow");
    }

    #[test]
    fn arabic_script_charsets() {
        // windows-1256 body and header (Arabic, with Kurdish letters ڕ ۆ ێ in UTF-8 for comparison).
        let raw = b"Subject: =?windows-1256?Q?=C7=E1=DA=D1=C8=ED=C9?=\r\nContent-Type: text/plain; charset=windows-1256\r\n\r\n\xc7\xe1\xda\xd1\xc8\xed\xc9\r\n";
        let p = parse(raw).unwrap();
        assert_eq!(p.subject, "العربية");
        assert_eq!(p.text.unwrap().trim(), "العربية");
        let raw = "Subject: =?UTF-8?B?2ZXbjNmF25XbjNmEINqV25bamNin2YbblQ==?=\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nبەخێربێیت ڕۆژباش\r\n";
        let p = parse(raw.as_bytes()).unwrap();
        assert!(p.subject.contains('ڕ') || p.subject.contains('ێ'), "{}", p.subject);
        assert!(p.text.unwrap().contains("ڕۆژباش"));
    }

    #[test]
    fn rfc2047_and_rfc2231_names() {
        let raw = "Subject: =?utf-8?q?caf=C3=A9?= =?utf-8?b?IOKYlQ==?=\r\nFrom: =?iso-8859-1?q?Andr=E9?= <andre@example.test>\r\n\r\nx";
        let p = parse(raw.as_bytes()).unwrap();
        assert_eq!(p.subject, "café ☕");
        assert_eq!(p.from.unwrap().name, "André");
    }

    #[test]
    fn auth_results_variants() {
        let a = parse_auth_results(&["mx.example.test; dkim=fail (bad sig) header.d=evil.test; spf=fail; dmarc=fail".into()]);
        assert_eq!(a.trust("example.test"), Trust::Failed);
        let a = parse_auth_results(&["mx.example.test; dkim=pass header.d=lists.other.test; spf=softfail".into()]);
        assert_eq!(a.spf, Verdict::Other);
        assert_eq!(a.trust("example.test"), Trust::Unverified);
        let a = parse_auth_results(&["mx.example.test; dkim=pass header.i=@example.test".into()]);
        assert_eq!(a.trust("mail.example.test"), Trust::Verified);
        assert_eq!(parse_auth_results(&[]).trust("x.test"), Trust::Unknown);
        let a = parse_auth_results(&["mx; dkim=pass header.d=example.test; dmarc=pass".into()]);
        assert_eq!(AuthResults::decode(&a.encode()), a);
    }

    #[test]
    fn calendar_and_pgp_markers() {
        let raw = "Subject: Invite\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nJoin us\r\n--b\r\nContent-Type: text/calendar; method=REQUEST; charset=utf-8\r\n\r\nBEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nEND:VCALENDAR\r\n--b--\r\n";
        let p = parse(raw.as_bytes()).unwrap();
        assert!(p.calendar.unwrap().contains("METHOD:REQUEST"));
        let raw = "Subject: secret\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=b\r\n\r\n--b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--b\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\nabc\r\n-----END PGP MESSAGE-----\r\n--b--\r\n";
        let p = parse(raw.as_bytes()).unwrap();
        assert!(p.encrypted);
        assert_eq!(p.snippet, "Encrypted message");
    }

    #[test]
    fn spam_and_risky_files() {
        let p = parse(b"X-Spam-Flag: YES\r\nSubject: win\r\n\r\nx").unwrap();
        assert!(p.spam_flag);
        assert!(risky_extension("setup.EXE"));
        assert!(risky_extension("invoice.pdf.js"));
        assert!(risky_extension("invoice.pdf.exe"));
        assert!(!risky_extension("invoice.pdf"));
        assert!(!risky_extension("photo.jpg"));
        // Windows drops trailing dots and spaces, so these are programs.
        assert!(risky_extension("invoice.exe."));
        assert!(risky_extension("invoice.exe . ."));
        assert!(risky_extension("script.JS "));
        // Right-to-left override: shows as "photoexe.jpg".
        assert!(risky_extension("photo\u{202E}gpj.exe"));
        assert!(risky_extension("report.pdf\u{202E}.exe"));
        assert!(risky_extension("setup.appref-ms"));
        assert!(double_extension("invoice.pdf.exe."));
        assert!(!double_extension("archive.tar.gz"));
    }

    #[test]
    fn snippets_skip_quotes() {
        assert_eq!(
            make_snippet("Thanks!\n\nOn Mon, Bob wrote:\n> old text\n> more\n-- \nsig"),
            "Thanks!"
        );
        assert_eq!(header_block(b"A: b\r\nC: d\r\n\r\nbody"), b"A: b\r\nC: d\r\n");
    }
}
