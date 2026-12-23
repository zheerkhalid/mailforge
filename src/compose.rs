//! Writing mail: drafts, replies and forwards, and building the message
//! bytes that are sent (with optional OpenPGP signing and encryption).

use crate::account::{format_mailbox, Account, Identity};
use crate::mime::{Mailbox, Parsed};
use mail_builder::headers::address::Address as BAddress;
use mail_builder::MessageBuilder;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Kind {
    #[default]
    New,
    Reply,
    ReplyAll,
    Forward,
    /// Sends the original message unchanged to someone else (Resent-* headers).
    Redirect,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftAttachment {
    pub name: String,
    pub mime: String,
    /// The file the bytes are kept in (in the drafts folder).
    pub path: std::path::PathBuf,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Draft {
    pub account_id: i64,
    pub identity: usize,
    pub to: String,
    pub cc: String,
    pub bcc: String,
    pub subject: String,
    /// The plain text (always kept, also in formatted mode).
    pub text: String,
    /// The formatted body, when the formatted editor is used.
    pub html: Option<String>,
    pub attachments: Vec<DraftAttachment>,
    pub in_reply_to: String,
    pub references: Vec<String>,
    pub kind: Kind,
    /// The local message this answers, forwards or redirects.
    pub source: i64,
    pub pgp_sign: bool,
    pub pgp_encrypt: bool,
    pub rtl: bool,
    /// Ask for a read receipt.
    #[serde(default)]
    pub receipt: bool,
}

pub fn strip_prefixes(subject: &str) -> &str {
    let mut s = subject.trim();
    loop {
        let lower = s.to_lowercase();
        let mut cut = None;
        for p in ["re:", "fw:", "fwd:", "aw:", "wg:", "sv:", "vs:", "tr:", "rif:", "رد:", "وەڵام:"] {
            if lower.starts_with(p) {
                cut = Some(s.char_indices().nth(p.chars().count()).map(|(i, _)| i).unwrap_or(s.len()));
                break;
            }
        }
        match cut {
            Some(i) => s = s[i..].trim_start(),
            None => return s,
        }
    }
}

/// Splits an address field: `Alice <a@example.test>, "Doe, John" <j@example.test>; bob@example.test`.
pub fn parse_addresses(field: &str) -> Result<Vec<Mailbox>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut angle = false;
    let mut parts = Vec::new();
    for c in field.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                cur.push(c);
            }
            '<' if !quoted => {
                angle = true;
                cur.push(c);
            }
            '>' if !quoted => {
                angle = false;
                cur.push(c);
            }
            ',' | ';' | '\n' if !quoted && !angle => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    parts.push(cur);
    for p in parts {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        let (name, email) = match (p.rfind('<'), p.rfind('>')) {
            (Some(a), Some(b)) if b > a => (p[..a].trim().trim_matches('"').replace("\\\"", "\"").trim().to_string(), p[a + 1..b].trim().to_string()),
            _ => (String::new(), p.trim_matches(['<', '>']).to_string()),
        };
        if !crate::util::looks_like_email(&email) {
            return Err(format!("\"{p}\" is not a valid email address."));
        }
        out.push(Mailbox { name, email });
    }
    Ok(out)
}

/// The text shown in an address field for a list of mailboxes.
pub fn join_addresses(list: &[Mailbox]) -> String {
    list.iter().map(|m| format_mailbox(&m.name, &m.email)).collect::<Vec<_>>().join(", ")
}

/// Words that suggest an attachment was meant to be added.
pub fn mentions_attachment(text: &str) -> bool {
    let own: String = text
        .lines()
        .take_while(|l| !l.trim_start().starts_with('>') && !l.starts_with("-- ") && !(l.contains("wrote:") && l.len() < 200) && !l.starts_with("---------- Forwarded"))
        .collect::<Vec<_>>()
        .join("\n")
        .to_lowercase();
    const WORDS: [&str; 16] = [
        "attached", "attachment", "i've attached", "i have attached", "enclosed", "see attached",
        "anbei", "im anhang", "ci-joint", "pièce jointe", "adjunto", "هاوپێچ", "پاشکۆ", "مرفق", "المرفق", "پیوست",
    ];
    WORDS.iter().any(|w| own.contains(w))
}

/// Attachments bigger than this in total trigger a warning before sending.
pub const LARGE_ATTACHMENTS: u64 = 20 * 1024 * 1024;

fn quote_text(text: &str) -> String {
    text.lines().map(|l| if l.starts_with('>') { format!(">{l}") } else { format!("> {l}") }).collect::<Vec<_>>().join("\n")
}

fn original_text(p: &Parsed) -> String {
    p.text.clone().unwrap_or_else(|| p.html.as_deref().map(crate::html::to_text).unwrap_or_default())
}

fn attribution(p: &Parsed, offset: i64) -> String {
    let who = p.from.as_ref().map(|f| f.full()).unwrap_or_else(|| "someone".into());
    format!("On {}, {who} wrote:", crate::util::long_date(p.date, offset))
}

/// Starts a reply. `my_addresses` are left out of Reply All recipients.
pub fn reply(account: &Account, original: &Parsed, source: i64, all: bool, offset: i64) -> Draft {
    let recipients = original.all_recipients();
    let identity = account.identity_for(&recipients);
    let me: Vec<String> = account.addresses();
    let reply_to = if !original.reply_to.is_empty() { original.reply_to.clone() } else { original.from.iter().cloned().collect() };
    let from_me = original.from.as_ref().is_some_and(|f| me.contains(&f.email.to_lowercase()));
    // Replying to one's own sent message goes to its recipients.
    let mut to: Vec<Mailbox> = if from_me { original.to.clone() } else { reply_to };
    let mut cc: Vec<Mailbox> = Vec::new();
    if all {
        for m in original.to.iter().chain(original.cc.iter()) {
            let e = m.email.to_lowercase();
            if me.contains(&e) || to.iter().any(|t| t.email.eq_ignore_ascii_case(&e)) || cc.iter().any(|t| t.email.eq_ignore_ascii_case(&e)) {
                continue;
            }
            cc.push(m.clone());
        }
    }
    to.retain(|m| !m.email.is_empty());
    let mut references = original.references.clone();
    if !original.message_id.is_empty() {
        references.push(original.message_id.clone());
    }
    // Keep the header short: the first and the last few.
    if references.len() > 12 {
        let first = references[0].clone();
        let tail: Vec<String> = references[references.len() - 10..].to_vec();
        references = std::iter::once(first).chain(tail).collect();
    }
    let body = format!("\n\n{}\n{}", attribution(original, offset), quote_text(&original_text(original)));
    let id = account.identities.get(identity).cloned().unwrap_or_default();
    Draft {
        account_id: account.id,
        identity,
        to: join_addresses(&to),
        cc: join_addresses(&cc),
        subject: format!("Re: {}", strip_prefixes(&original.subject)),
        text: with_signature(&body, &id),
        in_reply_to: original.message_id.clone(),
        references,
        kind: if all { Kind::ReplyAll } else { Kind::Reply },
        source,
        rtl: id.rtl || crate::util::starts_rtl(&original_text(original)),
        pgp_sign: id.pgp_sign,
        pgp_encrypt: id.pgp_encrypt || original.encrypted,
        ..Default::default()
    }
}

/// Starts a forward; the original's attachments are copied into `dir`.
pub fn forward(account: &Account, original: &Parsed, raw: &[u8], source: i64, dir: &std::path::Path, offset: i64) -> Draft {
    let mut attachments = Vec::new();
    for a in original.listed_attachments() {
        if let Some(bytes) = crate::mime::attachment_bytes(raw, a.part) {
            let path = dir.join(format!("{}-{}", crate::util::random_hex(6), crate::util::safe_file_name(&a.name)));
            if crate::sys::write_atomic(&path, &bytes).is_ok() {
                attachments.push(DraftAttachment { name: a.name.clone(), mime: a.mime.clone(), path, size: bytes.len() as u64 });
            }
        }
    }
    let mut head = String::from("\n\n---------- Forwarded message ----------\n");
    if let Some(f) = &original.from {
        head.push_str(&format!("From: {}\n", f.full()));
    }
    head.push_str(&format!("Date: {}\n", crate::util::long_date(original.date, offset)));
    head.push_str(&format!("Subject: {}\n", original.subject));
    if !original.to.is_empty() {
        head.push_str(&format!("To: {}\n", join_addresses(&original.to)));
    }
    if !original.cc.is_empty() {
        head.push_str(&format!("Cc: {}\n", join_addresses(&original.cc)));
    }
    head.push('\n');
    head.push_str(&original_text(original));
    let identity = account.identity_for(&original.all_recipients());
    let id = account.identities.get(identity).cloned().unwrap_or_default();
    Draft {
        account_id: account.id,
        identity,
        subject: format!("Fwd: {}", strip_prefixes(&original.subject)),
        text: with_signature(&head, &id),
        attachments,
        kind: Kind::Forward,
        source,
        rtl: id.rtl,
        pgp_sign: id.pgp_sign,
        ..Default::default()
    }
}

fn with_signature(body: &str, id: &Identity) -> String {
    if id.signature.trim().is_empty() {
        body.to_string()
    } else {
        // The signature goes above the quoted text.
        let (top, rest) = body.split_at(body.find("\n\n").map(|i| i + 1).unwrap_or(0));
        format!("{top}\n-- \n{}{rest}", id.signature.trim_end())
    }
}

/// A new, empty draft with the identity's signature.
pub fn new_draft(account: &Account, identity: usize) -> Draft {
    let id = account.identities.get(identity).cloned().unwrap_or_default();
    let text = if id.signature.trim().is_empty() { String::new() } else { format!("\n\n-- \n{}", id.signature.trim_end()) };
    Draft { account_id: account.id, identity, text, rtl: id.rtl, pgp_sign: id.pgp_sign, pgp_encrypt: id.pgp_encrypt, ..Default::default() }
}

/// A message ready to send.
#[derive(Clone, Debug)]
pub struct Built {
    pub raw: Vec<u8>,
    pub message_id: String,
    /// Envelope recipients (To, Cc, Bcc).
    pub recipients: Vec<String>,
    pub from: String,
}

/// OpenPGP material for building.
pub struct PgpParts<'a> {
    /// (armored secret key, passphrase) of the sender, to sign.
    pub signer: Option<(&'a str, &'a str)>,
    /// Armored public keys of every recipient plus the sender (to encrypt).
    pub recipients: Vec<&'a str>,
}

fn mailbox_list(list: &[Mailbox]) -> BAddress<'static> {
    let items: Vec<BAddress<'static>> = list
        .iter()
        .map(|m| BAddress::new_address(if m.name.is_empty() { None } else { Some(m.name.clone()) }, m.email.clone()))
        .collect();
    if items.len() == 1 {
        items.into_iter().next().unwrap_or_else(|| BAddress::new_list(Vec::new()))
    } else {
        BAddress::new_list(items)
    }
}

/// Builds the message bytes for a draft.
pub fn build(draft: &Draft, account: &Account, now: i64, pgp: Option<PgpParts>) -> Result<Built, String> {
    build_inner(draft, account, now, pgp, true)
}

/// Builds a draft for the server's Drafts folder: recipients may be missing,
/// and nothing is signed or encrypted yet.
pub fn build_draft(draft: &Draft, account: &Account, now: i64) -> Result<Built, String> {
    build_inner(draft, account, now, None, false)
}

fn build_inner(draft: &Draft, account: &Account, now: i64, pgp: Option<PgpParts>, sending: bool) -> Result<Built, String> {
    let id = account.identities.get(draft.identity).or(account.identities.first()).ok_or("The account has no sender address.")?;
    let to = parse_addresses(&draft.to)?;
    let cc = parse_addresses(&draft.cc)?;
    let mut bcc = parse_addresses(&draft.bcc)?;
    if sending && id.bcc_self && !bcc.iter().any(|b| b.email.eq_ignore_ascii_case(&id.email)) {
        bcc.push(Mailbox { name: id.name.clone(), email: id.email.clone() });
    }
    if sending && to.is_empty() && cc.is_empty() && bcc.is_empty() {
        return Err("Add at least one recipient.".into());
    }
    let domain = crate::util::domain_of(&id.email);
    let message_id = format!("{}.{}@{}", crate::util::random_hex(10), now, if domain.is_empty() { "mailforge.invalid" } else { &domain });
    let mut mb = MessageBuilder::new()
        .from(BAddress::new_address(if id.name.is_empty() { None } else { Some(id.name.clone()) }, id.email.clone()))
        .subject(draft.subject.clone())
        .message_id(message_id.clone())
        .date(now)
        .header("User-Agent", mail_builder::headers::raw::Raw::new(format!("MailForge/{}", env!("CARGO_PKG_VERSION"))));
    if !to.is_empty() {
        mb = mb.to(mailbox_list(&to));
    }
    if !cc.is_empty() {
        mb = mb.cc(mailbox_list(&cc));
    }
    if !sending && !bcc.is_empty() {
        // Only in the draft on the server, so it is not forgotten there.
        mb = mb.bcc(mailbox_list(&bcc));
    }
    if !id.reply_to.trim().is_empty() {
        let rt = parse_addresses(&id.reply_to)?;
        mb = mb.reply_to(mailbox_list(&rt));
    }
    if !draft.in_reply_to.is_empty() {
        mb = mb.in_reply_to(draft.in_reply_to.clone());
    }
    if !draft.references.is_empty() {
        mb = mb.references(mail_builder::headers::message_id::MessageId::new_list(draft.references.iter().cloned()));
    }
    if draft.receipt {
        mb = mb.header("Disposition-Notification-To", mail_builder::headers::raw::Raw::new(id.email.clone()));
    }
    let text = normalize_newlines(&draft.text);
    mb = mb.text_body(text);
    if let Some(h) = &draft.html {
        let dir = if draft.rtl { " dir=\"rtl\"" } else { "" };
        let (h, inline) = inline_images(h, &domain);
        let doc = format!("<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head><body{dir}>{h}</body></html>");
        mb = mb.html_body(doc);
        for (cid, mime, bytes) in inline {
            mb = mb.inline(mime, cid, bytes);
        }
    }
    for a in &draft.attachments {
        let bytes = std::fs::read(&a.path).map_err(|e| format!("Could not read the attachment \"{}\": {e}", a.name))?;
        mb = mb.attachment(a.mime.clone(), a.name.clone(), bytes);
    }
    let mut raw = mb.write_to_vec().map_err(|e| format!("Could not build the message: {e}"))?;
    if let Some(p) = pgp {
        raw = wrap_pgp(&raw, &p)?;
    }
    let recipients: Vec<String> = to.iter().chain(cc.iter()).chain(bcc.iter()).map(|m| m.email.clone()).collect();
    Ok(Built { raw, message_id, recipients, from: id.email.clone() })
}

/// Pasted images arrive as `data:` URLs; mail services strip those, so they
/// become inline parts referenced by `cid:`.
pub fn inline_images(html: &str, domain: &str) -> (String, Vec<(String, String, Vec<u8>)>) {
    use base64::Engine;
    let re = regex::Regex::new(r#"src\s*=\s*["']data:(image/(?:png|jpeg|gif|webp));base64,([A-Za-z0-9+/=\s]+)["']"#).expect("regex");
    let mut parts = Vec::new();
    let out = re.replace_all(html, |c: &regex::Captures| {
        let data: String = c[2].chars().filter(|ch| !ch.is_whitespace()).collect();
        match base64::engine::general_purpose::STANDARD.decode(data) {
            Ok(bytes) => {
                let cid = format!("img{}.{}@{}", parts.len() + 1, crate::util::random_hex(6), if domain.is_empty() { "mailforge.invalid" } else { domain });
                parts.push((cid.clone(), c[1].to_string(), bytes));
                format!("src=\"cid:{cid}\"")
            }
            Err(_) => String::from("src=\"\""),
        }
    });
    (out.to_string(), parts)
}

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n")
}

/// Splits a message into (non-MIME header lines, MIME header lines, body).
fn split_entity(raw: &[u8]) -> (Vec<String>, Vec<String>, Vec<u8>) {
    let head = crate::mime::header_block(raw);
    let mut body_start = head.len();
    while body_start < raw.len() && (raw[body_start] == b'\r' || raw[body_start] == b'\n') {
        body_start += 1;
        if raw.get(body_start - 1) == Some(&b'\n') {
            break;
        }
    }
    let text = String::from_utf8_lossy(head).to_string();
    let mut fields: Vec<String> = Vec::new();
    for line in text.split("\r\n").flat_map(|l| l.split('\n')) {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = fields.last_mut() {
                last.push_str("\r\n");
                last.push_str(line);
            }
        } else {
            fields.push(line.to_string());
        }
    }
    let (mime, other): (Vec<String>, Vec<String>) = fields.into_iter().partition(|f| {
        let lower = f.to_ascii_lowercase();
        lower.starts_with("content-") || lower.starts_with("mime-version:")
    });
    (other, mime.into_iter().filter(|f| !f.to_ascii_lowercase().starts_with("mime-version:")).collect(), raw[body_start..].to_vec())
}

/// Turns a built message into PGP/MIME (RFC 3156): signed, encrypted, or
/// signed and encrypted.
pub fn wrap_pgp(raw: &[u8], p: &PgpParts) -> Result<Vec<u8>, String> {
    let (outer, mime, body) = split_entity(raw);
    let mut inner = Vec::new();
    for h in &mime {
        inner.extend_from_slice(h.as_bytes());
        inner.extend_from_slice(b"\r\n");
    }
    inner.extend_from_slice(b"\r\n");
    inner.extend_from_slice(&body);
    let inner = crate::pgp::canonicalize_crlf(&inner);
    let boundary = format!("mf-{}", crate::util::random_hex(12));
    let (ct, new_body) = if !p.recipients.is_empty() {
        let armored = crate::pgp::encrypt(&inner, &p.recipients, p.signer)?;
        crate::pgp::pgp_mime_encrypted(&armored, &boundary)
    } else if let Some((secret, pass)) = p.signer {
        let sig = crate::pgp::sign_detached(&inner, secret, pass)?;
        crate::pgp::pgp_mime_signed(&inner, &sig, &boundary)
    } else {
        return Ok(raw.to_vec());
    };
    let mut out = Vec::new();
    for h in &outer {
        out.extend_from_slice(h.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"MIME-Version: 1.0\r\n");
    out.extend_from_slice(format!("Content-Type: {ct}\r\n\r\n").as_bytes());
    out.extend_from_slice(&new_body);
    Ok(out)
}

/// Mailboxes for a header line: names in other scripts as encoded words.
fn header_mailboxes(list: &[Mailbox]) -> String {
    use base64::Engine;
    let one = |m: &Mailbox| {
        if m.name.is_ascii() {
            return format_mailbox(&m.name, &m.email);
        }
        // An encoded word is at most 75 characters long.
        let mut words = Vec::new();
        let mut cur = String::new();
        for c in m.name.chars() {
            if cur.len() + c.len_utf8() > 42 {
                words.push(std::mem::take(&mut cur));
            }
            cur.push(c);
        }
        words.push(cur);
        let words: Vec<String> = words.iter().map(|w| format!("=?utf-8?B?{}?=", base64::engine::general_purpose::STANDARD.encode(w))).collect();
        format!("{} <{}>", words.join("\r\n "), m.email)
    };
    list.iter().map(one).collect::<Vec<_>>().join(",\r\n ")
}

/// Redirect: the original message, unchanged, with Resent-* headers on top.
pub fn redirect(raw: &[u8], from: &Identity, to: &[Mailbox], now: i64) -> Built {
    let domain = crate::util::domain_of(&from.email);
    let mid = format!("{}.{}@{}", crate::util::random_hex(10), now, domain);
    let mut out = format!(
        "Resent-From: {}\r\nResent-To: {}\r\nResent-Date: {}\r\nResent-Message-ID: <{mid}>\r\n",
        header_mailboxes(&[Mailbox { name: from.name.clone(), email: from.email.clone() }]),
        header_mailboxes(to),
        crate::util::rfc2822(now, 0),
    )
    .into_bytes();
    out.extend_from_slice(raw);
    Built { raw: out, message_id: mid, recipients: to.iter().map(|m| m.email.clone()).collect(), from: from.email.clone() }
}

/// A reply to a meeting invitation (iMIP): text plus a text/calendar REPLY part.
pub fn invite_reply(account: &Account, identity: usize, organizer: &str, subject: &str, ics: &str, note: &str, now: i64) -> Result<Built, String> {
    let id = account.identities.get(identity).or(account.identities.first()).ok_or("The account has no sender address.")?;
    let domain = crate::util::domain_of(&id.email);
    let message_id = format!("{}.{}@{}", crate::util::random_hex(10), now, domain);
    let cal = mail_builder::mime::MimePart::new(
        mail_builder::headers::content_type::ContentType::new("text/calendar").attribute("method", "REPLY").attribute("charset", "utf-8"),
        mail_builder::mime::BodyPart::Text(ics.to_string().into()),
    );
    let text = mail_builder::mime::MimePart::new(
        mail_builder::headers::content_type::ContentType::new("text/plain").attribute("charset", "utf-8"),
        mail_builder::mime::BodyPart::Text(note.to_string().into()),
    );
    let body = mail_builder::mime::MimePart::new(
        mail_builder::headers::content_type::ContentType::new("multipart/alternative"),
        mail_builder::mime::BodyPart::Multipart(vec![text, cal]),
    );
    let raw = MessageBuilder::new()
        .from(BAddress::new_address(if id.name.is_empty() { None } else { Some(id.name.clone()) }, id.email.clone()))
        .to(BAddress::new_address(None::<String>, organizer.to_string()))
        .subject(subject.to_string())
        .message_id(message_id.clone())
        .date(now)
        .body(body)
        .write_to_vec()
        .map_err(|e| format!("Could not build the reply: {e}"))?;
    Ok(Built { raw, message_id, recipients: vec![organizer.to_string()], from: id.email.clone() })
}

/// Guesses a MIME type from a file name.
pub fn mime_for(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "txt" => "text/plain",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "zip" => "application/zip",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "ppt" => "application/vnd.ms-powerpoint",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "ics" => "text/calendar",
        "vcf" => "text/vcard",
        "eml" => "message/rfc822",
        "mp3" => "audio/mpeg",
        "mp4" => "video/mp4",
        "asc" => "application/pgp-keys",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{Account, Identity};

    fn acct() -> Account {
        Account {
            id: 1,
            name: "Work".into(),
            identities: vec![
                Identity { name: "Alice Example".into(), email: "alice@example.test".into(), signature: "Alice\nExample Ltd".into(), ..Default::default() },
                Identity { name: "Alice (support)".into(), email: "support@example.test".into(), ..Default::default() },
            ],
            ..Default::default()
        }
    }

    fn original() -> Parsed {
        crate::mime::parse(b"From: Bob <bob@example.test>\r\nTo: Alice <alice@example.test>, Carol <carol@example.test>\r\nCc: support@example.test, dave@example.test\r\nSubject: Re: RE: Plan\r\nMessage-ID: <m2@example.test>\r\nReferences: <m1@example.test>\r\nDate: Sat, 05 Dec 2026 10:00:00 +0000\r\n\r\nLooks good.\r\n> earlier\r\n").unwrap()
    }

    #[test]
    fn addresses() {
        let v = parse_addresses("Alice <a@example.test>, \"Doe, John\" <j@example.test>; bob@example.test\n").unwrap();
        assert_eq!(v.len(), 3);
        assert_eq!(v[1].name, "Doe, John");
        assert_eq!(v[2].email, "bob@example.test");
        assert!(parse_addresses("not-an-address").is_err());
        assert!(parse_addresses("  ").unwrap().is_empty());
        assert_eq!(join_addresses(&v[..2]), "Alice <a@example.test>, \"Doe, John\" <j@example.test>");
        assert_eq!(parse_addresses("ژیار <z@example.test>").unwrap()[0].name, "ژیار");
    }

    #[test]
    fn replies() {
        let r = reply(&acct(), &original(), 7, false, 0);
        assert_eq!(r.to, "Bob <bob@example.test>");
        assert_eq!(r.cc, "");
        assert_eq!(r.subject, "Re: Plan");
        assert_eq!(r.references, vec!["m1@example.test", "m2@example.test"]);
        assert_eq!(r.in_reply_to, "m2@example.test");
        assert!(r.text.contains("> Looks good.\n>> earlier"), "{}", r.text);
        assert!(r.text.find("-- \nAlice").unwrap() < r.text.find("> Looks good").unwrap(), "signature above the quote");
        let all = reply(&acct(), &original(), 7, true, 0);
        assert_eq!(all.cc, "Carol <carol@example.test>, dave@example.test", "my own addresses are left out");
        assert_eq!(all.identity, 0);
        assert_eq!(strip_prefixes("Fwd: Re: AW: hello"), "hello");
    }

    #[test]
    fn builds_and_round_trips() {
        let mut d = new_draft(&acct(), 0);
        d.to = "Bob <bob@example.test>".into();
        d.bcc = "secret@example.test".into();
        d.subject = "ڕاپۆرت – report".into();
        d.text = "سڵاو Bob\nsee the file\n".into();
        d.html = Some("<p>سڵاو <b>Bob</b></p>".into());
        let file = std::env::temp_dir().join(format!("mf-att-{}.txt", crate::util::random_hex(4)));
        std::fs::write(&file, b"attachment body").unwrap();
        d.attachments.push(DraftAttachment { name: "notes.txt".into(), mime: "text/plain".into(), path: file.clone(), size: 15 });
        let b = build(&d, &acct(), crate::util::timestamp(2026, 12, 5, 12, 0, 0), None).unwrap();
        assert_eq!(b.recipients, vec!["bob@example.test", "secret@example.test"]);
        let text = String::from_utf8_lossy(&b.raw).to_string();
        assert!(!text.contains("secret@example.test"), "Bcc never appears in the message");
        let p = crate::mime::parse(&b.raw).unwrap();
        assert_eq!(p.subject, "ڕاپۆرت – report");
        assert_eq!(p.from.unwrap().email, "alice@example.test");
        assert!(p.text.unwrap().contains("سڵاو Bob"));
        assert!(p.html.unwrap().contains("<b>Bob</b>"));
        assert_eq!(p.attachments.len(), 1);
        assert_eq!(p.message_id, b.message_id);
        let _ = std::fs::remove_file(file);
        d.to.clear();
        d.bcc.clear();
        assert!(build(&d, &acct(), 0, None).is_err());
    }

    #[test]
    fn forgotten_attachment_detection() {
        assert!(mentions_attachment("Hi, I've attached the report."));
        assert!(mentions_attachment("فایلەکە هاوپێچ کراوە"));
        assert!(mentions_attachment("الملف المرفق"));
        assert!(!mentions_attachment("Thanks!\n\nOn Mon, Bob wrote:\n> see attached"));
        assert!(!mentions_attachment("No files here."));
    }

    #[test]
    fn pasted_images_become_inline_parts() {
        let (html, parts) = inline_images("<p>x<img src=\"data:image/png;base64,iVBORw0KGgo=\"></p>", "example.test");
        assert_eq!(parts.len(), 1);
        assert!(html.contains("src=\"cid:img1."), "{html}");
        let mut d = new_draft(&acct(), 0);
        d.to = "bob@example.test".into();
        d.html = Some("<p>see <img src=\"data:image/png;base64,iVBORw0KGgo=\"></p>".into());
        let b = build(&d, &acct(), 0, None).unwrap();
        let text = String::from_utf8_lossy(&b.raw);
        assert!(!text.contains("data:image"));
        assert!(text.contains("Content-ID: <img1."), "{text}");
    }

    #[test]
    fn redirect_keeps_the_original() {
        let raw = b"From: bob@example.test\r\nSubject: x\r\n\r\nbody\r\n";
        let id = &acct().identities[0];
        let b = redirect(raw, id, &[Mailbox { name: String::new(), email: "carol@example.test".into() }], 0);
        assert!(b.raw.ends_with(raw));
        assert!(String::from_utf8_lossy(&b.raw).starts_with("Resent-From: Alice Example <alice@example.test>\r\nResent-To: carol@example.test"));
        assert_eq!(b.recipients, vec!["carol@example.test"]);
    }

    #[test]
    fn pgp_sign_and_encrypt_round_trip() {
        let alice = crate::pgp::generate("Alice Example", "alice@example.test", None).unwrap();
        let bob = crate::pgp::generate("Bob", "bob@example.test", None).unwrap();
        let mut d = new_draft(&acct(), 0);
        d.to = "bob@example.test".into();
        d.subject = "secret".into();
        d.text = "the plan\n".into();
        let secret = alice.armored_secret.clone().unwrap();
        // Signed only.
        let signed = build(&d, &acct(), 0, Some(PgpParts { signer: Some((&secret, "")), recipients: vec![] })).unwrap();
        let (entity, sig) = crate::pgp::find_signed(&signed.raw).expect("multipart/signed");
        assert!(crate::pgp::verify_detached(&entity, &sig, &[&alice.armored_public]).valid);
        let p = crate::mime::parse(&signed.raw).unwrap();
        assert!(p.signed);
        assert_eq!(p.subject, "secret");
        // Signed and encrypted.
        let enc = build(&d, &acct(), 0, Some(PgpParts { signer: Some((&secret, "")), recipients: vec![&bob.armored_public, &alice.armored_public] })).unwrap();
        assert!(!String::from_utf8_lossy(&enc.raw).contains("the plan"));
        let armored = crate::pgp::find_encrypted(&enc.raw).unwrap();
        let bob_secret = bob.armored_secret.clone().unwrap();
        let dec = crate::pgp::decrypt(&armored, &[(&bob_secret, "")], &[&alice.armored_public]).unwrap();
        let inner = crate::mime::parse(&dec.data).unwrap();
        assert!(inner.text.unwrap().contains("the plan"));
        assert!(dec.signature.unwrap().valid);
    }

    #[test]
    fn redirect_encodes_names_in_other_scripts() {
        let id = Identity { name: "ژیار ئەحمەد کوردستان".into(), email: "z@example.test".into(), ..Default::default() };
        let b = redirect(b"From: x@example.test\r\n\r\nx\r\n", &id, &[Mailbox { name: "Sara".into(), email: "sara@example.test".into() }], 0);
        let end = b.raw.windows(5).position(|w| w == b"From:" ).unwrap();
        assert!(b.raw[..end].is_ascii() || b.raw.is_ascii());
        let text = String::from_utf8_lossy(&b.raw).to_string();
        assert!(text.starts_with("Resent-From: =?utf-8?B?"), "{text}");
        assert!(text.lines().all(|l| l.len() <= 100), "{text}");
    }

    #[test]
    fn hidden_recipients_stay_in_the_draft_only() {
        let a = acct();
        let mut d = new_draft(&a, 0);
        d.to = "bob@example.test".into();
        d.bcc = "secret@example.test".into();
        let sent = build(&d, &a, 0, None).unwrap();
        assert!(!String::from_utf8_lossy(&sent.raw).contains("secret@example.test"));
        assert!(sent.recipients.contains(&"secret@example.test".to_string()));
    }
}
