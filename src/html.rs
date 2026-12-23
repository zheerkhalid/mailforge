//! HTML mail is treated as hostile. Everything shown passes through an
//! allow-list sanitiser (ammonia) first:
//!
//! - scripts, forms, frames, objects and event handlers are removed;
//! - remote images are taken out unless the sender is allowed, and tracking
//!   pixels (tiny images, known tracker hosts) are always taken out;
//! - CSS `url(...)` and `@import` that would reach the network are removed;
//! - tracking parameters (utm_*, fbclid…) are stripped from links;
//! - links whose text shows a different site than they really go to are
//!   reported, for the phishing warning.
//!
//! The same module turns sanitised HTML into plain text and into simple
//! blocks for the built-in renderer, which is used when WebView2 is missing.

use html5ever::tendril::TendrilSink;
use markup5ever_rcdom::{Handle, NodeData, RcDom};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

/// The private origin message bodies are served from inside the viewer.
/// Inline (cid:) images live under `<origin>cid/<n>`.
pub const ORIGIN: &str = "https://message.mailforge.invalid/";

/// Hosts that exist to track opens and clicks.
const TRACKER_HOSTS: [&str; 34] = [
    "list-manage.com",
    "mailchimp.com",
    "mcusercontent.com",
    "sendgrid.net",
    "sendgrid.com",
    "mandrillapp.com",
    "mailgun.org",
    "mailgun.net",
    "sparkpostmail.com",
    "exacttarget.com",
    "hubspot.com",
    "hubspotlinks.com",
    "hs-analytics.net",
    "mixpanel.com",
    "google-analytics.com",
    "doubleclick.net",
    "pardot.com",
    "mktoresp.com",
    "marketo.com",
    "rs6.net",
    "constantcontact.com",
    "klaviyo.com",
    "trk.klclick.com",
    "customer.io",
    "intercom-mail.com",
    "mailtrack.io",
    "getnotify.com",
    "bananatag.com",
    "yesware.com",
    "streak.com",
    "mixmax.com",
    "superhuman.com",
    "emltrk.com",
    "awstrack.me",
];

/// Query parameters that only exist for tracking.
const TRACKING_PARAMS: [&str; 18] = [
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "dclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
    "oly_enc_id",
    "oly_anon_id",
    "vero_id",
];

pub fn is_tracker_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    TRACKER_HOSTS
        .iter()
        .any(|t| h == *t || h.ends_with(&format!(".{t}")))
        || h.starts_with("track.")
        || h.starts_with("tracking.")
        || h.starts_with("open.")
        || h.starts_with("pixel.")
}

/// Removes tracking parameters from a link. Other links are returned unchanged.
pub fn clean_link(href: &str) -> String {
    let Ok(mut u) = url::Url::parse(href) else { return href.to_string() };
    if !matches!(u.scheme(), "http" | "https") || u.query().is_none() {
        return href.to_string();
    }
    let kept: Vec<(String, String)> = u
        .query_pairs()
        .filter(|(k, _)| !TRACKING_PARAMS.contains(&k.to_ascii_lowercase().as_str()))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let before = u.query_pairs().count();
    if kept.len() == before {
        return href.to_string();
    }
    if kept.is_empty() {
        u.set_query(None);
    } else {
        u.query_pairs_mut().clear().extend_pairs(kept.iter());
    }
    u.to_string()
}

/// The registrable-looking domain of a URL ("www.bank.example.test" -> "example.test").
pub fn site_of(url_or_host: &str) -> Option<String> {
    let host = match url::Url::parse(url_or_host) {
        Ok(u) => u.host_str()?.to_ascii_lowercase(),
        Err(_) => {
            let s = url_or_host.trim().trim_start_matches("www.");
            let h = s.split(['/', '?', '#', ' ']).next()?.to_ascii_lowercase();
            if !h.contains('.') || h.contains('@') {
                return None;
            }
            h
        }
    };
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if labels.len() < 2 {
        return Some(host);
    }
    let n = labels.len();
    let two = format!("{}.{}", labels[n - 2], labels[n - 1]);
    // co.uk, com.au and similar second-level registries.
    if n >= 3 && labels[n - 2].len() <= 3 && labels[n - 1].len() == 2 {
        return Some(format!("{}.{}", labels[n - 3], two));
    }
    Some(two)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    pub href: String,
    pub text: String,
    /// The text shows one site, the link goes to another.
    pub mismatch: bool,
}

/// Whether text such as `bank.example` ends the way a site name does, and is
/// not a file name (`report.pdf`), a version (`v2.0.1`) or a product
/// (`Node.js`). With a path after it, it is always taken for an address.
fn ends_like_a_site(t: &str) -> bool {
    const FILES: &[&str] = &[
        "7z", "avi", "bat", "bmp", "cfg", "cmd", "conf", "cpp", "css", "csv", "dll", "doc", "docm", "docx", "eml", "exe", "gif", "htm", "html", "ico", "ics", "ini", "iso",
        "jar", "java", "jpeg", "jpg", "js", "json", "jsx", "log", "mkv", "mp3", "mp4", "msi", "odp", "ods", "odt", "pdf", "php", "png", "pps", "ppsx", "ppt", "pptx", "psd",
        "ps1", "rar", "rtf", "sql", "svg", "tar", "tif", "tiff", "tsx", "ttf", "txt", "vcf", "wav", "webp", "xls", "xlsm", "xlsx", "xml", "yaml", "yml",
    ];
    let host = t.split(['/', '?', '#', ':']).next().unwrap_or(t);
    let last = host.trim_end_matches(['.', ',', ')', ';']).rsplit('.').next().unwrap_or("").to_lowercase();
    let letters = last.chars().count() >= 2 && (last.starts_with("xn--") || last.chars().all(char::is_alphabetic));
    letters && (host.len() < t.len() || !FILES.contains(&last.as_str()))
}

/// Whether a link's visible text claims a different site than its target.
pub fn link_mismatch(text: &str, href: &str) -> bool {
    let t = text.trim();
    let looks_like_url = t.starts_with("http://")
        || t.starts_with("https://")
        || t.starts_with("www.")
        || (t.contains('.') && !t.contains(' ') && t.len() < 100 && !t.contains('@') && ends_like_a_site(t));
    if !looks_like_url {
        return false;
    }
    match (site_of(t), site_of(href)) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    }
}

#[derive(Clone, Debug, Default)]
pub struct Prepared {
    /// Sanitised HTML, ready to show.
    pub html: String,
    /// Remote images left out because the sender is not allowed.
    pub remote_blocked: usize,
    /// Tracking pixels and tracker-hosted images removed.
    pub trackers: Vec<String>,
    /// Links that had tracking parameters removed.
    pub links_cleaned: usize,
    pub links: Vec<LinkInfo>,
}

impl Prepared {
    pub fn suspicious_links(&self) -> Vec<&LinkInfo> {
        self.links.iter().filter(|l| l.mismatch).collect()
    }

    /// The suspicious link a click in the viewer went to, if any. The viewer
    /// reports URLs in normal form ("https://evil.test" becomes
    /// "https://evil.test/", international names become punycode), so the
    /// comparison is made on parsed URLs, not on the text in the mail.
    pub fn mismatch_for(&self, clicked: &str) -> Option<&LinkInfo> {
        self.links.iter().filter(|l| l.mismatch).find(|l| same_url(&l.href, clicked))
    }
}

/// Whether two links lead to the same place once written in normal form.
pub fn same_url(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    if a == b {
        return true;
    }
    match (url::Url::parse(a), url::Url::parse(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

fn tiny(v: Option<&str>) -> bool {
    v.map(|s| s.trim().trim_end_matches("px").trim())
        .and_then(|s| s.parse::<f32>().ok())
        .is_some_and(|n| n <= 2.0)
}

/// Whether an inline style hides an image or shrinks it to nothing. Looks at
/// whole properties: `border-width:0`, `line-height:0` or `max-width:100%`
/// say nothing about the size.
fn style_has_tiny(style: &str) -> bool {
    style.to_ascii_lowercase().split(';').any(|d| {
        let Some((name, value)) = d.split_once(':') else { return false };
        let value = value.trim().trim_end_matches("!important").trim();
        match name.trim() {
            "width" | "height" | "max-width" | "max-height" => tiny(Some(value)),
            "display" => value == "none",
            "visibility" => value == "hidden",
            _ => false,
        }
    })
}

/// Reads CSS the way a browser tokenises it, as far as the scrubber cares:
/// comments become a space (they separate tokens), and escapes of letters,
/// digits, `-` and `_` are resolved, so `\75 rl(` and `u\72l(` are seen as
/// `url(`. Other escapes are kept as written, so no `<`, quote or backslash
/// appears that was not in the input.
fn normalise_css(css: &str) -> String {
    let chars: Vec<char> = css.chars().collect();
    let mut out = String::with_capacity(css.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            let mut j = i + 2;
            while j < chars.len() && !(chars[j] == '*' && chars.get(j + 1) == Some(&'/')) {
                j += 1;
            }
            out.push(' ');
            i = (j + 2).min(chars.len());
            continue;
        }
        if c == '\\' {
            let mut j = i + 1;
            let mut hex = String::new();
            while j < chars.len() && hex.len() < 6 && chars[j].is_ascii_hexdigit() {
                hex.push(chars[j]);
                j += 1;
            }
            let decoded = if hex.is_empty() {
                chars.get(i + 1).copied().map(|d| (d, i + 2))
            } else {
                // One whitespace after a hex escape belongs to the escape.
                if j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32).map(|d| (d, j))
            };
            if let Some((d, next)) = decoded {
                if d.is_ascii_alphanumeric() || d == '-' || d == '_' {
                    out.push(d);
                    i = next;
                    continue;
                }
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Empties quoted strings that hold a web address. `image-set("https://…")`
/// and similar functions load strings as images without `url(`.
fn scrub_css_strings(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find(['"', '\'']) {
        let q = rest[start..].chars().next().unwrap_or('"');
        out.push_str(&rest[..=start]);
        let body_from = start + 1;
        let mut end = None;
        let mut escaped = false;
        for (k, ch) in rest[body_from..].char_indices() {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                end = Some(body_from + k);
                break;
            }
        }
        let Some(end) = end else {
            out.push_str(&rest[body_from..]);
            return out;
        };
        let body = &rest[body_from..end];
        let l = body.trim().to_ascii_lowercase();
        if !(l.contains("://") || l.starts_with("//") || l.starts_with("http:") || l.starts_with("https:") || l.starts_with("ftp:")) {
            out.push_str(body);
        }
        out.push(q);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Removes `url(...)` (except data:), `@import` and web addresses in strings
/// from CSS. Escapes and comments are resolved first, as a browser would.
pub fn scrub_css(css: &str) -> String {
    let css = scrub_css_strings(&normalise_css(css));
    let css = css.as_str();
    let lower = css.to_ascii_lowercase();
    let mut out = String::with_capacity(css.len());
    let mut i = 0;
    while i < css.len() {
        if lower[i..].starts_with("url(") {
            let end = lower[i..].find(')').map(|e| i + e + 1).unwrap_or(css.len());
            let inner = lower[i + 4..end.saturating_sub(1).max(i + 4)].trim().trim_matches(|c| c == '"' || c == '\'');
            if inner.starts_with("data:") {
                out.push_str(&css[i..end]);
            } else {
                out.push_str("none");
            }
            i = end;
        } else if lower[i..].starts_with("@import") {
            let end = lower[i..].find(';').map(|e| i + e + 1).unwrap_or(css.len());
            i = end;
        } else if lower[i..].starts_with("expression(") || lower[i..].starts_with("behavior:") || lower[i..].starts_with("-moz-binding") {
            out.push('x');
            i += 1;
            // Skip to the end of the declaration.
            while i < css.len() && !matches!(css.as_bytes()[i], b';' | b'}') {
                i += 1;
            }
        } else {
            let ch = css[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Sanitises an HTML body for display.
///
/// `cid_paths` maps Content-IDs to the path the viewer serves them under
/// (for example `cid/0`). Remote images stay only when `allow_remote`.
pub fn prepare(html: &str, cid_paths: &HashMap<String, String>, allow_remote: bool) -> Prepared {
    let html = if html.len() > 8 * 1024 * 1024 {
        &html[..html.floor_char_boundary(8 * 1024 * 1024)]
    } else {
        html
    };
    let state = Arc::new(Mutex::new(Prepared::default()));
    let tags: HashSet<&str> = [
        "a", "abbr", "address", "b", "bdi", "bdo", "big", "blockquote", "br", "caption", "center",
        "cite", "code", "col", "colgroup", "dd", "del", "dfn", "div", "dl", "dt", "em", "font",
        "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "img", "ins", "kbd", "li", "mark", "ol",
        "p", "pre", "q", "s", "samp", "small", "span", "strike", "strong", "style", "sub", "sup",
        "table", "tbody", "td", "tfoot", "th", "thead", "tr", "tt", "u", "ul", "var", "wbr",
        "section", "article", "header", "footer", "main", "nav", "figure", "figcaption",
        "picture", "time",
    ]
    .into_iter()
    .collect();
    let generic: HashSet<&str> = [
        "style", "dir", "lang", "title", "align", "valign", "width", "height", "bgcolor",
        "color", "border", "cellpadding", "cellspacing", "colspan", "rowspan", "face", "size",
        "class", "id",
    ]
    .into_iter()
    .collect();
    let mut tag_attrs: HashMap<&str, HashSet<&str>> = HashMap::new();
    tag_attrs.insert("a", ["href", "name", "target"].into_iter().collect());
    tag_attrs.insert("img", ["src", "alt"].into_iter().collect());
    tag_attrs.insert("ol", ["start", "type"].into_iter().collect());
    tag_attrs.insert("td", ["nowrap"].into_iter().collect());

    let st = state.clone();
    let cids = cid_paths.clone();
    let mut b = ammonia::Builder::default();
    b.tags(tags)
        .rm_clean_content_tags(&["style"])
        .clean_content_tags(["script", "title", "head", "noscript", "template", "object", "iframe", "frame", "frameset", "applet", "embed", "form", "svg", "math", "textarea", "select", "button"].into_iter().collect())
        .generic_attributes(generic)
        .tag_attributes(tag_attrs)
        .url_schemes(["http", "https", "mailto", "cid", "data", "tel"].into_iter().collect())
        .link_rel(Some("noopener noreferrer"))
        .strip_comments(true)
        .url_relative(ammonia::UrlRelative::Deny)
        .set_tag_attribute_value("a", "target", "_blank")
        .attribute_filter(move |element, attribute, value| {
            let mut guard = st.lock().unwrap_or_else(|p| p.into_inner());
            let s = &mut *guard;
            match (element, attribute) {
                (_, "style") => Some(scrub_css(value).into()),
                ("img", "src") => {
                    let v = value.trim();
                    let lower = v.to_ascii_lowercase();
                    if let Some(cid) = lower.strip_prefix("cid:") {
                        let key = v[4..].trim_matches(|c| c == '<' || c == '>').to_string();
                        return cids
                            .get(&key)
                            .or_else(|| cids.get(cid))
                            .map(|p| p.clone().into());
                    }
                    if lower.starts_with("data:image/") {
                        return Some(v.to_string().into());
                    }
                    if lower.starts_with("http://") || lower.starts_with("https://") {
                        let host = url::Url::parse(v).ok().and_then(|u| u.host_str().map(|h| h.to_string())).unwrap_or_default();
                        if is_tracker_host(&host) {
                            s.trackers.push(host);
                            return None;
                        }
                        if allow_remote {
                            return Some(v.to_string().into());
                        }
                        s.remote_blocked += 1;
                        return None;
                    }
                    None
                }
                ("a", "href") => {
                    let cleaned = clean_link(value.trim());
                    if cleaned != value.trim() {
                        s.links_cleaned += 1;
                    }
                    Some(cleaned.into())
                }
                _ => Some(value.into()),
            }
        });
    let html = limit_nesting(html, MAX_NESTING);
    let mut cleaned = b.clean(&html).to_string();
    // A second pass on the result: drop 1x1 / hidden images that came
    // through (when remote images are allowed) and collect links.
    let dom = parse_dom(&cleaned);
    let mut pixels = Vec::new();
    collect(&dom.document, &mut |node| {
        if let NodeData::Element { name, attrs, .. } = &node.data {
            let attrs = attrs.borrow();
            let get = |n: &str| attrs.iter().find(|a| &*a.name.local == n).map(|a| a.value.to_string());
            if &*name.local == "img" {
                if let Some(src) = get("src") {
                    if src.starts_with("http") && (tiny(get("width").as_deref()) && tiny(get("height").as_deref()) || get("style").is_some_and(|s| style_has_tiny(&s))) {
                        pixels.push(src);
                    }
                }
            } else if &*name.local == "a" {
                if let Some(href) = get("href") {
                    let text = crate::util::squash_ws(&node_text(node));
                    let mismatch = link_mismatch(&text, &href);
                    state.lock().unwrap_or_else(|p| p.into_inner()).links.push(LinkInfo { href, text, mismatch });
                }
            }
        }
    });
    if !pixels.is_empty() {
        let pixel_set: HashSet<String> = pixels.iter().cloned().collect();
        let st2 = state.clone();
        cleaned = ammonia::Builder::empty()
            .tags(collect_tag_names(&cleaned))
            .add_generic_attributes(["style", "dir", "lang", "title", "align", "valign", "width", "height", "bgcolor", "color", "border", "cellpadding", "cellspacing", "colspan", "rowspan", "face", "size", "class", "id", "href", "src", "alt", "name", "target", "start", "type", "nowrap", "rel"])
            .rm_clean_content_tags(&["style"])
            .link_rel(None)
            .url_schemes(["http", "https", "mailto", "cid", "data", "tel"].into_iter().collect())
            .url_relative(ammonia::UrlRelative::PassThrough)
            .attribute_filter(move |el, attr, value| {
                if el == "img" && attr == "src" && pixel_set.contains(value) {
                    let host = url::Url::parse(value).ok().and_then(|u| u.host_str().map(|h| h.to_string())).unwrap_or_default();
                    st2.lock().unwrap_or_else(|p| p.into_inner()).trackers.push(host);
                    return None;
                }
                Some(value.into())
            })
            .clean(&cleaned)
            .to_string();
    }
    let mut p = state.lock().unwrap_or_else(|p| p.into_inner()).clone();
    p.html = scrub_style_elements(&cleaned);
    p
}

/// Scrubs the CSS inside <style> elements (ammonia keeps their text as is).
fn scrub_style_elements(html: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len());
    let mut pos = 0;
    while let Some(open) = lower[pos..].find("<style") {
        let open = pos + open;
        let Some(gt) = lower[open..].find('>') else { break };
        let body_start = open + gt + 1;
        let body_end = lower[body_start..].find("</style").map(|e| body_start + e).unwrap_or(html.len());
        out.push_str(&html[pos..body_start]);
        // `<` has no use in CSS; escaping it means nothing in the style text
        // can ever end the element.
        out.push_str(&scrub_css(&html[body_start..body_end]).replace('<', "\\3c "));
        pos = body_end;
    }
    out.push_str(&html[pos..]);
    out
}

fn collect_tag_names(html: &str) -> HashSet<&'static str> {
    // Every tag the first pass could have produced.
    let _ = html;
    [
        "a", "abbr", "address", "b", "bdi", "bdo", "big", "blockquote", "br", "caption", "center",
        "cite", "code", "col", "colgroup", "dd", "del", "dfn", "div", "dl", "dt", "em", "font",
        "h1", "h2", "h3", "h4", "h5", "h6", "hr", "i", "img", "ins", "kbd", "li", "mark", "ol",
        "p", "pre", "q", "s", "samp", "small", "span", "strike", "strong", "style", "sub", "sup",
        "table", "tbody", "td", "tfoot", "th", "thead", "tr", "tt", "u", "ul", "var", "wbr",
        "section", "article", "header", "footer", "main", "nav", "figure", "figcaption",
        "picture", "time",
    ]
    .into_iter()
    .collect()
}

/// Deepest element nesting let through to the HTML parser. Browsers stop
/// nesting at 512; real mail stays far below 100.
pub const MAX_NESTING: usize = 250;

/// The tree walkers below stop descending past this depth (a second line of
/// defence; [`limit_nesting`] normally keeps trees far shallower).
const MAX_WALK_DEPTH: usize = 600;

/// Elements that never contain others.
const VOID: [&str; 16] = ["area", "base", "basefont", "bgsound", "br", "col", "embed", "hr", "img", "input", "keygen", "link", "meta", "param", "source", "track"];
/// Elements that the parser closes by itself when the next one starts, so
/// they never nest without another element in between.
const SELF_CLOSING_SIBLINGS: [&str; 22] = [
    "p", "li", "dt", "dd", "tr", "td", "th", "option", "optgroup", "thead", "tbody", "tfoot",
    "colgroup", "caption", "rb", "rt", "rp", "rtc", "html", "head", "body", "wbr",
];
/// Elements whose content is text up to their end tag.
const RAW_TEXT: [&str; 10] = ["script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript", "plaintext"];

/// Leaves out start tags (and their end tags) that would nest elements more
/// than `max` deep.
///
/// Hostile mail can nest hundreds of thousands of elements. The HTML parser
/// needs time that grows with the square of the depth for that (minutes for
/// a 1 MB message), and code that walks the tree recursively can run out of
/// stack and take the whole program down. This linear pass runs before any
/// parser. It only ever removes tags, never adds markup, so its output is
/// no less safe than its input; it is sanitised afterwards as usual.
pub fn limit_nesting(html: &str, max: usize) -> std::borrow::Cow<'_, str> {
    if html.bytes().filter(|b| *b == b'<').nth(max).is_none() {
        return std::borrow::Cow::Borrowed(html);
    }
    let bytes = html.as_bytes();
    let lower = html.to_ascii_lowercase();
    let lb = lower.as_bytes();
    let mut out = String::with_capacity(html.len());
    let mut stack: Vec<String> = Vec::new();
    let mut dropped: HashMap<String, usize> = HashMap::new();
    let mut changed = false;
    let mut i = 0;
    let name_end = |from: usize| {
        let mut j = from;
        while j < bytes.len() && !matches!(bytes[j], b' ' | b'\t' | b'\n' | b'\r' | b'\x0c' | b'/' | b'>') {
            j += 1;
        }
        j
    };
    // The '>' that ends a tag starting at `from`, skipping quoted values.
    let tag_end = |from: usize| -> Option<usize> {
        let mut j = from;
        let mut last = b' ';
        while j < bytes.len() {
            let c = bytes[j];
            if (c == b'"' || c == b'\'') && last == b'=' {
                let close = bytes[j + 1..].iter().position(|x| *x == c)? + j + 1;
                j = close + 1;
                last = c;
                continue;
            }
            if c == b'>' {
                return Some(j);
            }
            if !c.is_ascii_whitespace() {
                last = c;
            }
            j += 1;
        }
        None
    };
    while i < bytes.len() {
        let Some(off) = lower[i..].find('<') else {
            out.push_str(&html[i..]);
            break;
        };
        let lt = i + off;
        out.push_str(&html[i..lt]);
        let next = lb.get(lt + 1).copied().unwrap_or(0);
        if lower[lt..].starts_with("<!--") {
            let end = lower[lt + 4..].find("-->").map(|e| lt + 4 + e + 3).unwrap_or(bytes.len());
            out.push_str(&html[lt..end]);
            i = end;
        } else if next == b'!' || next == b'?' {
            let end = lower[lt..].find('>').map(|e| lt + e + 1).unwrap_or(bytes.len());
            out.push_str(&html[lt..end]);
            i = end;
        } else if next == b'/' && lb.get(lt + 2).is_some_and(|c| c.is_ascii_alphabetic()) {
            let ne = name_end(lt + 2);
            let name = &lower[lt + 2..ne];
            let end = lower[ne..].find('>').map(|e| ne + e + 1).unwrap_or(bytes.len());
            if let Some(pos) = stack.iter().rposition(|s| s == name) {
                stack.truncate(pos);
                out.push_str(&html[lt..end]);
            } else if let Some(n) = dropped.get_mut(name).filter(|n| **n > 0) {
                *n -= 1;
                changed = true;
            } else {
                out.push_str(&html[lt..end]);
            }
            i = end;
        } else if next.is_ascii_alphabetic() {
            let ne = name_end(lt + 1);
            let name = lower[lt + 1..ne].to_string();
            let Some(gt) = tag_end(ne) else {
                out.push_str(&html[lt..]);
                break;
            };
            let end = gt + 1;
            if RAW_TEXT.contains(&name.as_str()) {
                // Copy the element whole: its text is not markup.
                let close = if name == "plaintext" { None } else { lower[end..].find(&format!("</{name}")).map(|e| end + e) };
                let stop = close.and_then(|c| lower[c..].find('>').map(|e| c + e + 1)).unwrap_or(bytes.len());
                out.push_str(&html[lt..stop]);
                i = stop;
                continue;
            }
            let self_closed = bytes[gt.saturating_sub(1)] == b'/';
            let foreign = stack.iter().any(|s| s == "svg" || s == "math");
            let nests = !VOID.contains(&name.as_str())
                && !SELF_CLOSING_SIBLINGS.contains(&name.as_str())
                && !(self_closed && foreign);
            if nests {
                if stack.len() >= max {
                    *dropped.entry(name).or_insert(0) += 1;
                    changed = true;
                    i = end;
                    continue;
                }
                stack.push(name);
            }
            out.push_str(&html[lt..end]);
            i = end;
        } else {
            out.push('<');
            i = lt + 1;
        }
    }
    if changed {
        std::borrow::Cow::Owned(out)
    } else {
        std::borrow::Cow::Borrowed(html)
    }
}

pub fn parse_dom(html: &str) -> RcDom {
    let html = limit_nesting(html, MAX_NESTING);
    html5ever::parse_document(RcDom::default(), Default::default())
        .from_utf8()
        .read_from(&mut html.as_bytes())
        .unwrap_or_default()
}

/// Visits `node` and everything below it in document order, without
/// recursion.
fn collect(node: &Handle, f: &mut dyn FnMut(&Handle)) {
    let mut todo = vec![node.clone()];
    while let Some(n) = todo.pop() {
        f(&n);
        todo.extend(n.children.borrow().iter().rev().cloned());
    }
}

fn node_text(node: &Handle) -> String {
    let mut s = String::new();
    collect(node, &mut |n| {
        if let NodeData::Text { contents } = &n.data {
            s.push_str(&contents.borrow());
        }
    });
    s
}

/// Plain text of an HTML body: paragraphs separated by blank lines, list
/// items with bullets, links as "text <url>" when they differ.
pub fn to_text(html: &str) -> String {
    let dom = parse_dom(html);
    let mut out = String::new();
    text_walk(&dom.document, &mut out, false, 0);
    // Tidy blank lines.
    let mut tidy = String::with_capacity(out.len());
    let mut blank = 0;
    for line in out.lines() {
        let l = line.trim_end();
        if l.trim().is_empty() {
            blank += 1;
            if blank > 1 {
                continue;
            }
        } else {
            blank = 0;
        }
        tidy.push_str(l);
        tidy.push('\n');
    }
    tidy.trim().to_string()
}

fn text_walk(node: &Handle, out: &mut String, pre: bool, depth: usize) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    match &node.data {
        NodeData::Text { contents } => {
            let t = contents.borrow();
            if pre {
                out.push_str(&t);
            } else {
                let s = t.replace(['\n', '\r', '\t'], " ");
                let mut last_space = out.ends_with(' ') || out.ends_with('\n') || out.is_empty();
                for c in s.chars() {
                    if c == ' ' {
                        if !last_space {
                            out.push(' ');
                        }
                        last_space = true;
                    } else {
                        out.push(c);
                        last_space = false;
                    }
                }
            }
        }
        NodeData::Element { name, attrs, .. } => {
            let tag = &*name.local;
            if matches!(tag, "script" | "style" | "head" | "title") {
                return;
            }
            let block = matches!(
                tag,
                "p" | "div" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "blockquote" | "ul" | "ol"
                    | "table" | "tr" | "pre" | "section" | "article" | "header" | "footer"
            );
            if block && !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            if matches!(tag, "p" | "h1" | "h2" | "h3" | "blockquote" | "table") && !out.is_empty() {
                out.push('\n');
            }
            match tag {
                "br" => out.push('\n'),
                "li" => {
                    if !out.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str("• ");
                }
                "hr" => out.push_str("\n――――――――\n"),
                "td" | "th" => {
                    if !out.ends_with('\n') && !out.ends_with(' ') && !out.is_empty() {
                        out.push_str("  ");
                    }
                }
                "img" => {
                    let alt = attrs.borrow().iter().find(|a| &*a.name.local == "alt").map(|a| a.value.to_string());
                    if let Some(alt) = alt.filter(|a| !a.trim().is_empty()) {
                        out.push_str(&format!("[{}]", alt.trim()));
                    }
                }
                _ => {}
            }
            let is_pre = pre || tag == "pre";
            for c in node.children.borrow().iter() {
                text_walk(c, out, is_pre, depth + 1);
            }
            if tag == "a" {
                let href = attrs.borrow().iter().find(|a| &*a.name.local == "href").map(|a| a.value.to_string());
                if let Some(h) = href {
                    let text = node_text(node);
                    let t = text.trim();
                    if h.starts_with("http") && !t.is_empty() && t != h && !h.contains(t) {
                        out.push_str(&format!(" <{h}>"));
                    }
                }
            }
            if block && !out.ends_with('\n') {
                out.push('\n');
            }
        }
        _ => {
            for c in node.children.borrow().iter() {
                text_walk(c, out, pre, depth + 1);
            }
        }
    }
}

/// A run of text with one style, for the built-in renderer.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Span {
    pub text: String,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strike: bool,
    pub mono: bool,
    pub link: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum BlockKind {
    Paragraph,
    Heading(u8),
    /// A list item: the bullet or number to show.
    Item(String),
    Pre,
    Rule,
    /// An image: its src (a served path, data: URL or remote URL) and alt text.
    Image(String, String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Block {
    pub kind: BlockKind,
    pub spans: Vec<Span>,
    /// Quote depth (blockquote or ">" lines).
    pub quote: u8,
    /// List nesting.
    pub indent: u8,
    /// Explicit direction from dir="rtl"/"ltr", if any.
    pub rtl: Option<bool>,
}

impl Block {
    pub fn text(&self) -> String {
        self.spans.iter().map(|s| s.text.as_str()).collect()
    }
}

#[derive(Clone, Default)]
struct Style {
    bold: bool,
    italic: bool,
    underline: bool,
    strike: bool,
    mono: bool,
    link: Option<String>,
    quote: u8,
    indent: u8,
    rtl: Option<bool>,
    pre: bool,
}

struct Builder {
    blocks: Vec<Block>,
    cur: Option<Block>,
}

impl Builder {
    fn flush(&mut self) {
        if let Some(mut b) = self.cur.take() {
            // Trim whitespace at the ends of the block.
            if let Some(f) = b.spans.first_mut() {
                f.text = f.text.trim_start().to_string();
            }
            if let Some(l) = b.spans.last_mut() {
                l.text = l.text.trim_end().to_string();
            }
            b.spans.retain(|s| !s.text.is_empty());
            if !b.spans.is_empty() || matches!(b.kind, BlockKind::Rule | BlockKind::Image(..)) || matches!(b.kind, BlockKind::Item(_)) {
                self.blocks.push(b);
            }
        }
    }

    fn start(&mut self, kind: BlockKind, st: &Style) {
        self.flush();
        self.cur = Some(Block { kind, spans: Vec::new(), quote: st.quote, indent: st.indent, rtl: st.rtl });
    }

    fn text(&mut self, t: &str, st: &Style) {
        if self.cur.is_none() {
            let kind = if st.pre { BlockKind::Pre } else { BlockKind::Paragraph };
            self.cur = Some(Block { kind, spans: Vec::new(), quote: st.quote, indent: st.indent, rtl: st.rtl });
        }
        let b = self.cur.as_mut().expect("block");
        let mut text = if st.pre {
            t.to_string()
        } else {
            let collapsed = t.replace(['\n', '\r', '\t'], " ");
            let mut s = String::with_capacity(collapsed.len());
            let ends_space = b.spans.last().map(|s| s.text.ends_with(' ')).unwrap_or(true);
            let mut last = ends_space;
            for c in collapsed.chars() {
                if c == ' ' || c == '\u{a0}' && false {
                    if !last {
                        s.push(' ');
                    }
                    last = true;
                } else {
                    s.push(c);
                    last = false;
                }
            }
            s
        };
        if text.is_empty() {
            return;
        }
        if let Some(last) = b.spans.last_mut() {
            if last.bold == st.bold && last.italic == st.italic && last.underline == st.underline && last.strike == st.strike && last.mono == st.mono && last.link == st.link {
                last.text.push_str(&text);
                return;
            }
        }
        b.spans.push(Span {
            text: std::mem::take(&mut text),
            bold: st.bold,
            italic: st.italic,
            underline: st.underline,
            strike: st.strike,
            mono: st.mono,
            link: st.link.clone(),
        });
    }
}

/// Turns sanitised HTML into blocks for the built-in renderer.
pub fn blocks(html: &str) -> Vec<Block> {
    let dom = parse_dom(html);
    let mut b = Builder { blocks: Vec::new(), cur: None };
    block_walk(&dom.document, &mut b, &Style::default(), &mut Vec::new(), 0);
    b.flush();
    if b.blocks.len() > 5000 {
        b.blocks.truncate(5000);
    }
    b.blocks
}

fn block_walk(node: &Handle, b: &mut Builder, st: &Style, lists: &mut Vec<(bool, u32)>, depth: usize) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    match &node.data {
        NodeData::Text { contents } => b.text(&contents.borrow(), st),
        NodeData::Element { name, attrs, .. } => {
            let tag = &*name.local;
            if matches!(tag, "script" | "style" | "head" | "title") {
                return;
            }
            let attrs = attrs.borrow();
            let get = |n: &str| attrs.iter().find(|a| &*a.name.local == n).map(|a| a.value.to_string());
            let mut s = st.clone();
            if let Some(d) = get("dir") {
                s.rtl = match d.to_ascii_lowercase().as_str() {
                    "rtl" => Some(true),
                    "ltr" => Some(false),
                    _ => s.rtl,
                };
            }
            let style = get("style").unwrap_or_default().to_ascii_lowercase().replace(' ', "");
            if style.contains("font-weight:bold") || style.contains("font-weight:7") || style.contains("font-weight:6") {
                s.bold = true;
            }
            if style.contains("font-style:italic") {
                s.italic = true;
            }
            if style.contains("display:none") {
                return;
            }
            match tag {
                "b" | "strong" | "th" => s.bold = true,
                "i" | "em" | "cite" | "dfn" | "var" => s.italic = true,
                "u" | "ins" => s.underline = true,
                "s" | "strike" | "del" => s.strike = true,
                "code" | "tt" | "kbd" | "samp" => s.mono = true,
                "a" => s.link = get("href"),
                _ => {}
            }
            match tag {
                "br" => {
                    if b.cur.is_some() {
                        b.text_newline(st);
                    } else {
                        b.start(BlockKind::Paragraph, &s);
                    }
                    return;
                }
                "hr" => {
                    b.start(BlockKind::Rule, &s);
                    b.flush();
                    return;
                }
                "img" => {
                    let src = get("src").unwrap_or_default();
                    if !src.is_empty() {
                        b.start(BlockKind::Image(src, get("alt").unwrap_or_default()), &s);
                        b.flush();
                    }
                    return;
                }
                "blockquote" => {
                    s.quote = s.quote.saturating_add(1);
                    b.flush();
                }
                "ul" | "ol" => {
                    let start = get("start").and_then(|v| v.parse().ok()).unwrap_or(1);
                    lists.push((tag == "ol", start));
                    s.indent = s.indent.saturating_add(1);
                    b.flush();
                    for c in node.children.borrow().iter() {
                        block_walk(c, b, &s, lists, depth + 1);
                    }
                    lists.pop();
                    b.flush();
                    return;
                }
                "li" => {
                    let marker = match lists.last_mut() {
                        Some((true, n)) => {
                            let m = format!("{n}.");
                            *n += 1;
                            m
                        }
                        _ => "•".to_string(),
                    };
                    b.start(BlockKind::Item(marker), &s);
                }
                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                    let level = tag[1..].parse().unwrap_or(3);
                    b.start(BlockKind::Heading(level), &s);
                }
                "pre" => {
                    s.pre = true;
                    s.mono = true;
                    b.start(BlockKind::Pre, &s);
                }
                "p" | "div" | "tr" | "table" | "section" | "article" | "header" | "footer"
                | "center" | "dl" | "dt" | "dd" | "figure" | "figcaption" | "address" | "main" | "nav" => {
                    b.flush();
                }
                "td" | "th" => {
                    if let Some(cur) = &b.cur {
                        if !cur.spans.is_empty() {
                            b.text("  ", &Style { pre: true, ..s.clone() });
                        }
                    }
                }
                _ => {}
            }
            for c in node.children.borrow().iter() {
                block_walk(c, b, &s, lists, depth + 1);
            }
            if matches!(
                tag,
                "p" | "div" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "li" | "pre" | "blockquote"
                    | "tr" | "table" | "center" | "dt" | "dd" | "figcaption" | "address"
            ) {
                b.flush();
            }
        }
        _ => {
            for c in node.children.borrow().iter() {
                block_walk(c, b, st, lists, depth + 1);
            }
        }
    }
}

impl Builder {
    fn text_newline(&mut self, st: &Style) {
        // A <br> inside a block: end this block and continue in a new one of the same kind.
        let kind = match &self.cur {
            Some(b) => match &b.kind {
                BlockKind::Item(_) => BlockKind::Paragraph,
                k => k.clone(),
            },
            None => BlockKind::Paragraph,
        };
        let (quote, indent, rtl) = self.cur.as_ref().map(|b| (b.quote, b.indent, b.rtl)).unwrap_or((st.quote, st.indent, st.rtl));
        self.flush();
        self.cur = Some(Block { kind, spans: Vec::new(), quote, indent, rtl });
    }
}

/// Blocks for a plain-text body: one per line, quote depth from leading
/// ">" marks, links found in the text.
pub fn text_blocks(text: &str) -> Vec<Block> {
    let mut out = Vec::new();
    let mut in_sig = false;
    for line in text.lines() {
        let mut l = line;
        let mut quote = 0u8;
        loop {
            let t = l.trim_start();
            if let Some(rest) = t.strip_prefix('>') {
                quote = quote.saturating_add(1);
                l = rest;
            } else {
                break;
            }
        }
        if l == "-- " || l == "--" {
            in_sig = true;
        }
        let spans = linkify(l.strip_prefix(' ').unwrap_or(l), in_sig);
        out.push(Block { kind: BlockKind::Paragraph, spans, quote, indent: 0, rtl: None });
        if out.len() > 20_000 {
            break;
        }
    }
    out
}

/// Splits text into spans, making http(s) links clickable.
pub fn linkify(text: &str, italic: bool) -> Vec<Span> {
    let mut spans = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find("http://").into_iter().chain(rest.find("https://")).min() {
        if pos > 0 {
            spans.push(Span { text: rest[..pos].to_string(), italic, ..Default::default() });
        }
        let tail = &rest[pos..];
        let end = tail
            .find(|c: char| c.is_whitespace() || c == '<' || c == '>' || c == '"' || c == ')')
            .unwrap_or(tail.len());
        let mut url = &tail[..end];
        url = url.trim_end_matches(['.', ',', ';', ':', '!', '?']);
        spans.push(Span { text: url.to_string(), link: Some(url.to_string()), italic, ..Default::default() });
        rest = &tail[url.len()..];
    }
    if !rest.is_empty() || spans.is_empty() {
        spans.push(Span { text: rest.to_string(), italic, ..Default::default() });
    }
    spans
}

/// Converts plain text to simple HTML (for replies and the formatted composer).
pub fn text_to_html(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let esc = crate::util::html_escape(line);
        let dir = if crate::util::starts_rtl(line) { " dir=\"rtl\"" } else { "" };
        if line.trim().is_empty() {
            out.push_str("<div><br></div>");
        } else {
            out.push_str(&format!("<div{dir}>{esc}</div>"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prep(html: &str, allow: bool) -> Prepared {
        let mut cids = HashMap::new();
        cids.insert("logo@x".to_string(), format!("{ORIGIN}cid/0"));
        prepare(html, &cids, allow)
    }

    #[test]
    fn scripts_forms_and_handlers_are_removed() {
        let p = prep(r#"<p onclick="evil()">Hi<script>alert(1)</script></p><form action="https://x.test"><input name=a></form><iframe src="https://x.test"></iframe><a href="javascript:alert(1)">x</a><object data="x"></object>"#, false);
        let h = p.html.to_ascii_lowercase();
        assert!(!h.contains("script") && !h.contains("onclick") && !h.contains("<form") && !h.contains("iframe") && !h.contains("javascript:") && !h.contains("object"), "{h}");
        assert!(h.contains("hi"));
    }

    #[test]
    fn remote_images_are_blocked_unless_allowed() {
        let html = r#"<img src="https://images.example.test/photo.jpg" width="300"><img src="cid:logo@x"><img src="data:image/png;base64,AAAA">"#;
        let p = prep(html, false);
        assert_eq!(p.remote_blocked, 1);
        assert!(!p.html.contains("images.example.test"));
        assert!(p.html.contains(&format!("src=\"{ORIGIN}cid/0\"")), "{}", p.html);
        assert!(p.html.contains("data:image/png"));
        let p = prep(html, true);
        assert_eq!(p.remote_blocked, 0);
        assert!(p.html.contains("images.example.test/photo.jpg"));
    }

    #[test]
    fn tracking_pixels_are_always_removed() {
        let html = r#"<p>News</p><img src="https://news.example.test/open.gif?id=9" width="1" height="1"><img src="https://x.list-manage.com/track/open.php?u=1"><img src="https://cdn.example.test/hero.jpg" style="width:1px;height:1px">"#;
        let p = prep(html, true);
        assert_eq!(p.trackers.len(), 3, "{:?}", p.trackers);
        assert!(!p.html.contains("open.gif") && !p.html.contains("list-manage") && !p.html.contains("hero.jpg"), "{}", p.html);
        assert!(p.html.contains("News"));
        let p = prep(html, false);
        assert_eq!(p.trackers.len(), 1);
        assert_eq!(p.remote_blocked, 2);
    }

    #[test]
    fn css_cannot_reach_the_network() {
        assert_eq!(scrub_css("background:url(https://t.test/a.png) red"), "background:none red");
        assert_eq!(scrub_css("@import 'https://t.test/x.css'; color:red"), " color:red");
        assert!(scrub_css("background:url('data:image/png;base64,AA')").contains("data:image"));
        let p = prep(r#"<div style="background-image: url(https://t.test/b.png)">x</div><style>@import url(https://t.test/c.css); .a{background:url(https://t.test/d.png)}</style>"#, false);
        assert!(!p.html.contains("t.test"), "{}", p.html);
    }

    #[test]
    fn css_escapes_comments_and_image_set_cannot_reach_the_network() {
        // Escaped letters still make a url( token in a browser.
        for css in [
            r"background:\75 rl(https://t.test/a.png)",
            r"background:\75rl(https://t.test/a.png)",
            r"background:u\72 l(https://t.test/a.png)",
            r"background:\55\52\4c(https://t.test/a.png)",
            r"background:/**/url(https://t.test/a.png)",
            r"@\69mport 'https://t.test/x.css';",
            r#"background-image:image-set("https://t.test/a.png" 1x)"#,
            r#"background-image:-webkit-image-set('//t.test/a.png' 1x)"#,
            r"width:e\78pression(alert(1))",
        ] {
            let out = scrub_css(css);
            assert!(!out.contains("t.test") && !out.to_ascii_lowercase().contains("expression("), "{css} -> {out}");
        }
        // Ordinary CSS and data: images are left alone.
        assert_eq!(scrub_css("color:#123; font-family:'Segoe UI'"), "color:#123; font-family:'Segoe UI'");
        assert!(scrub_css("background:url(data:image/png;base64,AA)").contains("data:image/png"));
        let p = prep(r#"<div style="background:\75 rl(https://t.test/b.png)">x</div><style>.a{background:\000075rl(https://t.test/d.png)} .b{background-image:image-set("https://t.test/e.png" 1x)}</style>"#, true);
        assert!(!p.html.contains("t.test"), "{}", p.html);
    }

    #[test]
    fn style_text_cannot_end_the_style_element() {
        // An escaped letter or a comment must not turn into a real </style>.
        for body in [r"</\73 tyle><img src=https://t.test/x.png>", r"</*x*/style><img src=https://t.test/y.png>"] {
            let p = prep(&format!("<style>{body}</style><p>after</p>"), true);
            let lower = p.html.to_ascii_lowercase();
            assert_eq!(lower.matches("</style").count(), 1, "{}", p.html);
            assert!(!lower.contains("<img"), "{}", p.html);
        }
        // "<style" inside an attribute is not a style element.
        let p = prep(r#"<p title="<style>">a <b>b</b> url(https://t.test/z) c</p>"#, false);
        assert!(p.html.contains("<b>b</b>"), "{}", p.html);
    }

    #[test]
    fn other_hostile_markup_is_removed() {
        let p = prep(r#"<meta http-equiv="refresh" content="0;url=https://t.test/"><base href="https://t.test/"><svg onload="x()"><image href="https://t.test/s.png"/></svg><math><mi xlink:href="javascript:alert(1)">x</mi></math><a href="data:text/html,<script>alert(1)</script>">d</a><a href="vbscript:x">v</a><img src="javascript:alert(1)"><img srcset="https://t.test/1.png 1x"><link rel=stylesheet href="https://t.test/s.css"><video poster="https://t.test/p.png"></video><input type=image src="https://t.test/i.png"><body background="https://t.test/bg.png"><table background="https://t.test/tb.png"><tr><td background="https://t.test/td.png">c</td></tr></table>"#, true);
        let lower = p.html.to_ascii_lowercase();
        for bad in ["refresh", "<base", "<svg", "<math", "javascript:", "vbscript:", "srcset", "<link", "<video", "<input", "background=", "onload", "t.test"] {
            assert!(!lower.contains(bad), "{bad} in {}", p.html);
        }
    }

    #[test]
    fn mismatched_link_is_found_in_normal_form() {
        // The viewer reports "https://evil.test/login" for href "HTTPS://Evil.test:443/login",
        // and punycode for international names.
        let p = prep(r#"<a href="HTTPS://Evil.test:443/login">https://www.bank.example.test/</a><a href="https://bаnk.test">https://bank.test</a>"#, false);
        assert!(p.mismatch_for("https://evil.test/login").is_some());
        let puny = url::Url::parse("https://bаnk.test").unwrap().to_string();
        assert!(puny.contains("xn--"), "{puny}");
        assert!(p.mismatch_for(&puny).is_some(), "{:?}", p.links);
        assert!(p.mismatch_for("https://www.bank.example.test/").is_none());
    }

    #[test]
    fn deep_nesting_is_quick_and_does_not_crash() {
        let n = 200_000;
        let shapes = [
            format!("{}x{}", "<div>".repeat(n), "</div>".repeat(n)),
            format!("{}x", "<div>".repeat(n)),
            format!("{}x", "<div></span>".repeat(n)),
            format!("{}x", "<div/>".repeat(n)),
            format!("{}x", "<b><i><u><font><span>".repeat(n / 5)),
            format!("{}x", "<table><tr><td>".repeat(n / 3)),
            format!("{}x", "<ul><li>".repeat(n / 2)),
            format!("{}x", "<blockquote>".repeat(n)),
            format!("{}x", "<a href=\"https://x.test\">".repeat(n / 4)),
            format!("{}x", "<svg><g>".repeat(n / 2)),
        ];
        for html in shapes {
            let head = html[..40].to_string();
            let t = std::time::Instant::now();
            // 1 MB: the size of the main thread's stack on Windows.
            let h = std::thread::Builder::new()
                .stack_size(1024 * 1024)
                .spawn(move || {
                    let p = prepare(&html, &HashMap::new(), false);
                    let _ = blocks(&p.html);
                    let _ = to_text(&p.html);
                    let _ = to_text(&html);
                    p.html.len()
                })
                .unwrap();
            assert!(h.join().is_ok(), "stack overflow on {head}");
            assert!(t.elapsed() < std::time::Duration::from_secs(20), "{head}: {:?}", t.elapsed());
        }
    }

    #[test]
    fn nesting_limit_keeps_ordinary_mail_intact() {
        let mail = r#"<html><head><style>p{color:red}</style></head><body><table><tr><td><p>One<p>Two<ul><li>a<li>b</ul><br><img src="cid:x"></td></tr></table><!-- <div><div> --><script>if (a<b) {}</script></body></html>"#;
        assert_eq!(limit_nesting(mail, 3), mail);
        let deep = format!("{}x{}", "<div>".repeat(10), "</div>".repeat(10));
        let limited = limit_nesting(&deep, 4);
        assert_eq!(limited, format!("{}x{}", "<div>".repeat(4), "</div>".repeat(4)));
        // Text with a lone "<" and an attribute holding ">" pass unchanged.
        let odd = format!("{}a < b <p title=\"x>y\">t</p>", "<i>".repeat(3));
        assert_eq!(limit_nesting(&odd, 3), odd);
    }

    #[test]
    fn links_are_untracked_and_checked() {
        assert_eq!(clean_link("https://shop.example.test/item?id=4&utm_source=news&utm_medium=mail"), "https://shop.example.test/item?id=4");
        assert_eq!(clean_link("https://shop.example.test/?fbclid=abc"), "https://shop.example.test/");
        assert_eq!(clean_link("mailto:a@example.test"), "mailto:a@example.test");
        let p = prep(r#"<a href="https://evil.test/login">https://www.bank.example.test/login</a> <a href="https://www.bank.example.test/x?utm_source=a">Your bank</a>"#, false);
        assert_eq!(p.links.len(), 2);
        assert!(p.links[0].mismatch);
        assert!(!p.links[1].mismatch);
        assert_eq!(p.links_cleaned, 1);
        assert_eq!(p.suspicious_links().len(), 1);
        assert!(link_mismatch("paypal.com", "https://paypal.com.evil.test/"));
        assert!(!link_mismatch("Click here", "https://x.test"));
        assert!(!link_mismatch("www.example.co.uk", "https://shop.example.co.uk/"));
        assert_eq!(site_of("https://a.b.example.co.uk/x").as_deref(), Some("example.co.uk"));
    }

    #[test]
    fn html_to_plain_text() {
        let t = to_text("<h1>Title</h1><p>Hello <b>world</b></p><ul><li>one</li><li>two</li></ul><p><a href=\"https://x.test/a\">link</a></p><table><tr><td>a</td><td>b</td></tr></table>");
        assert!(t.contains("Title\n\nHello world"), "{t}");
        assert!(t.contains("• one\n• two"), "{t}");
        assert!(t.contains("link <https://x.test/a>"), "{t}");
        assert!(t.contains("a  b"), "{t}");
        assert_eq!(to_text("<p>سڵاو <b>هەموو</b></p>"), "سڵاو هەموو");
    }

    #[test]
    fn blocks_for_the_builtin_renderer() {
        let b = blocks(r#"<p dir="rtl">سڵاو <b>هاوڕێ</b></p><blockquote><p>quoted</p></blockquote><ol><li>first</li><li>second</li></ol><p>a<br>b</p><img src="cid/0" alt="logo"><a href="https://x.test">go</a>"#);
        assert_eq!(b[0].rtl, Some(true));
        assert_eq!(b[0].spans.len(), 2);
        assert!(b[0].spans[1].bold);
        assert_eq!(b[1].quote, 1);
        assert_eq!(b[2].kind, BlockKind::Item("1.".into()));
        assert_eq!(b[3].kind, BlockKind::Item("2.".into()));
        assert_eq!(b[4].text(), "a");
        assert_eq!(b[5].text(), "b");
        assert_eq!(b[6].kind, BlockKind::Image("cid/0".into(), "logo".into()));
        assert_eq!(b[7].spans[0].link.as_deref(), Some("https://x.test"));
        let t = text_blocks("Hi\n> quoted https://x.test/a.\n>> deeper\n-- \nsig");
        assert_eq!(t[1].quote, 1);
        assert_eq!(t[1].spans[1].link.as_deref(), Some("https://x.test/a"));
        assert_eq!(t[2].quote, 2);
        assert!(t[4].spans[0].italic);
    }

    #[test]
    fn text_to_html_marks_rtl_lines() {
        let h = text_to_html("Hello <you>\nسڵاو\n");
        assert_eq!(h, "<div>Hello &lt;you&gt;</div><div dir=\"rtl\">سڵاو</div>");
    }

    #[test]
    fn only_really_tiny_images_count_as_trackers() {
        for s in ["width:1px", "WIDTH: 0", "color:red; height : 1px !important", "display:none", "visibility: hidden"] {
            assert!(style_has_tiny(s), "{s}");
        }
        for s in ["border-width:0", "line-height:0;width:600px", "max-width:100%", "width:100px", "min-height:0", "outline-width:1px", ""] {
            assert!(!style_has_tiny(s), "{s}");
        }
    }

    #[test]
    fn file_names_and_versions_are_not_addresses() {
        for t in ["report.pdf", "v2.0.1", "Node.js", "3.14"] {
            assert!(!link_mismatch(t, "https://files.example.test/x"), "{t}");
        }
        for t in ["bank.example", "www.bank.example/login", "https://bank.example"] {
            assert!(link_mismatch(t, "https://evil.example.test/x"), "{t}");
        }
    }
}
