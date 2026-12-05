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

/// Whether a link's visible text claims a different site than its target.
pub fn link_mismatch(text: &str, href: &str) -> bool {
    let t = text.trim();
    let looks_like_url = t.starts_with("http://")
        || t.starts_with("https://")
        || t.starts_with("www.")
        || (t.contains('.') && !t.contains(' ') && t.len() < 100 && !t.contains('@'));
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
}

fn tiny(v: Option<&str>) -> bool {
    v.map(|s| s.trim().trim_end_matches("px").trim())
        .and_then(|s| s.parse::<f32>().ok())
        .is_some_and(|n| n <= 2.0)
}

fn style_has_tiny(style: &str) -> bool {
    let s = style.to_ascii_lowercase().replace(' ', "");
    s.contains("display:none")
        || s.contains("width:1px")
        || s.contains("height:1px")
        || s.contains("width:0")
        || s.contains("height:0")
        || s.contains("visibility:hidden")
}

/// Removes `url(...)` (except data:) and `@import` from CSS.
pub fn scrub_css(css: &str) -> String {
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
            out.push_str("x");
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
    let mut cleaned = b.clean(html).to_string();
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
        out.push_str(&scrub_css(&html[body_start..body_end]));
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

pub fn parse_dom(html: &str) -> RcDom {
    html5ever::parse_document(RcDom::default(), Default::default())
        .from_utf8()
        .read_from(&mut html.as_bytes())
        .unwrap_or_default()
}

fn collect(node: &Handle, f: &mut dyn FnMut(&Handle)) {
    f(node);
    for c in node.children.borrow().iter() {
        collect(c, f);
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
    text_walk(&dom.document, &mut out, false);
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

fn text_walk(node: &Handle, out: &mut String, pre: bool) {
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
                text_walk(c, out, is_pre);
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
                text_walk(c, out, pre);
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
    block_walk(&dom.document, &mut b, &Style::default(), &mut Vec::new());
    b.flush();
    if b.blocks.len() > 5000 {
        b.blocks.truncate(5000);
    }
    b.blocks
}

fn block_walk(node: &Handle, b: &mut Builder, st: &Style, lists: &mut Vec<(bool, u32)>) {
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
                        block_walk(c, b, &s, lists);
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
                block_walk(c, b, &s, lists);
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
                block_walk(c, b, st, lists);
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
}
