//! Text normalisation for full-text search, and the search query language.
//!
//! SQLite's `unicode61` tokenizer splits words on Unicode rules and folds
//! case, but it does not know that Arabic-script text is written with
//! several interchangeable letter forms. Both the indexed text and the query
//! go through [`normalize`] first, so that, for example, a search typed with
//! an Arabic Yeh finds a Kurdish word written with a Farsi Yeh. No stemming is
//! applied in any language: a stemmer built for English would damage Kurdish
//! and Arabic words, which is what Thunderbird's old index did.

/// Folds text for indexing and for queries.
///
/// - removes Arabic diacritics (harakat), the tatweel and zero-width marks
/// - folds Arabic/Persian/Kurdish variants of Yeh, Kaf and Alef to one form
/// - turns Arabic-Indic and Persian digits into ASCII digits
/// - lowercases
pub fn normalize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let u = c as u32;
        match u {
            // Harakat, Quranic marks, superscript alef; tatweel; ZW(N)J, LRM/RLM, bidi controls.
            0x064B..=0x065F | 0x0670 | 0x06D6..=0x06ED | 0x0640 | 0x200B..=0x200F
            | 0x202A..=0x202E | 0x2066..=0x2069 | 0xFEFF | 0x00AD => {}
            // Yeh forms: Arabic Yeh, Alef Maksura, Farsi Yeh -> Farsi Yeh (used by Kurdish).
            0x064A | 0x0649 => out.push('\u{06CC}'),
            // Kaf: Arabic Kaf -> Keheh (Kurdish/Persian).
            0x0643 => out.push('\u{06A9}'),
            // Alef with hamza/madda/wasla -> bare Alef.
            0x0622 | 0x0623 | 0x0625 | 0x0671 => out.push('\u{0627}'),
            // Teh marbuta -> Heh (common spelling variation in Arabic search).
            0x0629 => out.push('\u{0647}'),
            // Arabic-Indic and extended (Persian/Kurdish) digits.
            0x0660..=0x0669 => out.push(char::from(b'0' + (u - 0x0660) as u8)),
            0x06F0..=0x06F9 => out.push(char::from(b'0' + (u - 0x06F0) as u8)),
            _ => {
                for l in c.to_lowercase() {
                    out.push(l);
                }
            }
        }
    }
    out
}

/// Text as it goes into the index: [`normalize`]d, and Arabic words that
/// start with the definite article (ال and its prefixed forms وال، بال، کال،
/// فال، لل) are also indexed without it, so "کتاب" finds "الكتاب".
pub fn index_text(text: &str) -> String {
    let n = normalize(text);
    let mut extra = String::new();
    for word in n.split(|c: char| !c.is_alphanumeric()) {
        for prefix in ["وال", "بال", "کال", "فال", "ال", "لل"] {
            if let Some(rest) = word.strip_prefix(prefix) {
                if rest.chars().count() >= 2 {
                    extra.push(' ');
                    extra.push_str(rest);
                }
                break;
            }
        }
    }
    if extra.is_empty() {
        n
    } else {
        n + &extra
    }
}

/// A parsed search: free words plus field filters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    /// Words and "quoted phrases" to look for anywhere.
    pub terms: Vec<String>,
    pub from: Vec<String>,
    pub to: Vec<String>,
    pub subject: Vec<String>,
    /// Attachment names.
    pub filename: Vec<String>,
    pub has_attachment: bool,
    pub unread: bool,
    pub starred: bool,
    pub tag: Vec<String>,
    /// Unix seconds, inclusive.
    pub after: Option<i64>,
    pub before: Option<i64>,
    /// Words that must not appear.
    pub exclude: Vec<String>,
}

impl Query {
    pub fn is_empty(&self) -> bool {
        *self == Query::default()
    }
}

fn parse_date(s: &str) -> Option<i64> {
    // 2026-12-05 or 2026-12 or 2026
    let parts: Vec<&str> = s.split('-').collect();
    let y: i64 = parts.first()?.parse().ok()?;
    let m: u32 = parts.get(1).map(|p| p.parse().ok()).unwrap_or(Some(1))?;
    let d: u32 = parts.get(2).map(|p| p.parse().ok()).unwrap_or(Some(1))?;
    if !(1970..=2200).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(crate::util::timestamp(y, m, d, 0, 0, 0))
}

/// Splits on whitespace but keeps "quoted phrases" (and field:"quoted values") together.
fn tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in input.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                cur.push('"');
            }
            c if c.is_whitespace() && !quoted => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn unquote(s: &str) -> String {
    s.trim_matches('"').to_string()
}

/// Parses the search box language:
/// `invoice from:alice to:bob subject:"annual report" has:attachment is:unread
/// is:starred tag:work filename:pdf after:2026-01-01 before:2026-12 -draft`.
pub fn parse(input: &str) -> Query {
    let mut q = Query::default();
    for tok in tokens(input) {
        let lower = tok.to_lowercase();
        if let Some((field, value)) = tok.split_once(':') {
            let value = unquote(value);
            let f = field.to_ascii_lowercase();
            let handled = match f.as_str() {
                "from" => {
                    q.from.push(value.clone());
                    true
                }
                "to" | "cc" => {
                    q.to.push(value.clone());
                    true
                }
                "subject" => {
                    q.subject.push(value.clone());
                    true
                }
                "filename" | "file" => {
                    q.filename.push(value.clone());
                    true
                }
                "tag" | "label" => {
                    q.tag.push(value.clone());
                    true
                }
                "has" if value.eq_ignore_ascii_case("attachment") => {
                    q.has_attachment = true;
                    true
                }
                "is" if value.eq_ignore_ascii_case("unread") => {
                    q.unread = true;
                    true
                }
                "is" if value.eq_ignore_ascii_case("starred") || value.eq_ignore_ascii_case("flagged") => {
                    q.starred = true;
                    true
                }
                "after" | "since" => match parse_date(&value) {
                    Some(t) => {
                        q.after = Some(t);
                        true
                    }
                    None => false,
                },
                "before" => match parse_date(&value) {
                    Some(t) => {
                        q.before = Some(t);
                        true
                    }
                    None => false,
                },
                _ => false,
            };
            if handled && !value.is_empty() {
                continue;
            }
            if handled {
                continue;
            }
        }
        if lower.len() > 1 && lower.starts_with('-') {
            q.exclude.push(unquote(&tok[1..]));
        } else {
            let t = unquote(&tok);
            if !t.is_empty() {
                q.terms.push(t);
            }
        }
    }
    q
}

/// Builds an FTS5 MATCH expression for words in one column (or all, `None`).
/// Each word becomes a prefix query; phrases stay phrases. Returns `None`
/// when nothing searchable is left after normalisation.
pub fn fts_expr(words: &[String], column: Option<&str>) -> Option<String> {
    let mut parts = Vec::new();
    for w in words {
        let n = normalize(w);
        // Keep letters, digits, marks and spaces; everything else separates words.
        let cleaned: String = n
            .chars()
            .map(|c| if c.is_alphanumeric() || c == '@' || c == '.' { c } else { ' ' })
            .collect();
        let pieces: Vec<&str> = cleaned
            .split(|c: char| c.is_whitespace() || c == '@' || c == '.')
            .filter(|p| !p.is_empty())
            .collect();
        if pieces.is_empty() {
            continue;
        }
        let phrase = if pieces.len() == 1 {
            format!("\"{}\"*", pieces[0])
        } else {
            // A phrase: all but the last word exact, the last as a prefix.
            let body = pieces.join(" ");
            format!("\"{body}\"*")
        };
        parts.push(match column {
            Some(c) => format!("{c}:{phrase}"),
            None => phrase,
        });
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" AND "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arabic_script_variants_fold_together() {
        // Arabic Yeh and Kaf versus the Kurdish/Persian forms.
        assert_eq!(normalize("كتاب"), normalize("کتاب"));
        assert_eq!(normalize("علي"), normalize("علی"));
        assert_eq!(normalize("مستشفى"), normalize("مستشفی"));
        // Diacritics and tatweel disappear.
        assert_eq!(normalize("مُحَمَّد"), normalize("محمد"));
        assert_eq!(normalize("ســلام"), normalize("سلام"));
        // Hamza forms of Alef.
        assert_eq!(normalize("أحمد"), normalize("احمد"));
        assert_eq!(normalize("إسلام"), normalize("اسلام"));
        // Digits.
        assert_eq!(normalize("٢٠٢٦ ۲۰۲۶"), "2026 2026");
        // Kurdish letters that are distinct stay distinct.
        assert_ne!(normalize("ە"), normalize("ه"));
        assert_eq!(normalize("ڕاپۆرت"), "ڕاپۆرت");
        // ZWNJ inside Persian/Kurdish words.
        assert_eq!(normalize("می\u{200c}خواهم"), "میخواهم");
        assert_eq!(normalize("HeLLo"), "hello");
    }

    #[test]
    fn arabic_article_is_indexed_both_ways() {
        assert_eq!(index_text("الكتاب جديد"), "الکتاب جدید کتاب");
        assert_eq!(index_text("hello"), "hello");
        assert_eq!(index_text("ال"), "ال");
    }

    #[test]
    fn query_language() {
        let q = parse(r#"invoice from:alice subject:"annual report" has:attachment is:unread -draft after:2026-01-01 tag:work"#);
        assert_eq!(q.terms, vec!["invoice"]);
        assert_eq!(q.from, vec!["alice"]);
        assert_eq!(q.subject, vec!["annual report"]);
        assert!(q.has_attachment && q.unread && !q.starred);
        assert_eq!(q.exclude, vec!["draft"]);
        assert_eq!(q.tag, vec!["work"]);
        assert_eq!(q.after, Some(crate::util::timestamp(2026, 1, 1, 0, 0, 0)));
        let q = parse("\"exact phrase\" سڵاو");
        assert_eq!(q.terms, vec!["exact phrase", "سڵاو"]);
        // Unknown fields are just words.
        assert_eq!(parse("http://x").terms, vec!["http://x"]);
        assert!(parse("   ").is_empty());
    }

    #[test]
    fn fts_expressions() {
        assert_eq!(fts_expr(&["Report".into()], None).unwrap(), "\"report\"*");
        assert_eq!(
            fts_expr(&["annual report".into()], Some("subject")).unwrap(),
            "subject:\"annual report\"*"
        );
        assert_eq!(fts_expr(&["alice@example.test".into()], None).unwrap(), "\"alice example test\"*");
        // Quotes and operators cannot break out of the expression.
        assert_eq!(fts_expr(&["a\" OR x".into()], None).unwrap(), "\"a or x\"*");
        assert!(fts_expr(&["***".into()], None).is_none());
        assert_eq!(fts_expr(&["كتاب".into()], None).unwrap(), "\"کتاب\"*");
    }
}
