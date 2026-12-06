//! A small naive Bayes junk filter (Graham-style token probabilities),
//! trained by "Junk" / "Not junk". It works on words in any script, so it
//! learns Kurdish and Arabic spam as well as English.

use crate::store::Store;
use std::collections::HashSet;

/// Messages scoring above this are treated as junk.
pub const THRESHOLD: f64 = 0.9;
/// The filter says nothing until it has seen this many of each kind.
pub const MIN_TRAINING: i64 = 10;

/// Distinct tokens of a message: words of the subject (marked) and body,
/// the sender's domain and a few header hints.
pub fn tokens(raw: &[u8]) -> HashSet<String> {
    let mut out = HashSet::new();
    let Some(p) = crate::mime::parse(raw) else { return out };
    let add_words = |text: &str, prefix: &str, out: &mut HashSet<String>| {
        for w in crate::search::normalize(text).split(|c: char| !c.is_alphanumeric() && c != '$' && c != '\'') {
            let n = w.chars().count();
            if (2..=30).contains(&n) && !w.chars().all(|c| c.is_ascii_digit()) {
                out.insert(format!("{prefix}{w}"));
            }
            if out.len() > 3000 {
                return;
            }
        }
    };
    add_words(&p.subject, "s:", &mut out);
    let body = p.text.clone().unwrap_or_else(|| p.html.as_deref().map(crate::html::to_text).unwrap_or_default());
    add_words(&crate::util::ellipsize(&body, 20_000), "", &mut out);
    if let Some(f) = &p.from {
        out.insert(format!("from:{}", crate::util::domain_of(&f.email)));
        add_words(&f.name, "n:", &mut out);
    }
    if p.html.is_some() && p.text.is_none() {
        out.insert("h:html-only".into());
    }
    let from_domain = p.from.as_ref().map(|f| crate::util::domain_of(&f.email)).unwrap_or_default();
    if p.auth_unverified.trust(&from_domain) == crate::mime::Trust::Failed {
        out.insert("h:auth-failed".into());
    }
    out
}

fn counts(store: &Store) -> (i64, i64) {
    let g = |k: &str| store.get_meta(k).and_then(|v| v.parse().ok()).unwrap_or(0i64);
    (g("junk:nspam"), g("junk:nham"))
}

/// Learns from one message. Re-training the same message the other way
/// (a correction) is handled by the caller marking it again.
pub fn train(store: &Store, raw: &[u8], spam: bool) {
    let toks = tokens(raw);
    if toks.is_empty() {
        return;
    }
    let col = if spam { "spam" } else { "ham" };
    let _ = store.conn.execute_batch("BEGIN");
    for t in &toks {
        let _ = store.conn.execute(
            &format!("INSERT INTO junk_tokens(token, {col}) VALUES(?1, 1) ON CONFLICT(token) DO UPDATE SET {col}={col}+1"),
            [t],
        );
    }
    let _ = store.conn.execute_batch("COMMIT");
    let (s, h) = counts(store);
    let key = if spam { "junk:nspam" } else { "junk:nham" };
    let _ = store.set_meta(key, &(if spam { s + 1 } else { h + 1 }).to_string());
}

/// The probability that a message is junk, or `None` while the filter has
/// too little training.
pub fn score(store: &Store, raw: &[u8]) -> Option<f64> {
    let (nspam, nham) = counts(store);
    if nspam < MIN_TRAINING || nham < MIN_TRAINING {
        return None;
    }
    let mut probs: Vec<f64> = Vec::new();
    let mut st = store.conn.prepare_cached("SELECT spam, ham FROM junk_tokens WHERE token=?").ok()?;
    for t in tokens(raw) {
        let Ok((s, h)) = st.query_row([&t], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))) else { continue };
        if s + h < 3 {
            continue;
        }
        let ps = (s as f64 / nspam as f64).min(1.0);
        let ph = (2.0 * h as f64 / nham as f64).min(1.0);
        let p = (ps / (ps + ph)).clamp(0.01, 0.99);
        probs.push(p);
    }
    if probs.is_empty() {
        return Some(0.5);
    }
    // The 15 most telling tokens.
    probs.sort_by(|a, b| (b - 0.5).abs().partial_cmp(&(a - 0.5).abs()).unwrap_or(std::cmp::Ordering::Equal));
    probs.truncate(15);
    let (mut a, mut b) = (0f64, 0f64);
    for p in probs {
        a += p.ln();
        b += (1.0 - p).ln();
    }
    Some(1.0 / (1.0 + (b - a).exp()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mail(from: &str, subject: &str, body: &str) -> Vec<u8> {
        format!("From: {from}\r\nSubject: {subject}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{body}\r\n").into_bytes()
    }

    #[test]
    fn learns_spam_and_ham_in_several_scripts() {
        let s = Store::open_temp("junk").unwrap();
        assert_eq!(score(&s, &mail("a@example.test", "x", "y")), None, "untrained");
        for i in 0..12 {
            train(&s, &mail(&format!("win{i}@prize.example.test"), "You won a prize", &format!("Claim your free prize now, click here to win money {i}. خەڵاتی بەخۆڕایی")), true);
            train(&s, &mail("bob@example.test", &format!("Meeting notes {i}"), "Here are the notes from the project meeting. کۆبوونەوەی پرۆژە"), false);
        }
        let spam = score(&s, &mail("x@prize.example.test", "Free prize", "click here to claim your free money")).unwrap();
        let ham = score(&s, &mail("bob@example.test", "Project meeting", "notes from the meeting")).unwrap();
        assert!(spam > THRESHOLD, "spam {spam}");
        assert!(ham < 0.5, "ham {ham}");
        let kurdish = score(&s, &mail("z@other.example.test", "سڵاو", "خەڵاتی بەخۆڕایی")).unwrap();
        assert!(kurdish > 0.5, "kurdish spam words count {kurdish}");
    }
}
