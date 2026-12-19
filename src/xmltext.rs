//! Collects the text between two pieces of markup the way older quick-xml
//! versions handed it over: one run, entity and character references
//! resolved, XML whitespace trimmed at both ends.
//!
//! Since quick-xml 0.38 a reference such as `&amp;` arrives as its own
//! `Event::GeneralRef` between `Event::Text` pieces, so trimming each piece
//! (the reader's `trim_text`) would eat the spaces around it ("a &amp; b"
//! would become "a&b"). The parsers therefore read with `trim_text(false)`,
//! feed every `Text` and `GeneralRef` into a [`TextRun`], and take the run
//! with [`TextRun::take`] before any other event.

use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesRef, BytesText};

fn is_xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// The text gathered since the last piece of markup.
#[derive(Default)]
pub(crate) struct TextRun {
    text: String,
    /// Whether the run starts with a `Text` piece (so its start may be
    /// trimmed; text from references was never trimmed).
    trim_start_ok: bool,
    /// Whether the run ends with a `Text` piece (so its end may be trimmed).
    ends_with_text: bool,
    started: bool,
}

impl TextRun {
    /// Adds a `Text` piece; `None` when it is not valid in the document's
    /// encoding.
    pub(crate) fn push_text(&mut self, t: &BytesText) -> Option<()> {
        let s = t.decode().ok()?;
        if !self.started {
            self.started = true;
            self.trim_start_ok = true;
        }
        self.text.push_str(&s);
        self.ends_with_text = true;
        Some(())
    }

    /// Adds a `GeneralRef` piece: a character reference or one of the five
    /// predefined entities. `None` for anything else (unknown entities were
    /// an error before as well).
    pub(crate) fn push_ref(&mut self, r: &BytesRef) -> Option<()> {
        let resolved = match r.resolve_char_ref().ok()? {
            Some(c) => c.to_string(),
            None => resolve_predefined_entity(&r.decode().ok()?)?.to_string(),
        };
        if !self.started {
            self.started = true;
            self.trim_start_ok = false;
        }
        self.text.push_str(&resolved);
        self.ends_with_text = false;
        Some(())
    }

    /// Adds a reference that could not be resolved as it was written
    /// (`&name;`).
    pub(crate) fn push_unresolved(&mut self, r: &BytesRef) {
        if !self.started {
            self.started = true;
            self.trim_start_ok = false;
        }
        self.text.push('&');
        self.text.push_str(&String::from_utf8_lossy(r));
        self.text.push(';');
        self.ends_with_text = false;
    }

    /// Takes the run, trimmed, leaving an empty run; `None` when there was no
    /// text (or only whitespace).
    pub(crate) fn take(&mut self) -> Option<String> {
        let mut s: &str = &self.text;
        if self.trim_start_ok {
            s = s.trim_start_matches(is_xml_space);
        }
        if self.ends_with_text {
            s = s.trim_end_matches(is_xml_space);
        }
        let out = (!s.is_empty()).then(|| s.to_string());
        *self = TextRun::default();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::TextRun;
    use quick_xml::events::Event;

    fn texts(xml: &str) -> Vec<String> {
        let mut r = quick_xml::Reader::from_str(xml);
        let mut run = TextRun::default();
        let mut out = Vec::new();
        loop {
            match r.read_event().unwrap() {
                Event::Text(t) => run.push_text(&t).unwrap(),
                Event::GeneralRef(g) => run.push_ref(&g).unwrap(),
                Event::Eof => break,
                _ => out.extend(run.take()),
            }
        }
        out.extend(run.take());
        out
    }

    #[test]
    fn references_keep_their_spaces() {
        assert_eq!(texts("<a>  x &amp; y  </a>"), vec!["x & y"]);
        assert_eq!(texts("<a>&lt;b&gt;&#65;&#x42;</a>"), vec!["<b>AB"]);
        assert_eq!(texts("<a>\n  <b> one </b>\n</a>"), vec!["one"]);
        assert_eq!(texts("<a>&#32;x&#32;</a>"), vec![" x "]);
    }

    #[test]
    fn unknown_entity_is_an_error() {
        let mut r = quick_xml::Reader::from_str("<a>&nope;</a>");
        let mut run = TextRun::default();
        r.read_event().unwrap();
        let Event::GeneralRef(g) = r.read_event().unwrap() else { panic!() };
        assert!(run.push_ref(&g).is_none());
    }
}
