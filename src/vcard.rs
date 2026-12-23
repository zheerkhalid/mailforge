//! Contacts: the address-book model, vCard (2.1, 3.0, 4.0) reading and
//! vCard 3.0 writing, and CSV import/export compatible with the files that
//! Outlook, Google Contacts, Thunderbird and spreadsheet apps produce.
//!
//! Every reader here is tolerant: malformed input yields fewer contacts,
//! never a panic.

use base64::Engine as _;

/// One person (or organisation) in the address book.
///
/// Multi-valued data (emails, phones) is kept in order of preference; the
/// first email is the one used when composing.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Contact {
    /// Stable identifier (vCard `UID`); generated when the source has none.
    pub uid: String,
    /// Display name (vCard `FN`).
    pub full_name: String,
    /// Given (first) name.
    pub given: String,
    /// Family (last) name.
    pub family: String,
    /// Email addresses, preferred first.
    pub emails: Vec<String>,
    /// Telephone numbers, preferred first.
    pub phones: Vec<String>,
    /// Organisation / company.
    pub org: String,
    /// Job title.
    pub title: String,
    /// Free-form note; may contain newlines.
    pub note: String,
    /// Birthday as written in the source (usually `YYYY-MM-DD` or `YYYYMMDD`).
    pub birthday: String,
    /// Postal address on one line, parts separated by ", ".
    pub address: String,
    /// Home page.
    pub url: String,
}

impl Contact {
    /// The name to show: full name, else given + family, else organisation,
    /// else the first email.
    pub fn display_name(&self) -> String {
        if !self.full_name.trim().is_empty() {
            return self.full_name.trim().to_string();
        }
        let joined = join_name(&self.given, &self.family);
        if !joined.is_empty() {
            return joined;
        }
        if !self.org.trim().is_empty() {
            return self.org.trim().to_string();
        }
        self.emails.first().cloned().unwrap_or_default()
    }
}

fn join_name(given: &str, family: &str) -> String {
    let parts: Vec<&str> = [given.trim(), family.trim()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    parts.join(" ")
}

fn new_uid() -> String {
    let h = crate::util::random_hex(16);
    // Shape it like a UUID so other clients are happy with it.
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

// ---------------------------------------------------------------------------
// Content lines (shared with the iCalendar reader)
// ---------------------------------------------------------------------------

/// A parsed `NAME;PARAM=VALUE:value` line. The name and parameter names are
/// upper-cased; a group prefix (`item1.EMAIL`) is removed; parameter values
/// keep their case with surrounding quotes removed. vCard 2.1 bare parameters
/// (`TEL;HOME;VOICE:`) become `TYPE=...`, and bare `QUOTED-PRINTABLE`/`BASE64`
/// become `ENCODING=...`.
pub(crate) struct ContentLine {
    pub name: String,
    pub params: Vec<(String, String)>,
    pub value: String,
}

impl ContentLine {
    /// First value of a parameter (case-insensitive name).
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Splits one unfolded content line. Returns `None` for lines without a
/// name or a colon.
pub(crate) fn parse_content_line(line: &str) -> Option<ContentLine> {
    // Find the colon that ends the name+params part, ignoring colons inside
    // double-quoted parameter values.
    let mut in_quotes = false;
    let mut colon = None;
    for (i, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let colon = colon?;
    let head = &line[..colon];
    let value = line[colon + 1..].to_string();

    // Split head on ';' outside quotes.
    let mut pieces = Vec::new();
    let mut cur = String::new();
    in_quotes = false;
    for ch in head.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            ';' if !in_quotes => pieces.push(std::mem::take(&mut cur)),
            _ => cur.push(ch),
        }
    }
    pieces.push(cur);
    let mut it = pieces.into_iter();
    let raw_name = it.next()?.trim().to_string();
    let name = match raw_name.rfind('.') {
        Some(p) => raw_name[p + 1..].to_string(),
        None => raw_name,
    }
    .to_ascii_uppercase();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return None;
    }
    let mut params = Vec::new();
    for p in it {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        match p.find('=') {
            Some(eq) => {
                let k = p[..eq].trim().to_ascii_uppercase();
                let v = p[eq + 1..].trim();
                // Comma-separated lists stay together; strip quotes.
                let v = v.trim_matches('"').to_string();
                params.push((k, v));
            }
            None => {
                let up = p.to_ascii_uppercase();
                match up.as_str() {
                    "QUOTED-PRINTABLE" | "BASE64" | "B" | "8BIT" | "7BIT" => {
                        params.push(("ENCODING".into(), up))
                    }
                    _ => params.push(("TYPE".into(), p.to_string())),
                }
            }
        }
    }
    Some(ContentLine { name, params, value })
}

/// Undoes RFC 5545 / RFC 6350 line folding (CRLF or LF followed by a space or
/// tab). When `qp_soft_breaks` is set, a line belonging to a
/// QUOTED-PRINTABLE property that ends in `=` is joined with the next line
/// too (vCard 2.1).
pub(crate) fn unfold(text: &str, qp_soft_breaks: bool) -> Vec<String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out: Vec<String> = Vec::new();
    let mut qp_open = false;
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if qp_open {
            if let Some(last) = out.last_mut() {
                last.pop(); // the '=' of the soft break
                last.push_str(line);
                qp_open = qp_soft_breaks && is_qp_line(last) && last.ends_with('=');
                continue;
            }
        }
        if (line.starts_with(' ') || line.starts_with('\t')) && !out.is_empty() {
            if let Some(last) = out.last_mut() {
                last.push_str(&line[1..]);
                qp_open = qp_soft_breaks && is_qp_line(last) && last.ends_with('=');
            }
            continue;
        }
        out.push(line.to_string());
        qp_open = qp_soft_breaks && is_qp_line(line) && line.ends_with('=');
    }
    out.retain(|l| !l.trim().is_empty());
    out
}

fn is_qp_line(line: &str) -> bool {
    match line.find(':') {
        Some(c) => line[..c].to_ascii_uppercase().contains("QUOTED-PRINTABLE"),
        None => false,
    }
}

/// Folds one content line to at most 75 octets per physical line, never
/// splitting a UTF-8 sequence, and ends it with CRLF.
pub(crate) fn fold_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len() + line.len() / 70 * 3 + 2);
    let mut rest = line;
    let mut limit = 75;
    loop {
        if rest.len() <= limit {
            out.push_str(rest);
            out.push_str("\r\n");
            return out;
        }
        let mut cut = limit;
        while cut > 0 && !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut == 0 {
            // Cannot happen with limit >= 4, but never loop forever.
            cut = rest.chars().next().map(|c| c.len_utf8()).unwrap_or(rest.len());
        }
        out.push_str(&rest[..cut]);
        out.push_str("\r\n ");
        rest = &rest[cut..];
        limit = 74; // the leading space counts
    }
}

/// Escapes a TEXT value (backslash, comma, semicolon, newline).
pub(crate) fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            ',' => out.push_str("\\,"),
            ';' => out.push_str("\\;"),
            '\r' => {
                if chars.peek() != Some(&'\n') {
                    out.push_str("\\n");
                }
            }
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

/// Reverses [`escape_text`]; unknown escapes keep the escaped character.
pub(crate) fn unescape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(o) => out.push(o),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Splits a structured value on unescaped `;`, unescaping each component.
fn split_components(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                cur.push('\\');
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            ';' => parts.push(unescape_text(&std::mem::take(&mut cur))),
            _ => cur.push(c),
        }
    }
    parts.push(unescape_text(&cur));
    parts
}

fn decode_quoted_printable(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'=' {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (
                b.get(i + 1).and_then(|&c| hex(c)),
                b.get(i + 2).and_then(|&c| hex(c)),
            ) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
            if i + 1 == b.len() {
                // Trailing soft break.
                i += 1;
                continue;
            }
            out.push(b'=');
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn bytes_to_string(bytes: Vec<u8>, charset: Option<&str>) -> String {
    let latin = |b: &[u8]| b.iter().map(|&c| c as char).collect::<String>();
    match charset.map(|c| c.to_ascii_uppercase()) {
        Some(cs) if cs.contains("8859-1") || cs.contains("1252") || cs == "LATIN1" => {
            latin(&bytes)
        }
        _ => match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => latin(e.as_bytes()),
        },
    }
}

/// The value of a line with any ENCODING undone (QP or base64), still
/// escaped as vCard text.
fn decoded_value(cl: &ContentLine) -> String {
    let enc = cl.param("ENCODING").unwrap_or("").to_ascii_uppercase();
    if enc == "QUOTED-PRINTABLE" {
        bytes_to_string(decode_quoted_printable(&cl.value), cl.param("CHARSET"))
    } else if enc == "B" || enc == "BASE64" {
        let cleaned: String = cl.value.chars().filter(|c| !c.is_whitespace()).collect();
        match base64::engine::general_purpose::STANDARD.decode(cleaned.as_bytes()) {
            Ok(b) => bytes_to_string(b, cl.param("CHARSET")),
            Err(_) => String::new(),
        }
    } else {
        cl.value.clone()
    }
}

fn strip_scheme(v: &str, scheme: &str) -> String {
    let v = v.trim();
    match v.get(..scheme.len()) {
        Some(s) if s.eq_ignore_ascii_case(scheme) => v[scheme.len()..].trim().to_string(),
        _ => v.to_string(),
    }
}

fn has_pref(cl: &ContentLine) -> bool {
    cl.params.iter().any(|(k, v)| {
        (k == "TYPE" && v.split(',').any(|t| t.trim().eq_ignore_ascii_case("pref")))
            || (k == "PREF" && v.trim() == "1")
    })
}

// ---------------------------------------------------------------------------
// vCard reading
// ---------------------------------------------------------------------------

/// Reads every vCard in `text` (versions 2.1, 3.0 and 4.0, any number per
/// file). Lines outside `BEGIN:VCARD`/`END:VCARD`, unknown properties and
/// binary data such as `PHOTO` are ignored. A card without `FN` gets its
/// name from `N`; a card without `UID` gets a fresh one. Cards with neither
/// a name nor an email nor a phone are dropped.
pub fn parse_vcards(text: &str) -> Vec<Contact> {
    let mut out = Vec::new();
    let mut cur: Option<(Contact, bool, bool)> = None; // (contact, email pref seen, phone pref seen)
    for line in unfold(text, true) {
        let Some(cl) = parse_content_line(&line) else {
            continue;
        };
        match cl.name.as_str() {
            "BEGIN" if cl.value.trim().eq_ignore_ascii_case("VCARD") => {
                if let Some((c, _, _)) = cur.take() {
                    push_card(&mut out, c); // missing END: keep what we have
                }
                cur = Some((Contact::default(), false, false));
            }
            "END" if cl.value.trim().eq_ignore_ascii_case("VCARD") => {
                if let Some((c, _, _)) = cur.take() {
                    push_card(&mut out, c);
                }
            }
            _ => {
                if let Some((c, epref, ppref)) = cur.as_mut() {
                    apply_property(c, &cl, epref, ppref);
                }
            }
        }
    }
    if let Some((c, _, _)) = cur.take() {
        push_card(&mut out, c);
    }
    out
}

fn push_card(out: &mut Vec<Contact>, mut c: Contact) {
    if c.full_name.trim().is_empty() {
        c.full_name = join_name(&c.given, &c.family);
    }
    if c.full_name.is_empty() && c.emails.is_empty() && c.phones.is_empty() && c.org.is_empty()
    {
        return;
    }
    if c.uid.trim().is_empty() {
        c.uid = new_uid();
    }
    out.push(c);
}

fn apply_property(c: &mut Contact, cl: &ContentLine, epref: &mut bool, ppref: &mut bool) {
    let raw = decoded_value(cl);
    let text = || unescape_text(&raw).trim().to_string();
    match cl.name.as_str() {
        "UID" => c.uid = strip_scheme(&text(), "urn:uuid:"),
        "FN" => c.full_name = text(),
        "N" => {
            let parts = split_components(&raw);
            let get = |i: usize| parts.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
            c.family = get(0);
            let mut given = get(1);
            let middle = get(2);
            if !middle.is_empty() {
                given = join_name(&given, &middle);
            }
            c.given = given;
        }
        "EMAIL" => {
            let v = strip_scheme(&text(), "mailto:");
            if v.is_empty() || c.emails.iter().any(|e| e.eq_ignore_ascii_case(&v)) {
                return;
            }
            if has_pref(cl) && !*epref {
                *epref = true;
                c.emails.insert(0, v);
            } else {
                c.emails.push(v);
            }
        }
        "TEL" => {
            let v = strip_scheme(&text(), "tel:");
            if v.is_empty() || c.phones.contains(&v) {
                return;
            }
            if has_pref(cl) && !*ppref {
                *ppref = true;
                c.phones.insert(0, v);
            } else {
                c.phones.push(v);
            }
        }
        "ORG" => {
            let parts: Vec<String> = split_components(&raw)
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            c.org = parts.join(", ");
        }
        "TITLE" => c.title = text(),
        "NOTE" => {
            let t = text();
            if c.note.is_empty() {
                c.note = t;
            } else if !t.is_empty() {
                c.note.push('\n');
                c.note.push_str(&t);
            }
        }
        "BDAY" => c.birthday = text(),
        "ADR" if c.address.is_empty() => {
            let parts: Vec<String> = split_components(&raw)
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            c.address = parts.join(", ");
        }
        "URL" if c.url.is_empty() => c.url = text(),
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// vCard writing
// ---------------------------------------------------------------------------

/// Writes one contact as a vCard 3.0 with CRLF line ends, lines folded at
/// 75 octets (never inside a UTF-8 sequence) and text properly escaped.
pub fn write_vcard(c: &Contact) -> String {
    let mut out = String::new();
    let mut line = |s: String| out.push_str(&fold_line(&s));
    line("BEGIN:VCARD".into());
    line("VERSION:3.0".into());
    let uid = if c.uid.trim().is_empty() { new_uid() } else { c.uid.trim().to_string() };
    line(format!("UID:{}", escape_text(&uid)));
    let fn_ = c.display_name();
    line(format!("FN:{}", escape_text(&fn_)));
    line(format!("N:{};{};;;", escape_text(c.family.trim()), escape_text(c.given.trim())));
    for (i, e) in c.emails.iter().filter(|e| !e.trim().is_empty()).enumerate() {
        let ty = if i == 0 { "INTERNET,PREF" } else { "INTERNET" };
        line(format!("EMAIL;TYPE={ty}:{}", escape_text(e.trim())));
    }
    for p in c.phones.iter().filter(|p| !p.trim().is_empty()) {
        line(format!("TEL:{}", escape_text(p.trim())));
    }
    if !c.org.trim().is_empty() {
        line(format!("ORG:{}", escape_text(c.org.trim())));
    }
    if !c.title.trim().is_empty() {
        line(format!("TITLE:{}", escape_text(c.title.trim())));
    }
    if !c.note.is_empty() {
        line(format!("NOTE:{}", escape_text(&c.note)));
    }
    if !c.birthday.trim().is_empty() {
        line(format!("BDAY:{}", escape_text(c.birthday.trim())));
    }
    if !c.address.trim().is_empty() {
        line(format!("ADR:;;{};;;;", escape_text(c.address.trim())));
    }
    if !c.url.trim().is_empty() {
        let u: String = c.url.trim().chars().filter(|&ch| ch != '\r' && ch != '\n').collect();
        line(format!("URL:{u}"));
    }
    line("END:VCARD".into());
    out
}

/// Writes several contacts one after another (a `.vcf` address book).
pub fn write_vcards(cs: &[Contact]) -> String {
    cs.iter().map(write_vcard).collect()
}

// ---------------------------------------------------------------------------
// CSV
// ---------------------------------------------------------------------------

/// Splits CSV text into records following RFC 4180 (quoted fields may hold
/// the delimiter, line breaks and doubled quotes). Tolerates LF-only lines
/// and stray quotes.
fn csv_records(text: &str, delim: char) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut field_started = false; // anything seen in this field
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if !field_started => {
                in_quotes = true;
                field_started = true;
            }
            c if c == delim => {
                record.push(std::mem::take(&mut field));
                field_started = false;
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
                field_started = false;
            }
            '\n' => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
                field_started = false;
            }
            _ => {
                field.push(c);
                field_started = true;
            }
        }
    }
    if field_started || !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    records
}

/// Picks the delimiter that occurs most often in the header line (outside
/// quotes); comma wins ties.
fn detect_delimiter(text: &str) -> char {
    let mut counts = [(',', 0usize), (';', 0), ('\t', 0)];
    let mut in_quotes = false;
    for c in text.chars() {
        match c {
            '"' => in_quotes = !in_quotes,
            '\n' | '\r' if !in_quotes => break,
            _ if !in_quotes => {
                for (d, n) in counts.iter_mut() {
                    if *d == c {
                        *n += 1;
                    }
                }
            }
            _ => {}
        }
    }
    let mut best = counts[0];
    for &(d, n) in &counts[1..] {
        if n > best.1 {
            best = (d, n);
        }
    }
    best.0
}

#[derive(Clone, Copy, PartialEq)]
enum Col {
    Name,
    Given,
    Middle,
    Family,
    Email,
    Phone,
    Org,
    Title,
    Note,
    Birthday,
    Url,
    Address,
    Ignore,
}

fn classify_header(h: &str) -> Col {
    let h = h.trim().trim_matches('"').trim().to_lowercase();
    match h.as_str() {
        "name" | "display name" | "full name" | "displayname" | "fullname" => Col::Name,
        "first name" | "given name" | "firstname" | "givenname" => Col::Given,
        "middle name" | "additional name" => Col::Middle,
        "last name" | "family name" | "surname" | "lastname" | "familyname" => Col::Family,
        "e-mail address" | "email" | "e-mail" | "primary email" | "email address"
        | "e-mail 1 - value" | "e-mail 2 address" | "secondary email" | "e-mail 2 - value"
        | "email 2" | "e-mail 2" | "e-mail 3 address" | "e-mail 3 - value" | "email 3" => {
            Col::Email
        }
        "phone" | "mobile phone" | "business phone" | "home phone" | "phone 1 - value"
        | "phone 2 - value" | "phone 3 - value" | "mobile" | "mobile number" | "work phone"
        | "phone number" | "telephone" | "cell phone" | "business phone 2" | "home phone 2" => {
            Col::Phone
        }
        "company" | "organization" | "organisation" | "organization 1 - name" => Col::Org,
        "job title" | "title" | "organization 1 - title" => Col::Title,
        "notes" | "note" => Col::Note,
        "birthday" => Col::Birthday,
        "web page" | "website" | "website 1 - value" | "web page 1" => Col::Url,
        "home address" | "business address" | "address" | "address 1 - formatted" => {
            Col::Address
        }
        _ => Col::Ignore,
    }
}

/// Reads contacts from a CSV export (Outlook, Google, Thunderbird, Apple,
/// spreadsheets). Handles a UTF-8 BOM, RFC 4180 quoting, and `,`, `;` or
/// tab as the delimiter. Columns are matched by header name,
/// case-insensitively. Rows with neither an email nor a name are skipped.
/// Google's `a ::: b` multi-value cells are split.
pub fn parse_csv(text: &str) -> Vec<Contact> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let delim = detect_delimiter(text);
    let mut records = csv_records(text, delim).into_iter();
    let Some(header) = records.next() else {
        return Vec::new();
    };
    let cols: Vec<Col> = header.iter().map(|h| classify_header(h)).collect();
    if cols.iter().all(|c| *c == Col::Ignore) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for rec in records {
        let mut c = Contact::default();
        let mut middle = String::new();
        for (i, raw) in rec.iter().enumerate() {
            let v = raw.trim();
            if v.is_empty() {
                continue;
            }
            let col = cols.get(i).copied().unwrap_or(Col::Ignore);
            let set = |dst: &mut String| {
                if dst.is_empty() {
                    *dst = v.to_string();
                }
            };
            match col {
                Col::Name => set(&mut c.full_name),
                Col::Given => set(&mut c.given),
                Col::Middle => set(&mut middle),
                Col::Family => set(&mut c.family),
                Col::Email => {
                    for e in v.split(":::").map(str::trim).filter(|e| !e.is_empty()) {
                        if !c.emails.iter().any(|x| x.eq_ignore_ascii_case(e)) {
                            c.emails.push(e.to_string());
                        }
                    }
                }
                Col::Phone => {
                    for p in v.split(":::").map(str::trim).filter(|p| !p.is_empty()) {
                        if !c.phones.iter().any(|x| x == p) {
                            c.phones.push(p.to_string());
                        }
                    }
                }
                Col::Org => set(&mut c.org),
                Col::Title => set(&mut c.title),
                Col::Note => set(&mut c.note),
                Col::Birthday => set(&mut c.birthday),
                Col::Url => set(&mut c.url),
                Col::Address => set(&mut c.address),
                Col::Ignore => {}
            }
        }
        if !middle.is_empty() {
            c.given = join_name(&c.given, &middle);
        }
        if c.full_name.is_empty() {
            c.full_name = join_name(&c.given, &c.family);
        }
        if c.full_name.is_empty() && c.emails.is_empty() {
            continue;
        }
        c.uid = new_uid();
        out.push(c);
    }
    out
}

fn csv_field(s: &str) -> String {
    let needs = s.contains([',', '"', '\n', '\r', ';', '\t'])
        || s.starts_with(' ')
        || s.ends_with(' ');
    if needs {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Writes contacts as CSV with the header
/// `Name,First Name,Last Name,Email,Email 2,Phone,Organization,Title,Notes`,
/// CRLF line ends and a UTF-8 BOM so spreadsheet apps show non-Latin text
/// (Kurdish, Arabic…) correctly. Extra emails go into `Email 2` and extra
/// phones are joined with ` ::: `; [`parse_csv`] splits both back.
pub fn write_csv(cs: &[Contact]) -> String {
    let mut out = String::from("\u{feff}Name,First Name,Last Name,Email,Email 2,Phone,Organization,Title,Notes\r\n");
    for c in cs {
        let email2 = c.emails.iter().skip(1).cloned().collect::<Vec<_>>().join(" ::: ");
        let fields = [
            c.display_name(),
            c.given.clone(),
            c.family.clone(),
            c.emails.first().cloned().unwrap_or_default(),
            email2,
            c.phones.join(" ::: "),
            c.org.clone(),
            c.title.clone(),
            c.note.clone(),
        ];
        let row: Vec<String> = fields.iter().map(|f| csv_field(f)).collect();
        out.push_str(&row.join(","));
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Contact {
        Contact {
            uid: "11111111-2222-3333-4444-555555555555".into(),
            full_name: "ژیار ئەحمەد".into(),
            given: "ژیار".into(),
            family: "ئەحمەد".into(),
            emails: vec!["zhyar@example.test".into(), "zh.home@example.test".into()],
            phones: vec!["+964 750 000 0000".into(), "+44 20 0000 0000".into()],
            org: "Example; Ltd, Kurdistan".into(),
            title: "Engineer".into(),
            note: "Line one, with comma\nLine two; semicolon \\ backslash\nسارا علي دەڵێت سڵاو. ".repeat(3).trim_end().to_string(),
            birthday: "1990-05-17".into(),
            address: "1 Example Road, Hewlêr, Kurdistan".into(),
            url: "https://example.test/~zhyar".into(),
        }
    }

    #[test]
    fn vcard_round_trip_utf8_and_folding() {
        let c = sample();
        let text = write_vcard(&c);
        assert!(text.starts_with("BEGIN:VCARD\r\nVERSION:3.0\r\n"));
        assert!(text.ends_with("END:VCARD\r\n"));
        for l in text.split("\r\n") {
            assert!(l.len() <= 75, "line too long: {l:?} ({})", l.len());
        }
        // Every physical line is valid UTF-8 by itself (no split sequences).
        for l in text.as_bytes().split(|&b| b == b'\n') {
            assert!(std::str::from_utf8(l).is_ok());
        }
        assert!(text.contains("ORG:Example\\; Ltd\\, Kurdistan"));
        let back = parse_vcards(&text);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0], c);
    }

    #[test]
    fn several_vcards_and_versions() {
        let text = "garbage line\r\n\
BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Alice Example\r\nN:Example;Alice;;;\r\n\
EMAIL;TYPE=work:alice@work.example.test\r\nEMAIL;PREF=1:alice@example.test\r\n\
TEL;VALUE=uri;TYPE=cell:tel:+1-555-0100\r\nUID:urn:uuid:abc-123\r\n\
PHOTO;ENCODING=b;TYPE=JPEG:/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDA\r\n sLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/\r\n\
END:VCARD\r\n\
BEGIN:VCARD\nVERSION:3.0\nN:علي;سارا;;;\nitem1.EMAIL;TYPE=INTERNET:sara@example.test\nitem1.X-ABLabel:other\nNOTE:Hello\\, world\\nsecond line\nADR;TYPE=HOME:;;12 Street;Town;;;Iraq\nEND:VCARD\n\
BEGIN:VCARD\nVERSION:3.0\nX-ONLY:nothing\nEND:VCARD\n\
BEGIN:VCARD\nVERSION:3.0\nFN:Bob Ex\n ample\nEMAIL:bob@example.test\n";
        let cs = parse_vcards(text);
        assert_eq!(cs.len(), 3, "{cs:?}");
        assert_eq!(cs[0].full_name, "Alice Example");
        assert_eq!(cs[0].emails, vec!["alice@example.test", "alice@work.example.test"]);
        assert_eq!(cs[0].phones, vec!["+1-555-0100"]);
        assert_eq!(cs[0].uid, "abc-123");
        assert_eq!(cs[1].full_name, "سارا علي");
        assert_eq!(cs[1].given, "سارا");
        assert_eq!(cs[1].family, "علي");
        assert_eq!(cs[1].note, "Hello, world\nsecond line");
        assert_eq!(cs[1].address, "12 Street, Town, Iraq");
        assert!(!cs[1].uid.is_empty());
        assert_eq!(cs[2].full_name, "Bob Example");
        assert_eq!(cs[2].emails, vec!["bob@example.test"]);
    }

    #[test]
    fn vcard21_quoted_printable() {
        // "ژیار ئەحمەد" in QP with a soft line break in the middle of the note.
        let name_qp: String = "ژیار ئەحمەد"
            .bytes()
            .map(|b| format!("={b:02X}"))
            .collect();
        let text = format!(
            "BEGIN:VCARD\r\nVERSION:2.1\r\nN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:;{name_qp};;;\r\n\
FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:{name_qp}\r\n\
NOTE;ENCODING=QUOTED-PRINTABLE;CHARSET=UTF-8:First=0D=0Aline two is long and =\r\ncontinues here=3D ok\r\n\
TEL;HOME;VOICE:+964 750 111 2222\r\nEMAIL;INTERNET;PREF:zhyar@example.test\r\n\
ORG;CHARSET=ISO-8859-1;QUOTED-PRINTABLE:Caf=E9 Example\r\nEND:VCARD\r\n"
        );
        let cs = parse_vcards(&text);
        assert_eq!(cs.len(), 1);
        let c = &cs[0];
        assert_eq!(c.full_name, "ژیار ئەحمەد");
        assert_eq!(c.given, "ژیار ئەحمەد");
        assert_eq!(c.note, "First\r\nline two is long and continues here= ok");
        assert_eq!(c.phones, vec!["+964 750 111 2222"]);
        assert_eq!(c.emails, vec!["zhyar@example.test"]);
        assert_eq!(c.org, "Café Example");
    }

    #[test]
    fn vcard_garbage_does_not_panic() {
        for s in [
            "",
            "BEGIN:VCARD",
            ":::;;;\n\n\r\n",
            "BEGIN:VCARD\nN;ENCODING=QUOTED-PRINTABLE:=\nEND:VCARD",
            "BEGIN:VCARD\nEMAIL;ENCODING=b:!!!notbase64\nFN:=E9=\nEND:VCARD",
            "END:VCARD\nBEGIN:VCARD\nFN:\"quoted:colon\nEND:VCARD",
            "\u{feff}BEGIN:VCARD\n \n\tEND:VCARD",
        ] {
            let _ = parse_vcards(s);
        }
        assert!(parse_vcards("hello world\nnot a card").is_empty());
    }

    #[test]
    fn fold_never_splits_utf8() {
        let line = format!("NOTE:{}", "ئە".repeat(100));
        let folded = fold_line(&line);
        for l in folded.split("\r\n") {
            assert!(l.len() <= 75);
        }
        let back = unfold(&folded, false);
        assert_eq!(back, vec![line]);
    }

    #[test]
    fn csv_outlook_export() {
        let text = "\u{feff}First Name,Middle Name,Last Name,Title,Company,E-mail Address,E-mail 2 Address,Mobile Phone,Business Phone,Notes,Birthday,Web Page\r\n\
ژیار,,ئەحمەد,Dr.,\"Example, Inc.\",zhyar@example.test,zh2@example.test,+964 750 000 0000,,\"Multi\r\nline \"\"quoted\"\" note\",1990-05-17,https://example.test\r\n\
,,,,,,,,,,,\r\n\
Bob,,Example,,,,,,+1 555 0100,,,\r\n\
,,,,Nameless Co,,,,,,,\r\n";
        let cs = parse_csv(text);
        assert_eq!(cs.len(), 2);
        assert_eq!(cs[0].full_name, "ژیار ئەحمەد");
        assert_eq!(cs[0].org, "Example, Inc.");
        assert_eq!(cs[0].emails, vec!["zhyar@example.test", "zh2@example.test"]);
        assert_eq!(cs[0].note, "Multi\r\nline \"quoted\" note");
        assert_eq!(cs[0].title, "Dr.");
        assert_eq!(cs[0].url, "https://example.test");
        assert_eq!(cs[1].full_name, "Bob Example");
        assert_eq!(cs[1].phones, vec!["+1 555 0100"]);
    }

    #[test]
    fn csv_google_semicolon_and_tab() {
        let google = "Name;Given Name;Family Name;E-mail 1 - Value;Phone 1 - Value;Organization 1 - Name\n\
سارا علي;سارا;علي;sara@example.test ::: sara2@example.test;+964 1;Org\n";
        let cs = parse_csv(google);
        assert_eq!(cs.len(), 1);
        assert_eq!(cs[0].full_name, "سارا علي");
        assert_eq!(cs[0].emails, vec!["sara@example.test", "sara2@example.test"]);
        assert_eq!(cs[0].org, "Org");

        let tsv = "Display Name\tPrimary Email\tJob Title\nAlice Example\talice@example.test\tLead\n\tbob@example.test\t\n";
        let cs = parse_csv(tsv);
        assert_eq!(cs.len(), 2);
        assert_eq!(cs[0].title, "Lead");
        assert_eq!(cs[1].full_name, "");
        assert_eq!(cs[1].emails, vec!["bob@example.test"]);

        assert!(parse_csv("").is_empty());
        assert!(parse_csv("foo,bar\n1,2\n").is_empty());
        assert!(parse_csv("\"unterminated,quote\nName\n").is_empty());
    }

    #[test]
    fn csv_round_trip() {
        let mut a = sample();
        a.birthday.clear();
        a.address.clear();
        a.url.clear();
        let b = Contact {
            full_name: "Bob Example".into(),
            emails: vec!["bob@example.test".into()],
            ..Default::default()
        };
        let csv = write_csv(&[a.clone(), b.clone()]);
        assert!(csv.starts_with("\u{feff}Name,First Name,Last Name,Email,Email 2,Phone,Organization,Title,Notes\r\n"));
        let back = parse_csv(&csv);
        assert_eq!(back.len(), 2);
        let mut a2 = back[0].clone();
        a2.uid = a.uid.clone();
        assert_eq!(a2, a);
        assert_eq!(back[1].full_name, "Bob Example");
        assert_eq!(back[1].emails, b.emails);
    }

    #[test]
    fn values_in_other_scripts_do_not_panic() {
        assert_eq!(strip_scheme("٠٧٥٠", "tel:"), "٠٧٥٠");
        assert_eq!(strip_scheme("aسارا", "tel:"), "aسارا");
        assert_eq!(strip_scheme("TEL:+1", "tel:"), "+1");
    }
}
