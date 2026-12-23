//! Importing mail from other programs and exporting it again.
//!
//! Supported sources: mbox files (Thunderbird, Apple Mail, Gmail Takeout,
//! mutt…), folders of `.eml` files, maildir folders, and whole Thunderbird
//! profiles (which are made of mbox files and, optionally, maildir folders).
//! Export writes mboxrd files and single `.eml` files.
//!
//! Everything here streams: an mbox file is read line by line through a
//! buffered reader and handed to the caller one message at a time, so a
//! multi-gigabyte mailbox never sits in memory as a whole.
//!
//! # The mbox separator rule
//!
//! A line is taken as the start of a new message (a "From_ line") only when
//! **both** of these hold:
//!
//! 1. it is the first line of the file (blank lines before it are ignored), or
//!    the line just before it is empty (`\n` or `\r\n`); and
//! 2. it looks like a real From_ line: `From `, a sender token, then a date
//!    containing a month name, a time such as `13:04` or `13:04:05` and a
//!    four-digit year (the classic `asctime` layout, e.g.
//!    `From alice@example.test Sat Dec  5 13:04:05 2026`; Thunderbird writes
//!    `From - Sat Dec 05 13:04:05 2026`).
//!
//! Any other line beginning with `From ` (such as `From here on` in a body,
//! with or without a blank line before it) stays part of the message.
//!
//! Escaping follows mboxrd: on reading, one `>` is removed from every line
//! matching `^>+From `; on writing, one `>` is added to every line matching
//! `^>*From `. Files written in the older mboxo style read correctly as well,
//! except for the rare body line that really began with `>From `.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use crate::util;

/// One message read from another program's store.
#[derive(Clone, Debug, Default)]
pub struct ImportedMessage {
    /// Folder path components, e.g. `["Archive", "2026"]`; empty for the root.
    pub folder: Vec<String>,
    /// The message exactly as stored (RFC 5322 bytes, unescaped).
    pub raw: Vec<u8>,
    /// Already read.
    pub seen: bool,
    /// Starred / flagged.
    pub flagged: bool,
    /// Replied to.
    pub answered: bool,
    /// Marked deleted (but not yet expunged) by the old program.
    pub deleted: bool,
    /// Delivery time from the mbox From_ line (or the maildir file name), Unix seconds.
    pub date: Option<i64>,
}

/// Counts from reading one mbox file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MboxStats {
    /// Messages handed to the callback.
    pub imported: usize,
    /// Messages skipped because Thunderbird had already expunged them
    /// (`X-Mozilla-Status` bit `0x0008`; they linger until the folder is compacted).
    pub expunged: usize,
}

const XMS_READ: u32 = 0x0001;
const XMS_REPLIED: u32 = 0x0002;
const XMS_FLAGGED: u32 = 0x0004;
const XMS_EXPUNGED: u32 = 0x0008;

/// Reads an mbox file message by message and calls `f` for each one.
///
/// Returns the number of messages imported (expunged Thunderbird messages are
/// skipped and not counted; use [`read_mbox_stats`] to learn how many there
/// were). An error from `f` stops the import and is returned as is.
pub fn read_mbox(
    path: &Path,
    folder: Vec<String>,
    f: &mut dyn FnMut(ImportedMessage) -> Result<(), String>,
) -> Result<usize, String> {
    read_mbox_stats(path, folder, f).map(|s| s.imported)
}

/// Like [`read_mbox`], but also reports how many expunged messages were skipped.
pub fn read_mbox_stats(
    path: &Path,
    folder: Vec<String>,
    f: &mut dyn FnMut(ImportedMessage) -> Result<(), String>,
) -> Result<MboxStats, String> {
    let file = File::open(path)
        .map_err(|e| format!("Could not open the mailbox file {}: {e}", path.display()))?;
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut stats = MboxStats::default();
    let mut line = Vec::with_capacity(1024);
    let mut current: Option<(Vec<u8>, Option<i64>)> = None;
    let mut prev_blank = true;

    loop {
        line.clear();
        let n = reader
            .read_until(b'\n', &mut line)
            .map_err(|e| format!("Could not read the mailbox file {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        if prev_blank && line.starts_with(b"From ") {
            if let Some(date) = parse_from_line(&line) {
                if let Some((raw, d)) = current.take() {
                    finish_mbox_message(raw, d, &folder, &mut stats, f)?;
                }
                current = Some((Vec::new(), date));
                prev_blank = false;
                continue;
            }
        }
        let blank = is_blank_line(&line);
        let Some((raw, _)) = current.as_mut() else {
            if blank {
                continue;
            }
            return Err(format!(
                "{} does not look like an mbox file: it does not start with a \"From \" line.",
                path.display()
            ));
        };
        prev_blank = blank;
        // mboxrd unescaping: ">From " -> "From ", ">>From " -> ">From ".
        if line.first() == Some(&b'>') {
            let gts = line.iter().take_while(|&&b| b == b'>').count();
            if line[gts..].starts_with(b"From ") {
                raw.extend_from_slice(&line[1..]);
                continue;
            }
        }
        raw.extend_from_slice(&line);
    }
    if let Some((raw, d)) = current.take() {
        finish_mbox_message(raw, d, &folder, &mut stats, f)?;
    }
    Ok(stats)
}

fn is_blank_line(line: &[u8]) -> bool {
    line == b"\n" || line == b"\r\n"
}

fn finish_mbox_message(
    mut raw: Vec<u8>,
    date: Option<i64>,
    folder: &[String],
    stats: &mut MboxStats,
    f: &mut dyn FnMut(ImportedMessage) -> Result<(), String>,
) -> Result<(), String> {
    // Drop the one blank line that separates this message from the next.
    if raw.ends_with(b"\r\n\r\n") || raw == b"\r\n" {
        raw.truncate(raw.len() - 2);
    } else if raw.ends_with(b"\n\n") || raw == b"\n" {
        raw.truncate(raw.len() - 1);
    }
    let mut msg = ImportedMessage {
        folder: folder.to_vec(),
        date,
        ..Default::default()
    };
    let mut expunged = false;
    for (name, value) in header_fields(&raw) {
        if name.eq_ignore_ascii_case("X-Mozilla-Status") {
            if let Ok(bits) = u32::from_str_radix(value.trim(), 16) {
                msg.seen |= bits & XMS_READ != 0;
                msg.answered |= bits & XMS_REPLIED != 0;
                msg.flagged |= bits & XMS_FLAGGED != 0;
                expunged |= bits & XMS_EXPUNGED != 0;
            }
        } else if name.eq_ignore_ascii_case("Status") || name.eq_ignore_ascii_case("X-Status") {
            for c in value.trim().chars() {
                match c {
                    'R' => msg.seen = true,
                    'A' => msg.answered = true,
                    'F' => msg.flagged = true,
                    'D' => msg.deleted = true,
                    _ => {} // 'O' (old, not new) carries nothing we keep.
                }
            }
        }
    }
    if expunged {
        stats.expunged += 1;
        return Ok(());
    }
    msg.raw = raw;
    f(msg)?;
    stats.imported += 1;
    Ok(())
}

/// The unfolded header fields of a message (name, value), up to the first blank line.
fn header_fields(raw: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let text = String::from_utf8_lossy(line);
        if line[0] == b' ' || line[0] == b'\t' {
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(text.trim());
            }
            continue;
        }
        if let Some((name, value)) = text.split_once(':') {
            out.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    out
}

/// Whether `line` is a From_ line; `Some(date)` if so (the date may still be
/// unknown when it could not be pinned down exactly).
fn parse_from_line(line: &[u8]) -> Option<Option<i64>> {
    let text = std::str::from_utf8(line).ok()?;
    let rest = text.strip_prefix("From ")?.trim_end();
    let mut tokens = rest.split_whitespace();
    let sender = tokens.next()?;
    if sender.is_empty() {
        return None;
    }
    let mut month = None;
    let mut day = None;
    let mut time = None;
    let mut year = None;
    for tok in tokens {
        if month.is_none() {
            if let Some(i) = util::MONTHS.iter().position(|m| m.eq_ignore_ascii_case(tok)) {
                month = Some(i as u32 + 1);
                continue;
            }
        }
        if month.is_some() && day.is_none() && tok.len() <= 2 {
            if let Ok(d) = tok.parse::<u32>() {
                day = Some(d);
                continue;
            }
        }
        if time.is_none() && tok.contains(':') {
            let parts: Vec<&str> = tok.split(':').collect();
            if (2..=3).contains(&parts.len()) {
                let nums: Option<Vec<u32>> = parts.iter().map(|p| p.parse::<u32>().ok()).collect();
                if let Some(n) = nums {
                    time = Some((n[0], n[1], n.get(2).copied().unwrap_or(0)));
                    continue;
                }
            }
        }
        if year.is_none() && tok.len() == 4 && tok.bytes().all(|b| b.is_ascii_digit()) {
            year = tok.parse::<i64>().ok();
        }
    }
    let (month, (h, mi, s), year) = (month?, time?, year?);
    let date = match day {
        Some(d) if (1..=31).contains(&d) && h < 24 && mi < 60 && s < 61 => {
            Some(util::timestamp(year, month, d, h, mi, s.min(59)))
        }
        _ => None,
    };
    Some(date)
}

/// Reads one `.eml` file. The folder is empty and the flags are all off.
pub fn read_eml_file(path: &Path) -> Result<ImportedMessage, String> {
    let raw = std::fs::read(path)
        .map_err(|e| format!("Could not read the message file {}: {e}", path.display()))?;
    if raw.is_empty() {
        return Err(format!("The message file {} is empty.", path.display()));
    }
    Ok(ImportedMessage {
        raw,
        ..Default::default()
    })
}

/// Reads every `*.eml` file under `dir`, recursively, in name order.
///
/// Subfolders become folder path components (files directly in `dir` get an
/// empty folder). Other files are ignored. Returns the number imported and
/// the number of files that were empty or could not be read.
pub fn read_eml_folder(
    dir: &Path,
    f: &mut dyn FnMut(ImportedMessage) -> Result<(), String>,
) -> Result<(usize, usize), String> {
    if !dir.is_dir() {
        return Err(format!("{} is not a folder.", dir.display()));
    }
    let (mut count, mut skipped) = (0, 0);
    eml_walk(dir, &mut Vec::new(), f, &mut count, &mut skipped)?;
    Ok((count, skipped))
}

fn eml_walk(
    dir: &Path,
    folder: &mut Vec<String>,
    f: &mut dyn FnMut(ImportedMessage) -> Result<(), String>,
    count: &mut usize,
    skipped: &mut usize,
) -> Result<(), String> {
    for (path, is_dir) in sorted_entries(dir)? {
        let name = file_name(&path);
        if is_dir {
            folder.push(name);
            eml_walk(&path, folder, f, count, skipped)?;
            folder.pop();
        } else if has_extension(&path, "eml") {
            // An empty or locked file must not end the import of the rest.
            let Ok(mut msg) = read_eml_file(&path) else {
                *skipped += 1;
                continue;
            };
            msg.folder = folder.clone();
            f(msg)?;
            *count += 1;
        }
    }
    Ok(())
}

/// Reads a maildir folder (`cur/` and `new/`) and calls `f` for each message.
///
/// Flags come from the `:2,` info suffix (`!2,` is accepted too, as `:` is not
/// allowed in Windows file names): `F` flagged, `R` replied, `S` seen,
/// `T` trashed (deleted). The delivery time is taken from the leading Unix
/// timestamp of the file name when there is one.
pub fn read_maildir(
    dir: &Path,
    folder: Vec<String>,
    f: &mut dyn FnMut(ImportedMessage) -> Result<(), String>,
) -> Result<usize, String> {
    let (cur, new) = (dir.join("cur"), dir.join("new"));
    if !cur.is_dir() && !new.is_dir() {
        return Err(format!(
            "{} is not a maildir folder (it has no \"cur\" or \"new\" folder).",
            dir.display()
        ));
    }
    let mut count = 0;
    for sub in [cur, new] {
        if !sub.is_dir() {
            continue;
        }
        for (path, is_dir) in sorted_entries(&sub)? {
            let name = file_name(&path);
            if is_dir || name.starts_with('.') {
                continue;
            }
            let raw = std::fs::read(&path)
                .map_err(|e| format!("Could not read the message file {}: {e}", path.display()))?;
            if raw.is_empty() {
                continue;
            }
            let mut msg = ImportedMessage {
                folder: folder.clone(),
                raw,
                ..Default::default()
            };
            let info = name.rfind(":2,").or_else(|| name.rfind("!2,"));
            if let Some(i) = info {
                for c in name[i + 3..].chars() {
                    match c {
                        'F' => msg.flagged = true,
                        'R' => msg.answered = true,
                        'S' => msg.seen = true,
                        'T' => msg.deleted = true,
                        _ => {}
                    }
                }
            }
            let digits: String = name.chars().take_while(|c| c.is_ascii_digit()).collect();
            if (9..=11).contains(&digits.len()) {
                msg.date = digits.parse().ok();
            }
            f(msg)?;
            count += 1;
        }
    }
    Ok(count)
}

/// A mail folder found inside a Thunderbird profile.
#[derive(Clone, Debug)]
pub struct MboxFolder {
    /// The mbox file, or the maildir directory.
    pub path: PathBuf,
    /// Folder path components, e.g. `["Archives", "2026"]`.
    pub folder: Vec<String>,
    /// `"Local Folders"` or the server directory name, e.g. `"imap.example.test"`.
    pub account: String,
    /// Size in bytes (for a maildir: the total of its message files).
    pub size: u64,
    /// The folder is a maildir directory rather than an mbox file.
    pub maildir: bool,
}

/// File extensions and names in a Thunderbird mail directory that are never mail.
const NOT_MAIL_EXT: &[&str] = &[
    "msf", "dat", "json", "sqlite", "sqlite-wal", "sqlite-shm", "html", "htm", "js", "mab", "log",
    "bak", "tmp", "ini", "txt", "xml", "rdf", "mozlz4", "lz4", "db",
];
const NOT_MAIL_NAMES: &[&str] = &[
    "msgFilterRules.dat",
    "popstate.dat",
    "filterlog.html",
    "junklog.html",
    "rules.dat",
];

/// Lists the mail folders of a Thunderbird profile directory.
///
/// Looks in `Mail/<account>/` (POP and Local Folders) and
/// `ImapMail/<account>/`. An mbox is a file whose name is not a known
/// non-mail file (`*.msf`, `*.dat`, `*.json`, `filterlog.html`…) and whose
/// content starts with `From `; empty files are skipped. Subfolders live in
/// `<name>.sbd` directories. Maildir folders (a directory with `cur` and/or
/// `new`) are listed with `maildir: true`.
pub fn scan_thunderbird_profile(profile_dir: &Path) -> Result<Vec<MboxFolder>, String> {
    if !profile_dir.is_dir() {
        return Err(format!("{} is not a folder.", profile_dir.display()));
    }
    let mut out = Vec::new();
    let mut any_root = false;
    for root in ["Mail", "ImapMail"] {
        let root = profile_dir.join(root);
        if !root.is_dir() {
            continue;
        }
        any_root = true;
        for (account_dir, is_dir) in sorted_entries(&root)? {
            if !is_dir {
                continue;
            }
            let account = file_name(&account_dir);
            scan_mail_dir(&account_dir, &account, &mut Vec::new(), &mut out)?;
        }
    }
    if !any_root {
        return Err(format!(
            "{} does not look like a Thunderbird profile (it has no Mail or ImapMail folder).",
            profile_dir.display()
        ));
    }
    Ok(out)
}

fn is_maildir(dir: &Path) -> bool {
    dir.join("cur").is_dir() || dir.join("new").is_dir()
}

fn scan_mail_dir(
    dir: &Path,
    account: &str,
    prefix: &mut Vec<String>,
    out: &mut Vec<MboxFolder>,
) -> Result<(), String> {
    for (path, is_dir) in sorted_entries(dir)? {
        let name = file_name(&path);
        if is_dir {
            if let Some(stem) = name.strip_suffix(".sbd") {
                prefix.push(stem.to_string());
                scan_mail_dir(&path, account, prefix, out)?;
                prefix.pop();
            } else if is_maildir(&path) {
                let mut folder = prefix.clone();
                folder.push(name);
                out.push(MboxFolder {
                    size: maildir_size(&path),
                    path,
                    folder,
                    account: account.to_string(),
                    maildir: true,
                });
            }
            continue;
        }
        if NOT_MAIL_NAMES.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
            continue;
        }
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if NOT_MAIL_EXT.iter().any(|x| x.eq_ignore_ascii_case(ext)) {
                continue;
            }
        }
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if size == 0 || !starts_with_from(&path) {
            continue;
        }
        let mut folder = prefix.clone();
        folder.push(name);
        out.push(MboxFolder {
            path,
            folder,
            account: account.to_string(),
            size,
            maildir: false,
        });
    }
    Ok(())
}

fn starts_with_from(path: &Path) -> bool {
    let mut buf = [0u8; 5];
    match File::open(path) {
        Ok(mut f) => f.read_exact(&mut buf).is_ok() && &buf == b"From ",
        Err(_) => false,
    }
}

fn maildir_size(dir: &Path) -> u64 {
    let mut total = 0;
    for sub in ["cur", "new"] {
        if let Ok(rd) = std::fs::read_dir(dir.join(sub)) {
            for e in rd.flatten() {
                if let Ok(m) = e.metadata() {
                    if m.is_file() {
                        total += m.len();
                    }
                }
            }
        }
    }
    total
}

/// The Thunderbird profiles of the current Windows user, default first.
///
/// Reads `%APPDATA%\Thunderbird\profiles.ini`. Only call this when the user
/// asks to import from Thunderbird. Profiles whose folder no longer exists
/// are left out.
pub fn thunderbird_profiles() -> Vec<PathBuf> {
    let Some(appdata) = std::env::var_os("APPDATA") else {
        return Vec::new();
    };
    let base = PathBuf::from(appdata).join("Thunderbird");
    let Ok(text) = std::fs::read_to_string(base.join("profiles.ini")) else {
        return Vec::new();
    };
    parse_profiles_ini(&text, &base)
        .into_iter()
        .filter(|p| p.is_dir())
        .collect()
}

/// Parses the text of a Mozilla `profiles.ini`: the `Path=` of every
/// `[Profile…]` section, joined to `base_dir` when `IsRelative=1` (or when
/// the flag is missing and the path is not absolute). The profile marked
/// `Default=1` comes first, or the one named by an `[Install…]` section's
/// `Default=`. Pure: touches no files.
pub fn parse_profiles_ini(text: &str, base_dir: &Path) -> Vec<PathBuf> {
    struct Section {
        name: String,
        path: Option<String>,
        relative: Option<bool>,
        default: bool,
    }
    let mut sections: Vec<Section> = Vec::new();
    let mut install_default: Option<String> = None;
    for line in text.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            sections.push(Section {
                name: line[1..line.len() - 1].trim().to_string(),
                path: None,
                relative: None,
                default: false,
            });
            continue;
        }
        let (Some(sec), Some((k, v))) = (sections.last_mut(), line.split_once('=')) else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if sec.name.starts_with("Install") {
            if k.eq_ignore_ascii_case("Default") && install_default.is_none() {
                install_default = Some(v.to_string());
            }
            continue;
        }
        match k {
            "Path" => sec.path = Some(v.to_string()),
            "IsRelative" => sec.relative = Some(v == "1"),
            "Default" => sec.default = v == "1",
            _ => {}
        }
    }
    let mut out: Vec<(bool, PathBuf)> = Vec::new();
    for s in sections.iter().filter(|s| s.name.starts_with("Profile")) {
        let Some(p) = s.path.as_deref().filter(|p| !p.is_empty()) else {
            continue;
        };
        let absolute = Path::new(p).is_absolute();
        let relative = s.relative.unwrap_or(!absolute);
        let full = if relative {
            p.split(['/', '\\'])
                .filter(|c| !c.is_empty())
                .fold(base_dir.to_path_buf(), |acc, c| acc.join(c))
        } else {
            PathBuf::from(p)
        };
        let is_default = s.default || install_default.as_deref() == Some(p);
        if !out.iter().any(|(_, q)| *q == full) {
            out.push((is_default, full));
        }
    }
    // Stable sort: defaults first, file order otherwise.
    out.sort_by_key(|(d, _)| !*d);
    out.into_iter().map(|(_, p)| p).collect()
}

// ---------------------------------------------------------------- export

/// The From_ line (without line ending) for a message, e.g.
/// `From alice@example.test Sat Dec  5 13:04:05 2026`.
///
/// The sender is the `Return-Path` or `From` address (`MAILER-DAEMON` when
/// there is none); the date is the message's `Date:` header in UTC, or
/// `fallback_date` when that is missing or unreadable.
pub fn mbox_from_line(raw: &[u8], fallback_date: i64) -> String {
    let parsed = mail_parser::MessageParser::new().parse_headers(raw);
    let mut sender = None;
    let mut date = None;
    if let Some(m) = &parsed {
        sender = m
            .return_path()
            .as_text()
            .map(|s| s.trim().trim_start_matches('<').trim_end_matches('>').to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                m.from()
                    .and_then(|a| a.first())
                    .and_then(|a| a.address())
                    .map(|s| s.to_string())
            });
        date = m.date().map(|d| d.to_timestamp());
    }
    let sender: String = sender
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    let sender = if sender.is_empty() {
        "MAILER-DAEMON".to_string()
    } else {
        sender
    };
    let c = util::civil(date.unwrap_or(fallback_date), 0);
    format!(
        "From {sender} {} {} {:>2} {:02}:{:02}:{:02} {}",
        util::WEEKDAYS[c.weekday],
        util::MONTHS[(c.month as usize).saturating_sub(1).min(11)],
        c.day,
        c.hour,
        c.minute,
        c.second,
        c.year
    )
}

/// Appends one message to an mbox stream in mboxrd format.
///
/// Writes the From_ line, then the message with LF line endings and one `>`
/// added to every line matching `^>*From `, makes sure it ends with a
/// newline, and adds the blank separator line.
///
/// Round trip: [`read_mbox`] gives back `raw` with CRLF turned into LF and a
/// final LF added if it was missing — otherwise byte for byte.
pub fn write_mbox_message(out: &mut dyn Write, raw: &[u8], date: i64) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(raw.len() + raw.len() / 32 + 64);
    buf.extend_from_slice(mbox_from_line(raw, date).as_bytes());
    buf.push(b'\n');
    let body = raw.strip_suffix(b"\n").unwrap_or(raw);
    if !raw.is_empty() {
        for line in body.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let gts = line.iter().take_while(|&&b| b == b'>').count();
            if line[gts..].starts_with(b"From ") {
                buf.push(b'>');
            }
            buf.extend_from_slice(line);
            buf.push(b'\n');
        }
    }
    buf.push(b'\n');
    out.write_all(&buf)
}

/// Saves `raw` as a new `.eml` file in `dir` and returns its path.
///
/// The name is `"<YYYY-MM-DD> <subject>.eml"` (date from the `Date:` header in
/// UTC; subject falls back to `name_hint`, then to "message"), made safe for
/// Windows and never overwriting an existing file (`… (2).eml`, …).
pub fn export_eml(dir: &Path, name_hint: &str, raw: &[u8]) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("Could not create the folder {}: {e}", dir.display()))?;
    let parsed = mail_parser::MessageParser::new().parse_headers(raw);
    let subject = parsed
        .as_ref()
        .and_then(|m| m.subject())
        .map(util::squash_ws)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| util::squash_ws(name_hint));
    let subject = if subject.trim().is_empty() {
        "message".to_string()
    } else {
        util::ellipsize(subject.trim(), 100)
    };
    let stem = match parsed.as_ref().and_then(|m| m.date()) {
        Some(d) => {
            let c = util::civil(d.to_timestamp(), 0);
            format!("{:04}-{:02}-{:02} {subject}", c.year, c.month, c.day)
        }
        None => subject,
    };
    let stem = util::safe_file_name(&stem);
    for n in 1..10_000 {
        let name = if n == 1 {
            format!("{stem}.eml")
        } else {
            format!("{stem} ({n}).eml")
        };
        let path = dir.join(name);
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(raw).and_then(|_| file.flush()) {
                    drop(file);
                    let _ = std::fs::remove_file(&path);
                    return Err(format!("Could not write {}: {e}", path.display()));
                }
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("Could not create {}: {e}", path.display())),
        }
    }
    Err(format!("Could not find a free file name in {}.", dir.display()))
}

// ---------------------------------------------------------------- helpers

fn sorted_entries(dir: &Path) -> Result<Vec<(PathBuf, bool)>, String> {
    let rd = std::fs::read_dir(dir)
        .map_err(|e| format!("Could not list the folder {}: {e}", dir.display()))?;
    let mut v: Vec<(PathBuf, bool)> = rd
        .flatten()
        .map(|e| {
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            (e.path(), is_dir)
        })
        .collect();
    v.sort();
    Ok(v)
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn has_extension(path: &Path, ext: &str) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh, uniquely named temporary directory, removed on drop.
    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "lf-import-test-{tag}-{}-{}",
                std::process::id(),
                util::now_ms()
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn collect_mbox(path: &Path) -> (Vec<ImportedMessage>, MboxStats) {
        let mut v = Vec::new();
        let stats = read_mbox_stats(path, vec!["Inbox".into()], &mut |m| {
            v.push(m);
            Ok(())
        })
        .unwrap();
        (v, stats)
    }

    // Expected messages after reading (unescaped).
    const MSG1: &str = "From: Alice <alice@example.test>
To: bob@example.test
Subject: First
X-Mozilla-Status: 0001

Hello Bob.
From the start, this line was escaped.
From here on it is plain text.
";
    const MSG2: &str = "From: Bob <bob@example.test>
To: alice@example.test
Subject: سڵاو لە هەولێر
X-Mozilla-Status: 0005

سڵاو ئەلیس

From the archives we learn nothing new.
>>From quoted twice
";
    const MSG3: &str = "From: Carol <carol@example.test>
Subject: Gone
X-Mozilla-Status: 0009

This one was expunged.
";
    const MSG4: &str = "From: Dan <dan@example.test>
Subject: Status headers
Status: RO
X-Status: AD

Body.
";

    /// The same four messages as an mboxrd file, written out literally.
    /// "From here on" is deliberately left unescaped (no blank line before it).
    fn fixture_lf() -> String {
        concat!(
            "From alice@example.test Sat Dec  5 13:04:05 2026
",
            "From: Alice <alice@example.test>
To: bob@example.test
Subject: First
X-Mozilla-Status: 0001

",
            "Hello Bob.
>From the start, this line was escaped.
From here on it is plain text.
",
            "
",
            "From - Sun Dec 06 08:00:00 2026
",
            "From: Bob <bob@example.test>
To: alice@example.test
Subject: سڵاو لە هەولێر
X-Mozilla-Status: 0005

",
            "سڵاو ئەلیس

>From the archives we learn nothing new.
>>>From quoted twice
",
            "
",
            "From carol@example.test Mon Dec  7 09:00:00 2026
",
            "From: Carol <carol@example.test>
Subject: Gone
X-Mozilla-Status: 0009

This one was expunged.
",
            "
",
            "From dan@example.test Tue Dec  8 10:00:00 2026
",
            "From: Dan <dan@example.test>
Subject: Status headers
Status: RO
X-Status: AD

Body.
",
            "
",
        )
        .to_string()
    }

    #[test]
    fn expunged_fixture_matches() {
        // Keep MSG3 in use: it is the expunged one and must never come back.
        assert!(fixture_lf().contains(MSG3));
    }

    #[test]
    fn mboxrd_reads_messages_flags_and_unescapes() {
        let t = TempDir::new("mbox");
        let p = t.0.join("Inbox");
        std::fs::write(&p, fixture_lf()).unwrap();
        let (msgs, stats) = collect_mbox(&p);
        assert_eq!(stats, MboxStats { imported: 3, expunged: 1 });
        assert_eq!(msgs.len(), 3);
        assert_eq!(String::from_utf8(msgs[0].raw.clone()).unwrap(), MSG1);
        assert_eq!(String::from_utf8(msgs[1].raw.clone()).unwrap(), MSG2);
        assert_eq!(String::from_utf8(msgs[2].raw.clone()).unwrap(), MSG4);
        assert!(msgs[0].seen && !msgs[0].flagged && !msgs[0].answered);
        assert!(msgs[1].seen && msgs[1].flagged);
        assert!(msgs[2].seen && msgs[2].answered && msgs[2].deleted && !msgs[2].flagged);
        assert_eq!(msgs[0].date, Some(util::timestamp(2026, 12, 5, 13, 4, 5)));
        assert_eq!(msgs[1].date, Some(util::timestamp(2026, 12, 6, 8, 0, 0)));
        assert_eq!(msgs[0].folder, vec!["Inbox".to_string()]);
    }

    #[test]
    fn from_lines_inside_bodies_are_not_separators() {
        // Unescaped (mboxo-style sloppy) bodies: "From here on" with no blank
        // line before it, and "From the archives…" after a blank line but not
        // shaped like a From_ line. Both must stay in the message.
        let t = TempDir::new("sloppy");
        let p = t.0.join("Sloppy");
        let body = "From: alice@example.test\nSubject: s\n\nline\nFrom here on\n\nFrom the archives we learn\nend\n";
        std::fs::write(&p, format!("From alice@example.test Sat Dec  5 13:04:05 2026\n{body}\n")).unwrap();
        let (msgs, _) = collect_mbox(&p);
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].raw, body.as_bytes());
    }

    #[test]
    fn crlf_mbox() {
        let t = TempDir::new("crlf");
        let p = t.0.join("Inbox");
        std::fs::write(&p, fixture_lf().replace('\n', "\r\n")).unwrap();
        let (msgs, stats) = collect_mbox(&p);
        assert_eq!(stats.imported, 3);
        assert_eq!(stats.expunged, 1);
        assert_eq!(msgs[0].raw, MSG1.replace('\n', "\r\n").as_bytes());
        assert_eq!(msgs[2].raw, MSG4.replace('\n', "\r\n").as_bytes());
        assert!(msgs[1].flagged);
        assert_eq!(msgs[0].date, Some(util::timestamp(2026, 12, 5, 13, 4, 5)));
    }

    #[test]
    fn non_mbox_and_empty_files() {
        let t = TempDir::new("bad");
        let p = t.0.join("x");
        std::fs::write(&p, "Hello, this is not an mbox\n").unwrap();
        let err = read_mbox(&p, vec![], &mut |_| Ok(())).unwrap_err();
        assert!(err.contains("does not look like an mbox"));
        std::fs::write(&p, "").unwrap();
        assert_eq!(read_mbox(&p, vec![], &mut |_| Ok(())).unwrap(), 0);
        assert!(read_mbox(&t.0.join("missing"), vec![], &mut |_| Ok(())).is_err());
        // An error from the callback stops the import.
        std::fs::write(&p, fixture_lf()).unwrap();
        let err = read_mbox(&p, vec![], &mut |_| Err("disk full".into())).unwrap_err();
        assert_eq!(err, "disk full");
    }

    #[test]
    fn eml_folder_with_subfolders() {
        let t = TempDir::new("eml");
        let root = &t.0;
        std::fs::create_dir_all(root.join("Archive").join("2026")).unwrap();
        std::fs::write(root.join("a.eml"), "Subject: a\n\nA\n").unwrap();
        std::fs::write(root.join("notes.txt"), "not mail").unwrap();
        std::fs::write(root.join("Archive").join("b.EML"), "Subject: b\n\nB\n").unwrap();
        std::fs::write(root.join("Archive").join("2026").join("c.eml"), "Subject: c\n\nC\n").unwrap();
        std::fs::write(root.join("Archive").join("2026").join("thumbs.db"), "x").unwrap();
        let mut got = Vec::new();
        let n = read_eml_folder(root, &mut |m| {
            got.push((m.folder.join("/"), String::from_utf8(m.raw).unwrap()));
            Ok(())
        })
        .unwrap();
        assert_eq!(n, (3, 0));
        assert!(got.contains(&(String::new(), "Subject: a\n\nA\n".into())));
        assert!(got.contains(&("Archive".into(), "Subject: b\n\nB\n".into())));
        assert!(got.contains(&("Archive/2026".into(), "Subject: c\n\nC\n".into())));
        assert!(read_eml_folder(&root.join("nope"), &mut |_| Ok(())).is_err());
        assert!(read_eml_file(&root.join("a.eml")).unwrap().folder.is_empty());
    }

    #[test]
    fn maildir_flags() {
        let t = TempDir::new("maildir");
        let md = t.0.join("Box");
        std::fs::create_dir_all(md.join("cur")).unwrap();
        std::fs::create_dir_all(md.join("new")).unwrap();
        std::fs::create_dir_all(md.join("tmp")).unwrap();
        std::fs::write(md.join("cur").join("1765000000.M1P1.host!2,FRS"), "Subject: 1\n\n1\n").unwrap();
        std::fs::write(md.join("cur").join("1765000001.M2P1.host!2,T"), "Subject: 2\n\n2\n").unwrap();
        std::fs::write(md.join("new").join("1765000002.M3P1.host"), "Subject: 3\n\n3\n").unwrap();
        std::fs::write(md.join("tmp").join("partial"), "Subject: x\n").unwrap();
        let mut got = Vec::new();
        let n = read_maildir(&md, vec!["Box".into()], &mut |m| {
            got.push(m);
            Ok(())
        })
        .unwrap();
        assert_eq!(n, 3);
        assert!(got[0].flagged && got[0].answered && got[0].seen && !got[0].deleted);
        assert_eq!(got[0].date, Some(1_765_000_000));
        assert!(got[1].deleted && !got[1].seen);
        assert!(!got[2].seen && !got[2].flagged);
        assert_eq!(got[2].raw, b"Subject: 3\n\n3\n");
        assert!(read_maildir(&t.0, vec![], &mut |_| Ok(())).is_err());
    }

    #[test]
    fn thunderbird_profile_scan() {
        let t = TempDir::new("tbprofile");
        let prof = t.0.join("abcd1234.default-release");
        let local = prof.join("Mail").join("Local Folders");
        let imap = prof.join("ImapMail").join("imap.example.test");
        std::fs::create_dir_all(local.join("Archives.sbd")).unwrap();
        std::fs::create_dir_all(&imap).unwrap();
        let mbox = "From - Sat Dec 05 13:04:05 2026\nSubject: x\n\nx\n\n";
        std::fs::write(local.join("Inbox"), mbox).unwrap();
        std::fs::write(local.join("Inbox.msf"), "// mork").unwrap();
        std::fs::write(local.join("Archives"), mbox).unwrap();
        std::fs::write(local.join("Archives.sbd").join("2026"), mbox).unwrap();
        std::fs::write(local.join("Archives.sbd").join("پەیام"), mbox).unwrap();
        std::fs::write(local.join("Trash"), "").unwrap();
        std::fs::write(local.join("filterlog.html"), "From <b>x</b>").unwrap();
        std::fs::write(local.join("msgFilterRules.dat"), "From version=\"9\"").unwrap();
        std::fs::write(local.join("Unsent Messages"), "not mail").unwrap();
        std::fs::write(imap.join("INBOX"), mbox).unwrap();
        std::fs::write(imap.join("INBOX.msf"), "// mork").unwrap();
        let md = imap.join("Sent");
        std::fs::create_dir_all(md.join("cur")).unwrap();
        std::fs::write(md.join("cur").join("1.eml"), "Subject: s\n\ns\n").unwrap();

        let folders = scan_thunderbird_profile(&prof).unwrap();
        let summary: Vec<(String, String, bool)> = folders
            .iter()
            .map(|f| (f.account.clone(), f.folder.join("/"), f.maildir))
            .collect();
        let expect: Vec<(String, String, bool)> = vec![
            ("Local Folders".into(), "Archives".into(), false),
            ("Local Folders".into(), "Archives/2026".into(), false),
            ("Local Folders".into(), "Archives/پەیام".into(), false),
            ("Local Folders".into(), "Inbox".into(), false),
            ("imap.example.test".into(), "INBOX".into(), false),
            ("imap.example.test".into(), "Sent".into(), true),
        ];
        assert_eq!(summary, expect);
        let inbox = folders.iter().find(|f| f.folder == ["Inbox"]).unwrap();
        assert_eq!(inbox.size, mbox.len() as u64);
        assert_eq!(inbox.path, local.join("Inbox"));
        assert!(scan_thunderbird_profile(&t.0).is_err());
    }

    #[test]
    fn profiles_ini() {
        let base = Path::new(r"C:\Users\test\AppData\Roaming\Thunderbird");
        let ini = "[General]\nStartWithLastProfile=1\n\n[Profile1]\nName=other\nIsRelative=0\nPath=D:\\Mail\\tb-profile\n\n[Profile0]\nName=default\nIsRelative=1\nPath=Profiles/abcd1234.default\nDefault=1\n\n[Profile2]\nName=broken\nIsRelative=1\n";
        let got = parse_profiles_ini(ini, base);
        assert_eq!(
            got,
            vec![
                base.join("Profiles").join("abcd1234.default"),
                PathBuf::from(r"D:\Mail\tb-profile"),
            ]
        );
        // An [Install…] default picks the profile when no Default=1 is set.
        let ini2 = "[Install308046B0AF4A39CB]\nDefault=Profiles/zz.default-release\nLocked=1\n[Profile0]\nPath=Profiles/aa.default\nIsRelative=1\n[Profile1]\nPath=Profiles/zz.default-release\nIsRelative=1\n";
        let got = parse_profiles_ini(ini2, base);
        assert_eq!(got[0], base.join("Profiles").join("zz.default-release"));
        assert_eq!(got.len(), 2);
        assert!(parse_profiles_ini("garbage\0\n[[", base).is_empty());
    }

    #[test]
    fn from_line_format() {
        let raw = b"From: Alice <alice@example.test>\nDate: Sat, 05 Dec 2026 13:04:05 +0000\nSubject: x\n\nx\n";
        assert_eq!(mbox_from_line(raw, 0), "From alice@example.test Sat Dec  5 13:04:05 2026");
        let fallback = util::timestamp(2026, 12, 15, 1, 2, 3);
        assert_eq!(mbox_from_line(b"Subject: none\n\n", fallback), "From MAILER-DAEMON Tue Dec 15 01:02:03 2026");
        assert!(parse_from_line(mbox_from_line(raw, 0).as_bytes()).is_some());
    }

    #[test]
    fn export_round_trip() {
        let t = TempDir::new("roundtrip");
        let msgs: Vec<Vec<u8>> = vec![
            b"From: alice@example.test\nSubject: one\n\nFrom the start\n>From quoted\n>>From twice\n\nFrom alice@example.test Sat Dec  5 13:04:05 2026\nend\n".to_vec(),
            "From: bob@example.test\r\nSubject: سڵاو\r\n\r\nCRLF body\r\nFrom here\r\n".as_bytes().to_vec(),
            b"From: carol@example.test\nSubject: no final newline\n\nlast line".to_vec(),
            b"From: dan@example.test\nSubject: ends blank\n\nbody\n\n".to_vec(),
        ];
        let p = t.0.join("export.mbox");
        {
            let mut f = std::io::BufWriter::new(File::create(&p).unwrap());
            for (i, m) in msgs.iter().enumerate() {
                write_mbox_message(&mut f, m, 1_765_000_000 + i as i64).unwrap();
            }
            f.flush().unwrap();
        }
        let mut back = Vec::new();
        let n = read_mbox(&p, vec![], &mut |m| {
            back.push(m.raw);
            Ok(())
        })
        .unwrap();
        assert_eq!(n, msgs.len());
        for (orig, got) in msgs.iter().zip(&back) {
            // Contract: CRLF -> LF, and a final LF is guaranteed.
            let mut want: Vec<u8> = String::from_utf8_lossy(orig).replace("\r\n", "\n").into_bytes();
            if !want.ends_with(b"\n") {
                want.push(b'\n');
            }
            assert_eq!(String::from_utf8_lossy(got), String::from_utf8_lossy(&want));
        }
        // The escaped form is on disk.
        let disk = std::fs::read_to_string(&p).unwrap();
        assert!(disk.contains("\n>From the start\n>>From quoted\n>>>From twice\n"));
        assert!(disk.contains("\n>From alice@example.test Sat Dec  5"));
    }

    #[test]
    fn export_eml_names() {
        let t = TempDir::new("eml-export");
        use base64::Engine;
        let subject = "کۆبوونەوە: پلان/ڕاپۆرت <نوێ>?";
        let enc = base64::engine::general_purpose::STANDARD.encode(subject);
        let raw = format!(
            "From: alice@example.test\nDate: Sat, 05 Dec 2026 13:04:05 +0000\nSubject: =?UTF-8?B?{enc}?=\n\nbody\n"
        );
        let p1 = export_eml(&t.0, "ignored", raw.as_bytes()).unwrap();
        let name = file_name(&p1);
        assert_eq!(name, "2026-12-05 کۆبوونەوە_ پلان_ڕاپۆرت _نوێ__.eml");
        assert_eq!(std::fs::read(&p1).unwrap(), raw.as_bytes());
        let p2 = export_eml(&t.0, "ignored", raw.as_bytes()).unwrap();
        assert_eq!(file_name(&p2), "2026-12-05 کۆبوونەوە_ پلان_ڕاپۆرت _نوێ__ (2).eml");
        // No subject or date: the hint, made safe.
        let p3 = export_eml(&t.0, "CON", b"From: x@example.test\n\nhi\n").unwrap();
        assert_eq!(file_name(&p3), "_CON.eml");
        let p4 = export_eml(&t.0, "", b"\n\n").unwrap();
        assert_eq!(file_name(&p4), "message.eml");
    }
}
