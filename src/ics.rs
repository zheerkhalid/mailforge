//! Meeting invitations in mail (iMIP, RFC 6047): reading the first event of
//! a `text/calendar` part (RFC 5545 / iTIP RFC 5546) and writing the
//! Accept / Tentative / Decline reply.
//!
//! Times are converted to Unix UTC seconds. A `TZID` is resolved with the
//! `VTIMEZONE` shipped in the same file (yearly `BYMONTH`/`BYDAY` rules as
//! Outlook, Google and Apple write them); without one, a small built-in table
//! of common IANA and Windows zone names is used; unknown zones are treated
//! as UTC (the name is kept in [`Invite::tzid`]). Floating times are read as
//! UTC.

use crate::util::{civil, days_from_civil, timestamp, MONTHS, WEEKDAYS};
use crate::vcard::{escape_text, fold_line, parse_content_line, unescape_text, unfold, ContentLine};

/// An attendee's answer to an invitation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartStat {
    Accepted,
    Declined,
    Tentative,
    NeedsAction,
}

impl PartStat {
    /// The iCalendar `PARTSTAT` value.
    pub fn as_ical(self) -> &'static str {
        match self {
            PartStat::Accepted => "ACCEPTED",
            PartStat::Declined => "DECLINED",
            PartStat::Tentative => "TENTATIVE",
            PartStat::NeedsAction => "NEEDS-ACTION",
        }
    }

    fn from_ical(s: &str) -> PartStat {
        match s.trim().to_ascii_uppercase().as_str() {
            "ACCEPTED" => PartStat::Accepted,
            "DECLINED" => PartStat::Declined,
            "TENTATIVE" => PartStat::Tentative,
            _ => PartStat::NeedsAction,
        }
    }
}

/// One `ATTENDEE` of the event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attendee {
    /// `CN`, may be empty.
    pub name: String,
    /// Address without `mailto:`.
    pub email: String,
    pub partstat: PartStat,
    /// Whether the organiser asked for a reply.
    pub rsvp: bool,
}

/// The first `VEVENT` of a calendar object, with the calendar's `METHOD`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    /// `REQUEST`, `CANCEL`, `REPLY`, `PUBLISH`… (`PUBLISH` when absent).
    pub method: String,
    pub uid: String,
    pub summary: String,
    pub location: String,
    pub description: String,
    /// `(name, email)` of the organiser.
    pub organizer: Option<(String, String)>,
    pub attendees: Vec<Attendee>,
    /// Start, Unix seconds UTC (midnight UTC of the date for all-day events).
    pub start: i64,
    /// End, Unix seconds UTC; exclusive (the day after, for all-day events).
    pub end: i64,
    pub all_day: bool,
    /// The `TZID` of `DTSTART`, if any.
    pub tzid: Option<String>,
    pub sequence: u32,
    /// The `RRULE` text of a recurring event.
    pub recurrence: Option<String>,
    /// `STATUS` (`CONFIRMED`, `TENTATIVE`, `CANCELLED`), upper-case; may be empty.
    pub status: String,
    /// The calendar text this was read from.
    pub raw: String,
}

// ---------------------------------------------------------------------------
// Date-times
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Dt {
    /// The wall-clock value read as if it were UTC.
    naive: i64,
    date_only: bool,
    utc: bool,
}

fn parse_dt(v: &str) -> Option<Dt> {
    let v = v.trim();
    let num = |s: &str| -> Option<u32> {
        if s.bytes().all(|b| b.is_ascii_digit()) && !s.is_empty() {
            s.parse().ok()
        } else {
            None
        }
    };
    let date = v.get(0..8)?;
    let y = num(date.get(0..4)?)? as i64;
    let mo = num(date.get(4..6)?)?;
    let d = num(date.get(6..8)?)?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    if v.len() == 8 {
        return Some(Dt { naive: timestamp(y, mo, d, 0, 0, 0), date_only: true, utc: false });
    }
    let rest = v.get(8..)?;
    let rest = rest.strip_prefix('T').or_else(|| rest.strip_prefix('t'))?;
    let (time, utc) = match rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) {
        Some(t) => (t, true),
        None => (rest, false),
    };
    if time.len() < 4 {
        return None;
    }
    let h = num(time.get(0..2)?)?;
    let mi = num(time.get(2..4)?)?;
    let s = if time.len() >= 6 { num(time.get(4..6)?)? } else { 0 };
    if h > 24 || mi > 59 || s > 60 {
        return None;
    }
    Some(Dt { naive: timestamp(y, mo, d, h, mi, s), date_only: false, utc })
}

/// `[+-]P[nW][nD][T[nH][nM][nS]]` in seconds.
fn parse_duration(v: &str) -> Option<i64> {
    let v = v.trim();
    let (neg, v) = match v.as_bytes().first()? {
        b'-' => (true, &v[1..]),
        b'+' => (false, &v[1..]),
        _ => (false, v),
    };
    let v = v.strip_prefix('P').or_else(|| v.strip_prefix('p'))?;
    let mut total: i64 = 0;
    let mut n: i64 = 0;
    let mut have = false;
    let mut in_time = false;
    for c in v.chars() {
        match c.to_ascii_uppercase() {
            '0'..='9' => {
                n = n.checked_mul(10)?.checked_add(c as i64 - '0' as i64)?;
                have = true;
            }
            'T' => in_time = true,
            'W' if have => total = total.checked_add(n.checked_mul(7 * 86_400)?)?,
            'D' if have => total = total.checked_add(n.checked_mul(86_400)?)?,
            'H' if have && in_time => total = total.checked_add(n.checked_mul(3600)?)?,
            'M' if have && in_time => total = total.checked_add(n.checked_mul(60)?)?,
            'S' if have && in_time => total = total.checked_add(n)?,
            _ => return None,
        }
        if !c.is_ascii_digit() && !c.eq_ignore_ascii_case(&'T') {
            n = 0;
            have = false;
        }
    }
    // Nothing lasts longer than a century; more would leave the calendar.
    (total <= 100 * 366 * 86_400).then_some(if neg { -total } else { total })
}

/// `+0100`, `-0530`, `+010000` in seconds.
fn parse_offset(v: &str) -> Option<i64> {
    let v = v.trim();
    let sign = match v.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits = &v[1..];
    if digits.len() < 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let h: i64 = digits[0..2].parse().ok()?;
    let m: i64 = digits[2..4].parse().ok()?;
    let s: i64 = digits.get(4..6).and_then(|x| x.parse().ok()).unwrap_or(0);
    Some(sign * (h * 3600 + m * 60 + s))
}

fn days_in_month(y: i64, m: u32) -> i64 {
    let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
    days_from_civil(ny, nm, 1) - days_from_civil(y, m, 1)
}

/// Monday = 0 … Sunday = 6.
fn weekday_of(days: i64) -> i64 {
    (days + 3).rem_euclid(7)
}

/// Day of month of the `n`th (negative: from the end) weekday `wd`.
fn nth_weekday(y: i64, m: u32, wd: i64, n: i64) -> u32 {
    let first = days_from_civil(y, m, 1);
    let len = days_in_month(y, m);
    let day = if n >= 0 {
        let n = n.max(1);
        let delta = (wd - weekday_of(first)).rem_euclid(7);
        let mut d = 1 + delta + (n - 1) * 7;
        while d > len {
            d -= 7;
        }
        d
    } else {
        let last = first + len - 1;
        let delta = (weekday_of(last) - wd).rem_euclid(7);
        let mut d = len - delta - (-n - 1) * 7;
        while d < 1 {
            d += 7;
        }
        d
    };
    day.clamp(1, len) as u32
}

fn weekday_code(s: &str) -> Option<i64> {
    Some(match s {
        "MO" => 0,
        "TU" => 1,
        "WE" => 2,
        "TH" => 3,
        "FR" => 4,
        "SA" => 5,
        "SU" => 6,
        _ => return None,
    })
}

/// One STANDARD or DAYLIGHT block of a VTIMEZONE.
#[derive(Default, Debug)]
struct TzRule {
    start: Option<Dt>,
    offset_from: Option<i64>,
    offset_to: Option<i64>,
    rrule: Option<String>,
}

#[derive(Default, Debug)]
struct VTimezone {
    tzid: String,
    rules: Vec<TzRule>,
}

impl TzRule {
    /// The latest onset (as local wall-clock seconds) at or before `local`.
    fn latest_onset(&self, local: i64) -> Option<i64> {
        let start = self.start.map(|d| d.naive).unwrap_or(i64::MIN);
        let Some(rrule) = &self.rrule else {
            return (start <= local).then_some(start);
        };
        let mut month = None;
        let mut byday: Option<(i64, i64)> = None; // (ordinal, weekday)
        let mut bymonthday: Vec<i64> = Vec::new();
        let mut until: Option<i64> = None;
        let mut yearly = false;
        for part in rrule.split(';') {
            let Some((k, v)) = part.split_once('=') else { continue };
            let v = v.trim().to_ascii_uppercase();
            match k.trim().to_ascii_uppercase().as_str() {
                "FREQ" => yearly = v == "YEARLY",
                "BYMONTH" => month = v.split(',').next().and_then(|m| m.parse::<u32>().ok()),
                "BYDAY" => {
                    let d = v.split(',').next().unwrap_or("");
                    let code_at = d.len().saturating_sub(2);
                    let ord = d.get(..code_at).and_then(|o| {
                        if o.is_empty() || o == "+" {
                            Some(0)
                        } else {
                            o.trim_start_matches('+').parse::<i64>().ok()
                        }
                    });
                    if let (Some(wd), Some(ord)) = (d.get(code_at..).and_then(weekday_code), ord) {
                        byday = Some((ord, wd));
                    }
                }
                "BYMONTHDAY" => bymonthday = v.split(',').filter_map(|x| x.parse().ok()).collect(),
                "UNTIL" => until = parse_dt(&v).map(|d| d.naive),
                _ => {}
            }
        }
        if !yearly {
            return (start <= local).then_some(start);
        }
        let sc = self.start.map(|d| civil(d.naive, 0));
        let (sh, smi, ss) = sc.map(|c| (c.hour, c.minute, c.second)).unwrap_or((0, 0, 0));
        let month = match month.or(sc.map(|c| c.month)) {
            Some(m) if (1..=12).contains(&m) => m,
            _ => return None,
        };
        let year = civil(local, 0).year;
        for y in [year, year - 1] {
            let day = match byday {
                Some((ord, wd)) if !bymonthday.is_empty() && ord == 0 => {
                    match bymonthday.iter().find(|&&md| {
                        md >= 1 && md <= days_in_month(y, month)
                            && weekday_of(days_from_civil(y, month, md as u32)) == wd
                    }) {
                        Some(&md) => md as u32,
                        None => continue,
                    }
                }
                Some((ord, wd)) => nth_weekday(y, month, wd, ord),
                None => match bymonthday.first() {
                    Some(&md) if md >= 1 => (md as u32).min(days_in_month(y, month) as u32),
                    _ => sc.map(|c| c.day).unwrap_or(1),
                },
            };
            let t = timestamp(y, month, day, sh, smi, ss);
            if t <= local && t >= start && until.is_none_or(|u| t <= u + 86_400) {
                return Some(t);
            }
        }
        (start <= local).then_some(start)
    }
}

impl VTimezone {
    /// UTC offset in effect at the given local wall-clock time.
    fn offset_at(&self, local: i64) -> i64 {
        let mut best: Option<(i64, i64)> = None;
        for r in &self.rules {
            let Some(to) = r.offset_to else { continue };
            if let Some(on) = r.latest_onset(local) {
                if best.is_none_or(|(b, _)| on > b) {
                    best = Some((on, to));
                }
            }
        }
        if let Some((_, off)) = best {
            return off;
        }
        // Before every onset: use the earliest rule's "from" offset.
        self.rules
            .iter()
            .filter_map(|r| Some((r.start.map(|d| d.naive).unwrap_or(0), r.offset_from.or(r.offset_to)?)))
            .min_by_key(|(s, _)| *s)
            .map(|(_, o)| o)
            .unwrap_or(0)
    }
}

#[derive(Clone, Copy)]
enum ZoneRule {
    Fixed(i64),
    /// EU summer time: last Sunday of March to last Sunday of October, 01:00 UTC.
    Eu(i64),
    /// US/Canada: second Sunday of March to first Sunday of November, 02:00 local.
    Us(i64),
}

const BUILTIN_ZONES: &[(&str, ZoneRule)] = &[
    ("utc", ZoneRule::Fixed(0)),
    ("etc/utc", ZoneRule::Fixed(0)),
    ("gmt", ZoneRule::Fixed(0)),
    ("etc/gmt", ZoneRule::Fixed(0)),
    ("z", ZoneRule::Fixed(0)),
    ("coordinated universal time", ZoneRule::Fixed(0)),
    ("greenwich standard time", ZoneRule::Fixed(0)),
    ("europe/london", ZoneRule::Eu(0)),
    ("europe/dublin", ZoneRule::Eu(0)),
    ("europe/lisbon", ZoneRule::Eu(0)),
    ("gmt standard time", ZoneRule::Eu(0)),
    ("europe/berlin", ZoneRule::Eu(3600)),
    ("europe/paris", ZoneRule::Eu(3600)),
    ("europe/amsterdam", ZoneRule::Eu(3600)),
    ("europe/brussels", ZoneRule::Eu(3600)),
    ("europe/madrid", ZoneRule::Eu(3600)),
    ("europe/rome", ZoneRule::Eu(3600)),
    ("europe/vienna", ZoneRule::Eu(3600)),
    ("europe/zurich", ZoneRule::Eu(3600)),
    ("europe/stockholm", ZoneRule::Eu(3600)),
    ("europe/oslo", ZoneRule::Eu(3600)),
    ("europe/copenhagen", ZoneRule::Eu(3600)),
    ("europe/prague", ZoneRule::Eu(3600)),
    ("europe/warsaw", ZoneRule::Eu(3600)),
    ("europe/budapest", ZoneRule::Eu(3600)),
    ("w. europe standard time", ZoneRule::Eu(3600)),
    ("romance standard time", ZoneRule::Eu(3600)),
    ("central europe standard time", ZoneRule::Eu(3600)),
    ("central european standard time", ZoneRule::Eu(3600)),
    ("europe/athens", ZoneRule::Eu(7200)),
    ("europe/helsinki", ZoneRule::Eu(7200)),
    ("europe/kiev", ZoneRule::Eu(7200)),
    ("europe/kyiv", ZoneRule::Eu(7200)),
    ("europe/bucharest", ZoneRule::Eu(7200)),
    ("gtb standard time", ZoneRule::Eu(7200)),
    ("fle standard time", ZoneRule::Eu(7200)),
    ("e. europe standard time", ZoneRule::Eu(7200)),
    ("europe/istanbul", ZoneRule::Fixed(3 * 3600)),
    ("turkey standard time", ZoneRule::Fixed(3 * 3600)),
    ("europe/moscow", ZoneRule::Fixed(3 * 3600)),
    ("russian standard time", ZoneRule::Fixed(3 * 3600)),
    ("asia/baghdad", ZoneRule::Fixed(3 * 3600)),
    ("arabic standard time", ZoneRule::Fixed(3 * 3600)),
    ("asia/riyadh", ZoneRule::Fixed(3 * 3600)),
    ("asia/kuwait", ZoneRule::Fixed(3 * 3600)),
    ("asia/qatar", ZoneRule::Fixed(3 * 3600)),
    ("arab standard time", ZoneRule::Fixed(3 * 3600)),
    ("asia/tehran", ZoneRule::Fixed(3 * 3600 + 1800)),
    ("iran standard time", ZoneRule::Fixed(3 * 3600 + 1800)),
    ("asia/dubai", ZoneRule::Fixed(4 * 3600)),
    ("arabian standard time", ZoneRule::Fixed(4 * 3600)),
    ("asia/karachi", ZoneRule::Fixed(5 * 3600)),
    ("asia/kolkata", ZoneRule::Fixed(5 * 3600 + 1800)),
    ("asia/calcutta", ZoneRule::Fixed(5 * 3600 + 1800)),
    ("india standard time", ZoneRule::Fixed(5 * 3600 + 1800)),
    ("asia/shanghai", ZoneRule::Fixed(8 * 3600)),
    ("asia/singapore", ZoneRule::Fixed(8 * 3600)),
    ("asia/hong_kong", ZoneRule::Fixed(8 * 3600)),
    ("china standard time", ZoneRule::Fixed(8 * 3600)),
    ("asia/tokyo", ZoneRule::Fixed(9 * 3600)),
    ("tokyo standard time", ZoneRule::Fixed(9 * 3600)),
    ("america/new_york", ZoneRule::Us(-5 * 3600)),
    ("america/toronto", ZoneRule::Us(-5 * 3600)),
    ("us/eastern", ZoneRule::Us(-5 * 3600)),
    ("eastern standard time", ZoneRule::Us(-5 * 3600)),
    ("america/chicago", ZoneRule::Us(-6 * 3600)),
    ("us/central", ZoneRule::Us(-6 * 3600)),
    ("central standard time", ZoneRule::Us(-6 * 3600)),
    ("america/denver", ZoneRule::Us(-7 * 3600)),
    ("mountain standard time", ZoneRule::Us(-7 * 3600)),
    ("america/phoenix", ZoneRule::Fixed(-7 * 3600)),
    ("us mountain standard time", ZoneRule::Fixed(-7 * 3600)),
    ("america/los_angeles", ZoneRule::Us(-8 * 3600)),
    ("us/pacific", ZoneRule::Us(-8 * 3600)),
    ("pacific standard time", ZoneRule::Us(-8 * 3600)),
];

fn builtin_zone(tzid: &str) -> Option<ZoneRule> {
    let t = tzid.trim().trim_matches('"').to_ascii_lowercase();
    if let Some((_, r)) = BUILTIN_ZONES.iter().find(|(n, _)| *n == t) {
        return Some(*r);
    }
    // "/mozilla.org/20050126_1/Europe/Berlin" and similar prefixed names.
    if let Some((_, r)) = BUILTIN_ZONES
        .iter()
        .find(|(n, _)| n.contains('/') && t.ends_with(&format!("/{n}")))
    {
        return Some(*r);
    }
    // Outlook display names: "(UTC+01:00) Amsterdam, Berlin, …" (no DST known).
    if let Some(rest) = t.strip_prefix("(utc").or_else(|| t.strip_prefix("(gmt")) {
        if rest.starts_with(')') {
            return Some(ZoneRule::Fixed(0));
        }
        let inner = rest.split(')').next()?;
        let compact: String = inner.chars().filter(|c| *c != ':').collect();
        return parse_offset(&compact).map(ZoneRule::Fixed);
    }
    None
}

impl ZoneRule {
    fn offset_at(self, local: i64) -> i64 {
        match self {
            ZoneRule::Fixed(o) => o,
            ZoneRule::Eu(std) => {
                let utc = local - std;
                let y = civil(utc, 0).year;
                let start = timestamp(y, 3, nth_weekday(y, 3, 6, -1), 1, 0, 0);
                let end = timestamp(y, 10, nth_weekday(y, 10, 6, -1), 1, 0, 0);
                if utc >= start && utc < end { std + 3600 } else { std }
            }
            ZoneRule::Us(std) => {
                let y = civil(local, 0).year;
                let start = timestamp(y, 3, nth_weekday(y, 3, 6, 2), 2, 0, 0);
                let end = timestamp(y, 11, nth_weekday(y, 11, 6, 1), 1, 0, 0);
                if local >= start && local < end { std + 3600 } else { std }
            }
        }
    }
}

fn to_utc(dt: Dt, tzid: Option<&str>, zones: &[VTimezone]) -> i64 {
    if dt.utc || dt.date_only {
        return dt.naive;
    }
    let Some(tzid) = tzid else { return dt.naive };
    let want = tzid.trim().trim_matches('"');
    if let Some(z) = zones.iter().find(|z| z.tzid.trim().eq_ignore_ascii_case(want)) {
        if !z.rules.is_empty() {
            return dt.naive - z.offset_at(dt.naive);
        }
    }
    match builtin_zone(want) {
        Some(r) => dt.naive - r.offset_at(dt.naive),
        None => dt.naive,
    }
}

fn strip_mailto(v: &str) -> String {
    let v = v.trim();
    match v.get(..7) {
        Some(s) if s.eq_ignore_ascii_case("mailto:") => v[7..].trim().to_string(),
        _ => v.to_string(),
    }
}

fn address_of(cl: &ContentLine) -> String {
    let v = strip_mailto(&cl.value);
    if v.contains('@') {
        return v;
    }
    match cl.param("EMAIL") {
        Some(e) if e.contains('@') => strip_mailto(e),
        _ => v,
    }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// Reads the first `VEVENT` of an iCalendar text. Returns `None` when there
/// is no event, or the event has neither a `UID` nor a valid `DTSTART`.
pub fn parse_invite(ics: &str) -> Option<Invite> {
    let mut stack: Vec<String> = Vec::new();
    let mut method = String::new();
    let mut event: Vec<ContentLine> = Vec::new();
    let mut in_event = false;
    let mut event_seen = false;
    let mut zones: Vec<VTimezone> = Vec::new();

    for line in unfold(ics, false) {
        let Some(cl) = parse_content_line(&line) else { continue };
        match cl.name.as_str() {
            "BEGIN" => {
                let comp = cl.value.trim().to_ascii_uppercase();
                match comp.as_str() {
                    "VEVENT" if !event_seen && !in_event => in_event = true,
                    "VTIMEZONE" => zones.push(VTimezone::default()),
                    "STANDARD" | "DAYLIGHT" if stack.last().map(|s| s == "VTIMEZONE").unwrap_or(false) => {
                        if let Some(z) = zones.last_mut() {
                            z.rules.push(TzRule::default());
                        }
                    }
                    _ => {}
                }
                stack.push(comp);
            }
            "END" => {
                let comp = cl.value.trim().to_ascii_uppercase();
                // Pop up to and including the matching BEGIN (tolerates junk).
                if let Some(pos) = stack.iter().rposition(|s| *s == comp) {
                    stack.truncate(pos);
                }
                if comp == "VEVENT" && in_event {
                    in_event = false;
                    event_seen = true;
                }
            }
            _ => match stack.last().map(String::as_str) {
                Some("VCALENDAR") if cl.name == "METHOD" => {
                    method = cl.value.trim().to_ascii_uppercase()
                }
                Some("VEVENT") if in_event => event.push(cl),
                Some("VTIMEZONE") if cl.name == "TZID" => {
                    if let Some(z) = zones.last_mut() {
                        z.tzid = cl.value.trim().to_string();
                    }
                }
                Some("STANDARD") | Some("DAYLIGHT") => {
                    let in_tz = stack.len() >= 2 && stack[stack.len() - 2] == "VTIMEZONE";
                    if let (true, Some(r)) = (in_tz, zones.last_mut().and_then(|z| z.rules.last_mut())) {
                        match cl.name.as_str() {
                            "DTSTART" => r.start = parse_dt(&cl.value),
                            "TZOFFSETFROM" => r.offset_from = parse_offset(&cl.value),
                            "TZOFFSETTO" => r.offset_to = parse_offset(&cl.value),
                            "RRULE" => r.rrule = Some(cl.value.trim().to_string()),
                            _ => {}
                        }
                    }
                }
                _ => {}
            },
        }
    }
    if !event_seen && !in_event {
        return None;
    }

    let mut inv = Invite {
        method: if method.is_empty() { "PUBLISH".into() } else { method },
        uid: String::new(),
        summary: String::new(),
        location: String::new(),
        description: String::new(),
        organizer: None,
        attendees: Vec::new(),
        start: 0,
        end: 0,
        all_day: false,
        tzid: None,
        sequence: 0,
        recurrence: None,
        status: String::new(),
        raw: ics.to_string(),
    };
    let mut start: Option<Dt> = None;
    let mut end: Option<(Dt, Option<String>)> = None;
    let mut duration: Option<i64> = None;
    for cl in &event {
        let text = || unescape_text(&cl.value).trim().to_string();
        match cl.name.as_str() {
            "UID" => inv.uid = cl.value.trim().to_string(),
            "SUMMARY" => inv.summary = text(),
            "LOCATION" => inv.location = text(),
            "DESCRIPTION" => inv.description = unescape_text(&cl.value),
            "STATUS" => inv.status = cl.value.trim().to_ascii_uppercase(),
            "SEQUENCE" => inv.sequence = cl.value.trim().parse().unwrap_or(0),
            "RRULE" => inv.recurrence = Some(cl.value.trim().to_string()),
            "ORGANIZER" => {
                inv.organizer = Some((cl.param("CN").unwrap_or("").trim().to_string(), address_of(cl)))
            }
            "ATTENDEE" => {
                let email = address_of(cl);
                if email.is_empty() {
                    continue;
                }
                inv.attendees.push(Attendee {
                    name: cl.param("CN").unwrap_or("").trim().to_string(),
                    email,
                    partstat: PartStat::from_ical(cl.param("PARTSTAT").unwrap_or("")),
                    rsvp: cl.param("RSVP").map(|v| v.eq_ignore_ascii_case("TRUE")).unwrap_or(false),
                });
            }
            "DTSTART" => {
                if let Some(mut d) = parse_dt(&cl.value) {
                    if cl.param("VALUE").map(|v| v.eq_ignore_ascii_case("DATE")).unwrap_or(false) {
                        d.date_only = true;
                    }
                    start = Some(d);
                    inv.tzid = cl.param("TZID").map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
                }
            }
            "DTEND" => {
                if let Some(d) = parse_dt(&cl.value) {
                    end = Some((d, cl.param("TZID").map(|t| t.to_string())));
                }
            }
            "DURATION" => duration = parse_duration(&cl.value),
            _ => {}
        }
    }
    if inv.uid.is_empty() && start.is_none() {
        return None;
    }
    if let Some(s) = start {
        inv.all_day = s.date_only;
        inv.start = to_utc(s, inv.tzid.as_deref(), &zones);
        inv.end = match (end, duration) {
            (Some((e, tz)), _) => {
                let tz = tz.or_else(|| inv.tzid.clone());
                if inv.all_day { e.naive } else { to_utc(e, tz.as_deref(), &zones) }
            }
            (None, Some(d)) => inv.start + d,
            (None, None) => inv.start + if inv.all_day { 86_400 } else { 0 },
        };
        if inv.end < inv.start {
            inv.end = inv.start;
        }
    }
    Some(inv)
}

// ---------------------------------------------------------------------------
// Replying
// ---------------------------------------------------------------------------

fn fmt_utc(ts: i64) -> String {
    let c = civil(ts, 0);
    format!("{:04}{:02}{:02}T{:02}{:02}{:02}Z", c.year, c.month, c.day, c.hour, c.minute, c.second)
}

fn fmt_date(ts: i64) -> String {
    let c = civil(ts, 0);
    format!("{:04}{:02}{:02}", c.year, c.month, c.day)
}

/// A parameter value, quoted, with characters that cannot appear removed.
fn param_value(s: &str) -> String {
    let clean: String = s.chars().filter(|c| *c != '"' && !c.is_control()).collect();
    format!("\"{}\"", clean.trim())
}

/// Builds the iMIP `METHOD:REPLY` calendar for answering `inv` as the given
/// attendee. Times are written in UTC (dates for all-day events); lines end
/// in CRLF and are folded at 75 octets.
pub fn build_reply(inv: &Invite, attendee_email: &str, attendee_name: &str, partstat: PartStat, now: i64) -> String {
    let mut lines: Vec<String> = vec![
        "BEGIN:VCALENDAR".into(),
        "VERSION:2.0".into(),
        "PRODID:-//Zheer Khalid//MailForge//EN".into(),
        "METHOD:REPLY".into(),
        "BEGIN:VEVENT".into(),
        format!("UID:{}", inv.uid),
        format!("SEQUENCE:{}", inv.sequence),
        format!("DTSTAMP:{}", fmt_utc(now)),
    ];
    if inv.all_day {
        lines.push(format!("DTSTART;VALUE=DATE:{}", fmt_date(inv.start)));
        lines.push(format!("DTEND;VALUE=DATE:{}", fmt_date(inv.end.max(inv.start + 86_400))));
    } else {
        lines.push(format!("DTSTART:{}", fmt_utc(inv.start)));
        lines.push(format!("DTEND:{}", fmt_utc(inv.end)));
    }
    if !inv.summary.is_empty() {
        lines.push(format!("SUMMARY:{}", escape_text(&inv.summary)));
    }
    if let Some((name, email)) = &inv.organizer {
        let cn = if name.trim().is_empty() { String::new() } else { format!(";CN={}", param_value(name)) };
        lines.push(format!("ORGANIZER{cn}:mailto:{}", email.trim()));
    }
    let cn = if attendee_name.trim().is_empty() {
        String::new()
    } else {
        format!(";CN={}", param_value(attendee_name))
    };
    lines.push(format!(
        "ATTENDEE;PARTSTAT={}{cn}:mailto:{}",
        partstat.as_ical(),
        strip_mailto(attendee_email)
    ));
    lines.push("END:VEVENT".into());
    lines.push("END:VCALENDAR".into());
    lines.iter().map(|l| fold_line(l)).collect()
}

/// The subject for a reply mail: "Accepted: Team lunch", "Declined: …",
/// "Tentative: …" (and "Reply: …" for no decision).
pub fn reply_subject(inv: &Invite, partstat: PartStat) -> String {
    let word = match partstat {
        PartStat::Accepted => "Accepted",
        PartStat::Declined => "Declined",
        PartStat::Tentative => "Tentative",
        PartStat::NeedsAction => "Reply",
    };
    let summary = if inv.summary.trim().is_empty() { "(no title)" } else { inv.summary.trim() };
    format!("{word}: {summary}")
}

fn day_text(ts: i64, offset: i64) -> String {
    let c = civil(ts, offset);
    format!("{} {} {} {}", WEEKDAYS[c.weekday], c.day, MONTHS[(c.month - 1) as usize], c.year)
}

fn hm(ts: i64, offset: i64) -> String {
    let c = civil(ts, offset);
    format!("{:02}:{:02}", c.hour, c.minute)
}

/// When the event happens, in the viewer's time (`utc_offset_secs`):
/// "Tue 8 Dec 2026, 10:00 – 11:00", "Tue 8 Dec 2026, all day",
/// "Tue 8 Dec 2026, 22:00 – Wed 9 Dec 2026, 01:00" or
/// "Tue 8 Dec 2026 – Thu 10 Dec 2026, all day". All-day dates are shown as
/// written, without shifting.
pub fn describe_time(inv: &Invite, utc_offset_secs: i64) -> String {
    if inv.all_day {
        let last = (inv.end - 86_400).max(inv.start);
        let a = day_text(inv.start, 0);
        let b = day_text(last, 0);
        return if a == b { format!("{a}, all day") } else { format!("{a} – {b}, all day") };
    }
    let off = utc_offset_secs;
    let a = day_text(inv.start, off);
    if inv.end <= inv.start {
        return format!("{a}, {}", hm(inv.start, off));
    }
    let b = day_text(inv.end, off);
    if a == b {
        format!("{a}, {} – {}", hm(inv.start, off), hm(inv.end, off))
    } else {
        format!("{a}, {} – {b}, {}", hm(inv.start, off), hm(inv.end, off))
    }
}

/// The current answer of whichever of `my_emails` is invited (compared
/// case-insensitively), or `None` if none of them is an attendee.
pub fn my_partstat(inv: &Invite, my_emails: &[String]) -> Option<PartStat> {
    inv.attendees
        .iter()
        .find(|a| my_emails.iter().any(|m| strip_mailto(m).eq_ignore_ascii_case(a.email.trim())))
        .map(|a| a.partstat)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUTLOOK: &str = "BEGIN:VCALENDAR\r\n\
METHOD:REQUEST\r\n\
PRODID:Microsoft Exchange Server 2010\r\n\
VERSION:2.0\r\n\
BEGIN:VTIMEZONE\r\n\
TZID:W. Europe Standard Time\r\n\
BEGIN:STANDARD\r\n\
DTSTART:16010101T030000\r\n\
TZOFFSETFROM:+0200\r\n\
TZOFFSETTO:+0100\r\n\
RRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=-1SU;BYMONTH=10\r\n\
END:STANDARD\r\n\
BEGIN:DAYLIGHT\r\n\
DTSTART:16010101T020000\r\n\
TZOFFSETFROM:+0100\r\n\
TZOFFSETTO:+0200\r\n\
RRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=-1SU;BYMONTH=3\r\n\
END:DAYLIGHT\r\n\
END:VTIMEZONE\r\n\
BEGIN:VEVENT\r\n\
ORGANIZER;CN=Bob Example:mailto:bob@example.test\r\n\
ATTENDEE;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE;CN=ژیار ئەحمەد:\r\n mailto:Zhyar@Example.test\r\n\
ATTENDEE;ROLE=OPT-PARTICIPANT;PARTSTAT=ACCEPTED;RSVP=FALSE;CN=\"Example, Alice\":MAILTO:alice@example.test\r\n\
DESCRIPTION;LANGUAGE=en-US:Agenda\\n\r\n\
UID:040000008200E00074C5B7101A82E00800000000\r\n\
SUMMARY;LANGUAGE=ckb:کۆبوونەوەی هەفتانە\r\n\
DTSTART;TZID=W. Europe Standard Time:20261208T100000\r\n\
DTEND;TZID=W. Europe Standard Time:20261208T110000\r\n\
SEQUENCE:2\r\n\
LOCATION;LANGUAGE=en-US:Room 1\r\n\
STATUS:CONFIRMED\r\n\
RRULE:FREQ=WEEKLY;BYDAY=TU\r\n\
BEGIN:VALARM\r\n\
DESCRIPTION:REMINDER\r\n\
TRIGGER;RELATED=START:-PT15M\r\n\
ACTION:DISPLAY\r\n\
END:VALARM\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

    #[test]
    fn outlook_with_vtimezone() {
        let inv = parse_invite(OUTLOOK).unwrap();
        assert_eq!(inv.method, "REQUEST");
        assert_eq!(inv.summary, "کۆبوونەوەی هەفتانە");
        assert_eq!(inv.description, "Agenda\n");
        assert_eq!(inv.location, "Room 1");
        assert_eq!(inv.tzid.as_deref(), Some("W. Europe Standard Time"));
        // Winter: UTC+1.
        assert_eq!(inv.start, timestamp(2026, 12, 8, 9, 0, 0));
        assert_eq!(inv.end, timestamp(2026, 12, 8, 10, 0, 0));
        assert_eq!(inv.sequence, 2);
        assert_eq!(inv.recurrence.as_deref(), Some("FREQ=WEEKLY;BYDAY=TU"));
        assert_eq!(inv.organizer, Some(("Bob Example".into(), "bob@example.test".into())));
        assert_eq!(inv.attendees.len(), 2);
        assert_eq!(inv.attendees[0].name, "ژیار ئەحمەد");
        assert_eq!(inv.attendees[0].email, "Zhyar@Example.test");
        assert!(inv.attendees[0].rsvp);
        assert_eq!(inv.attendees[1].name, "Example, Alice");
        assert_eq!(inv.attendees[1].partstat, PartStat::Accepted);
        assert_eq!(describe_time(&inv, 3600), "Tue 8 Dec 2026, 10:00 – 11:00");
        assert_eq!(describe_time(&inv, 0), "Tue 8 Dec 2026, 09:00 – 10:00");
        assert_eq!(my_partstat(&inv, &["zhyar@example.test".into()]), Some(PartStat::NeedsAction));
        assert_eq!(my_partstat(&inv, &["nobody@example.test".into()]), None);

        // Summer: UTC+2; and both sides of the March switch (29 Mar 2026).
        let at = |local: &str| {
            parse_invite(&OUTLOOK.replace("20261208T100000", local)).unwrap().start
        };
        assert_eq!(at("20260715T100000"), timestamp(2026, 7, 15, 8, 0, 0));
        assert_eq!(at("20260328T120000"), timestamp(2026, 3, 28, 11, 0, 0));
        assert_eq!(at("20260329T030000"), timestamp(2026, 3, 29, 1, 0, 0));
        assert_eq!(at("20261024T120000"), timestamp(2026, 10, 24, 10, 0, 0));
        assert_eq!(at("20261025T120000"), timestamp(2026, 10, 25, 11, 0, 0));
    }

    #[test]
    fn builtin_zones_without_vtimezone() {
        let ev = |tz: &str, local: &str| {
            parse_invite(&format!(
                "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:x\nDTSTART;TZID={tz}:{local}\nEND:VEVENT\nEND:VCALENDAR\n"
            ))
            .unwrap()
        };
        assert_eq!(ev("Europe/Berlin", "20260715T100000").start, timestamp(2026, 7, 15, 8, 0, 0));
        assert_eq!(ev("Europe/London", "20261208T100000").start, timestamp(2026, 12, 8, 10, 0, 0));
        assert_eq!(ev("\"Asia/Baghdad\"", "20261208T100000").start, timestamp(2026, 12, 8, 7, 0, 0));
        assert_eq!(ev("America/New_York", "20260715T100000").start, timestamp(2026, 7, 15, 14, 0, 0));
        assert_eq!(ev("America/New_York", "20261208T100000").start, timestamp(2026, 12, 8, 15, 0, 0));
        assert_eq!(ev("W. Europe Standard Time", "20261208T100000").start, timestamp(2026, 12, 8, 9, 0, 0));
        assert_eq!(ev("/mozilla.org/20050126_1/Europe/Berlin", "20261208T100000").start, timestamp(2026, 12, 8, 9, 0, 0));
        assert_eq!(ev("\"(UTC+03:30) Tehran\"", "20261208T100000").start, timestamp(2026, 12, 8, 6, 30, 0));
        let unknown = ev("Mars/Olympus_Mons", "20261208T100000");
        assert_eq!(unknown.start, timestamp(2026, 12, 8, 10, 0, 0));
        assert_eq!(unknown.tzid.as_deref(), Some("Mars/Olympus_Mons"));
        assert_eq!(unknown.method, "PUBLISH");
    }

    #[test]
    fn google_utc_invite_with_folded_description() {
        let long = "Hi all\\, please join\\; bring notes.\\nSecond line: سارا علي will present\\, then Q&A. ".repeat(3);
        let mut desc_line = format!("DESCRIPTION:{long}");
        // Fold it like Google does (75 octets).
        desc_line = fold_line(&desc_line);
        let ics = format!(
            "BEGIN:VCALENDAR\r\nPRODID:-//Google Inc//Google Calendar 70.9054//EN\r\nVERSION:2.0\r\nCALSCALE:GREGORIAN\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\n\
DTSTART:20261208T100000Z\r\nDTEND:20261208T110000Z\r\nDTSTAMP:20261201T080000Z\r\n\
ORGANIZER;CN=alice@example.test:mailto:alice@example.test\r\nUID:abc123@google.com\r\n\
ATTENDEE;CUTYPE=INDIVIDUAL;ROLE=REQ-PARTICIPANT;PARTSTAT=TENTATIVE;RSVP=TRUE\r\n ;CN=\"Bob Example\";X-NUM-GUESTS=0:mailto:bob@example.test\r\n\
{desc_line}SEQUENCE:0\r\nSTATUS:CONFIRMED\r\nSUMMARY:Planning\\, Q1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        assert!(desc_line.contains("\r\n "));
        let inv = parse_invite(&ics).unwrap();
        assert_eq!(inv.start, timestamp(2026, 12, 8, 10, 0, 0));
        assert_eq!(inv.end, timestamp(2026, 12, 8, 11, 0, 0));
        assert!(!inv.all_day);
        assert_eq!(inv.tzid, None);
        assert_eq!(inv.summary, "Planning, Q1");
        let expected = "Hi all, please join; bring notes.\nSecond line: سارا علي will present, then Q&A. ".repeat(3);
        assert_eq!(inv.description, expected);
        assert_eq!(inv.attendees[0].name, "Bob Example");
        assert_eq!(inv.attendees[0].partstat, PartStat::Tentative);
        assert_eq!(my_partstat(&inv, &["BOB@example.test".into()]), Some(PartStat::Tentative));
    }

    #[test]
    fn all_day_and_duration() {
        let one = parse_invite("BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:d1\nSUMMARY:Holiday\nDTSTART;VALUE=DATE:20261208\nDTEND;VALUE=DATE:20261209\nEND:VEVENT\nEND:VCALENDAR").unwrap();
        assert!(one.all_day);
        assert_eq!(one.start, timestamp(2026, 12, 8, 0, 0, 0));
        assert_eq!(describe_time(&one, -5 * 3600), "Tue 8 Dec 2026, all day");
        let multi = parse_invite("BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:d2\nDTSTART;VALUE=DATE:20261208\nDTEND;VALUE=DATE:20261211\nEND:VEVENT\nEND:VCALENDAR").unwrap();
        assert_eq!(describe_time(&multi, 3600), "Tue 8 Dec 2026 – Thu 10 Dec 2026, all day");
        let no_end = parse_invite("BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:d3\nDTSTART;VALUE=DATE:20261208\nEND:VEVENT\nEND:VCALENDAR").unwrap();
        assert_eq!(no_end.end - no_end.start, 86_400);

        let dur = parse_invite("BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:d4\nDTSTART:20261208T223000Z\nDURATION:PT1H45M\nEND:VEVENT\nEND:VCALENDAR").unwrap();
        assert_eq!(dur.end - dur.start, 6300);
        assert_eq!(describe_time(&dur, 0), "Tue 8 Dec 2026, 22:30 – Wed 9 Dec 2026, 00:15");
        assert_eq!(parse_duration("P1W2DT3H"), Some(7 * 86400 + 2 * 86400 + 3 * 3600));
        assert_eq!(parse_duration("-PT15M"), Some(-900));
        assert_eq!(parse_duration("P1X"), None);
    }

    #[test]
    fn cancel_method() {
        let inv = parse_invite("BEGIN:VCALENDAR\r\nMETHOD:CANCEL\r\nBEGIN:VEVENT\r\nUID:c1\r\nSEQUENCE:3\r\nSTATUS:CANCELLED\r\nSUMMARY:کۆبوونەوە\r\nDTSTART:20261208T100000Z\r\nORGANIZER:mailto:bob@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").unwrap();
        assert_eq!(inv.method, "CANCEL");
        assert_eq!(inv.status, "CANCELLED");
        assert_eq!(inv.sequence, 3);
        assert_eq!(inv.organizer, Some((String::new(), "bob@example.test".into())));
        assert_eq!(describe_time(&inv, 0), "Tue 8 Dec 2026, 10:00");
    }

    #[test]
    fn reply_round_trip() {
        let inv = parse_invite(OUTLOOK).unwrap();
        let now = timestamp(2026, 12, 5, 12, 0, 0);
        let name = "ژیار ئەحمەد \"the\" engineer with a rather long display name";
        let reply = build_reply(&inv, "mailto:zhyar@example.test", name, PartStat::Accepted, now);
        assert!(reply.contains("PRODID:-//Zheer Khalid//MailForge//EN\r\n"));
        assert!(reply.contains("DTSTART:20261208T090000Z\r\n"));
        assert!(reply.contains("DTSTAMP:20261205T120000Z\r\n"));
        for l in reply.split("\r\n") {
            assert!(l.len() <= 75, "{l}");
        }
        assert!(reply.ends_with("END:VCALENDAR\r\n"));
        let back = parse_invite(&reply).unwrap();
        assert_eq!(back.method, "REPLY");
        assert_eq!(back.uid, inv.uid);
        assert_eq!(back.sequence, 2);
        assert_eq!(back.start, inv.start);
        assert_eq!(back.end, inv.end);
        assert_eq!(back.summary, inv.summary);
        assert_eq!(back.organizer, inv.organizer);
        assert_eq!(back.attendees.len(), 1);
        assert_eq!(back.attendees[0].email, "zhyar@example.test");
        assert_eq!(back.attendees[0].name, "ژیار ئەحمەد the engineer with a rather long display name");
        assert_eq!(back.attendees[0].partstat, PartStat::Accepted);
        assert_eq!(reply_subject(&inv, PartStat::Accepted), "Accepted: کۆبوونەوەی هەفتانە");
        assert_eq!(reply_subject(&inv, PartStat::Declined), "Declined: کۆبوونەوەی هەفتانە");
        assert_eq!(reply_subject(&inv, PartStat::Tentative), "Tentative: کۆبوونەوەی هەفتانە");

        let all_day = parse_invite("BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:d1\nDTSTART;VALUE=DATE:20261208\nEND:VEVENT\nEND:VCALENDAR").unwrap();
        let r = build_reply(&all_day, "a@example.test", "", PartStat::Declined, now);
        let back = parse_invite(&r).unwrap();
        assert!(back.all_day);
        assert_eq!(back.start, all_day.start);
        assert_eq!(back.attendees[0].partstat, PartStat::Declined);
    }

    #[test]
    fn garbage_is_none() {
        for s in [
            "",
            "hello",
            "BEGIN:VCALENDAR\nEND:VCALENDAR",
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:no uid no start\nEND:VEVENT",
            "BEGIN:VEVENT\nDTSTART:notadate\nEND:VEVENT",
            "\u{0}\u{1}BEGIN:\n:::\n;;;",
        ] {
            assert!(parse_invite(s).is_none(), "{s:?}");
        }
        // Odd but tolerable input does not panic.
        let _ = parse_invite("BEGIN:VEVENT\nUID:u\nDTSTART;TZID=X:20261399T999999\nDTEND:2\nDURATION:P\nEND:VCALENDAR");
        let _ = parse_invite("BEGIN:VCALENDAR\nBEGIN:VTIMEZONE\nTZID:Z\nBEGIN:STANDARD\nRRULE:FREQ=YEARLY;BYMONTH=13;BYDAY=9XX\nTZOFFSETTO:+99\nEND:STANDARD\nEND:VTIMEZONE\nBEGIN:VEVENT\nUID:u\nDTSTART;TZID=Z:20261208T100000\nEND:VEVENT");
        assert!(parse_invite("BEGIN:VEVENT\nUID:only-uid\nEND:VEVENT").is_some());
    }

    #[test]
    fn odd_values_do_not_panic() {
        assert_eq!(parse_duration("P1DT2H"), Some(93_600));
        assert_eq!(parse_duration("P99999999999999999W"), None);
        assert_eq!(parse_duration("P9999999W"), None);
        // Bytes 0..7 end inside a letter.
        assert_eq!(strip_mailto("سارا علي"), "سارا علي");
        assert_eq!(strip_mailto("MAILTO:a@b.test"), "a@b.test");
    }
}
