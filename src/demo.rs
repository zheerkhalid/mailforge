//! Invented accounts and mail for `--demo` and screenshots. Nothing here
//! touches a real account: the store lives in a temporary folder and the
//! servers (`*.example`) do not exist.

use crate::account::{Account, Identity, Security, Server};
use crate::store::{self, NewMessage, Role, Store};

struct M<'a> {
    folder: &'a str,
    from: (&'a str, &'a str),
    to: &'a str,
    cc: &'a str,
    subject: &'a str,
    /// Minutes before now.
    ago: i64,
    id: &'a str,
    reply_to: &'a str,
    text: &'a str,
    html: Option<&'a str>,
    flags: i64,
    keywords: &'a [&'a str],
    attachments: &'a [(&'a str, &'a str)],
    extra_headers: &'a str,
    calendar: Option<&'a str>,
}

impl Default for M<'_> {
    fn default() -> Self {
        M { folder: "INBOX", from: ("", ""), to: "", cc: "", subject: "", ago: 0, id: "", reply_to: "", text: "", html: None, flags: 0, keywords: &[], attachments: &[], extra_headers: "", calendar: None }
    }
}

fn b64(data: &[u8]) -> String {
    use base64::Engine;
    let s = base64::engine::general_purpose::STANDARD.encode(data);
    s.as_bytes().chunks(76).map(|c| String::from_utf8_lossy(c).to_string()).collect::<Vec<_>>().join("\r\n")
}

fn enc_header(s: &str) -> String {
    if s.is_ascii() {
        s.to_string()
    } else {
        use base64::Engine;
        format!("=?utf-8?B?{}?=", base64::engine::general_purpose::STANDARD.encode(s.as_bytes()))
    }
}

fn mailbox(name: &str, email: &str) -> String {
    if name.is_empty() {
        email.to_string()
    } else {
        format!("{} <{email}>", enc_header(name))
    }
}

fn png(color: [u8; 3], w: u32, h: u32) -> Vec<u8> {
    let mut img = image::RgbImage::new(w, h);
    for (x, y, p) in img.enumerate_pixels_mut() {
        let t = (x + y) as f32 / (w + h) as f32;
        *p = image::Rgb([(color[0] as f32 * (0.6 + 0.4 * t)) as u8, (color[1] as f32 * (0.6 + 0.4 * t)) as u8, (color[2] as f32 * (0.7 + 0.3 * t)) as u8]);
    }
    let mut out = Vec::new();
    let _ = image::DynamicImage::ImageRgb8(img).write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png);
    out
}

fn attachment_bytes(name: &str) -> Vec<u8> {
    if name.ends_with(".png") {
        let c = match name.len() % 3 {
            0 => [0x2d, 0xd4, 0xbf],
            1 => [0xf5, 0x9e, 0x0b],
            _ => [0x3b, 0x82, 0xf6],
        };
        png(c, 320, 200)
    } else if name.ends_with(".pdf") {
        b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj 2 0 obj<</Type/Pages/Count 0/Kids[]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n".to_vec()
    } else {
        format!("Invented sample file: {name}\n").into_bytes()
    }
}

fn build(m: &M, now: i64) -> Vec<u8> {
    let date = crate::util::rfc2822(now - m.ago * 60, 0);
    let mut h = format!(
        "From: {}\r\nTo: {}\r\nSubject: {}\r\nDate: {date}\r\nMessage-ID: <{}@demo.example>\r\nMIME-Version: 1.0\r\n",
        mailbox(m.from.0, m.from.1),
        m.to,
        enc_header(m.subject),
        m.id
    );
    if !m.cc.is_empty() {
        h.push_str(&format!("Cc: {}\r\n", m.cc));
    }
    if !m.reply_to.is_empty() {
        h.push_str(&format!("In-Reply-To: <{0}@demo.example>\r\nReferences: <{0}@demo.example>\r\n", m.reply_to));
    }
    h.push_str(m.extra_headers);
    let text_part = format!("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n", b64(m.text.as_bytes()));
    let mut body_part = match m.html {
        Some(html) => format!(
            "Content-Type: multipart/alternative; boundary=\"alt\"\r\n\r\n--alt\r\n{text_part}--alt\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--alt--\r\n",
            b64(html.as_bytes())
        ),
        None => text_part,
    };
    if let Some(ics) = m.calendar {
        body_part = format!(
            "Content-Type: multipart/alternative; boundary=\"cal\"\r\n\r\n--cal\r\n{body_part}--cal\r\nContent-Type: text/calendar; charset=utf-8; method=REQUEST\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--cal--\r\n",
            b64(ics.as_bytes())
        );
    }
    if m.attachments.is_empty() {
        return format!("{h}{body_part}").into_bytes();
    }
    let mut out = format!("{h}Content-Type: multipart/mixed; boundary=\"mix\"\r\n\r\n--mix\r\n{body_part}");
    for (name, mime) in m.attachments {
        out.push_str(&format!(
            "--mix\r\nContent-Type: {mime}; name=\"{name}\"\r\nContent-Disposition: attachment; filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            b64(&attachment_bytes(name))
        ));
    }
    out.push_str("--mix--\r\n");
    out.into_bytes()
}

const AUTH_OK: &str = "Authentication-Results: mx.harbor.example; dkim=pass header.d=northwind.example; spf=pass smtp.mailfrom=northwind.example; dmarc=pass header.from=northwind.example\r\nReceived: from mail.northwind.example by mx.harbor.example with ESMTPS; Sat, 05 Dec 2026 09:00:00 +0000\r\n";

fn invite(now: i64) -> String {
    let start = now + 2 * 86400 - (now % 86400) + 10 * 3600;
    let fmt = |t: i64| {
        let c = crate::util::civil(t, 0);
        format!("{:04}{:02}{:02}T{:02}{:02}00Z", c.year, c.month, c.day, c.hour, c.minute)
    };
    format!(
        "BEGIN:VCALENDAR\r\nPRODID:-//Demo//Calendar//EN\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:design-review-42@demo.example\r\nDTSTAMP:{}\r\nDTSTART:{}\r\nDTEND:{}\r\nSUMMARY:Design review: onboarding screens\r\nLOCATION:Room 4B / video link in the agenda\r\nORGANIZER;CN=Sara Lind:mailto:sara.lind@northwind.example\r\nATTENDEE;CN=Alex Rivera;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:alex.rivera@harbor.example\r\nATTENDEE;CN=Omar Haddad;PARTSTAT=ACCEPTED:mailto:omar.haddad@northwind.example\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        fmt(now),
        fmt(start),
        fmt(start + 3600)
    )
}

/// Creates the demo store. Returns it with the work account first.
pub fn create() -> Result<Store, String> {
    let store = Store::open_temp("demo")?;
    let now = crate::util::now();
    let server = |host: &str, port| Server { host: host.into(), port, security: Security::Tls, username: String::new(), ..Default::default() };
    let mut work = Account {
        name: "Work".into(),
        incoming: server("imap.harbor.example", 993),
        outgoing: server("smtp.harbor.example", 465),
        identities: vec![Identity { name: "Alex Rivera".into(), email: "alex.rivera@harbor.example".into(), signature: "Alex Rivera\nProduct lead, Harbor Labs".into(), ..Default::default() }],
        color: crate::account::ACCOUNT_COLORS[0],
        ..Default::default()
    };
    let mut home = Account {
        name: "Personal".into(),
        incoming: server("imap.home.example", 993),
        outgoing: server("smtp.home.example", 465),
        identities: vec![Identity { name: "Alex".into(), email: "alex@home.example".into(), ..Default::default() }],
        color: crate::account::ACCOUNT_COLORS[2],
        ..Default::default()
    };
    store.save_account(&mut work)?;
    store.save_account(&mut home)?;
    for (a, extra) in [(&work, &["Projects", "Projects/Launch", "Receipts", "Newsletters"][..]), (&home, &["Family", "Travel"][..])] {
        for (path, role) in [("INBOX", Role::Inbox), ("Drafts", Role::Drafts), ("Sent", Role::Sent), ("Archive", Role::Archive), ("Junk", Role::Junk), ("Trash", Role::Trash)] {
            let id = store.upsert_folder(a.id, path, "/", role, false)?;
            store.update_folder_state(id, 1, 100, 0)?;
        }
        for p in extra {
            let id = store.upsert_folder(a.id, p, "/", Role::Other, false)?;
            store.update_folder_state(id, 1, 100, 0)?;
        }
    }
    store.save_tag("$label1", "Important", 0xef4444)?;
    store.save_tag("launch", "Launch", 0x14b8a6)?;
    store.save_tag("finance", "Finance", 0xf59e0b)?;
    store.save_search("Unread from Sara", "from:sara is:unread")?;
    store.save_search("PDFs this year", "filename:pdf after:2026")?;

    let me = "Alex Rivera <alex.rivera@harbor.example>";
    let sara = ("Sara Lind", "sara.lind@northwind.example");
    let omar = ("Omar Haddad", "omar.haddad@northwind.example");
    let inv = invite(now);
    let work_mail: Vec<M> = vec![
        M { from: sara, to: me, cc: "Omar Haddad <omar.haddad@northwind.example>", subject: "Q3 launch plan", ago: 60 * 26, id: "launch1", text: "Hi Alex,\n\nAttached is the first draft of the Q3 launch plan. The main open question is whether we ship the import tool in the first wave or keep it for the follow-up.\n\nCould you look at the timeline on page 2 before Thursday?\n\nThanks,\nSara", flags: store::SEEN, keywords: &["launch"], attachments: &[("launch-plan-v1.pdf", "application/pdf")], extra_headers: AUTH_OK, ..Default::default() },
        M { folder: "Sent", from: ("Alex Rivera", "alex.rivera@harbor.example"), to: "Sara Lind <sara.lind@northwind.example>", cc: "Omar Haddad <omar.haddad@northwind.example>", subject: "Re: Q3 launch plan", ago: 60 * 20, id: "launch2", reply_to: "launch1", text: "Thanks Sara, this reads well.\n\nI'd keep the import tool in the first wave: it is what most of the beta testers asked for. The timeline looks tight around the store review, so let's add a week of buffer there.\n\nAlex\n\n> Attached is the first draft of the Q3 launch plan.", flags: store::SEEN, ..Default::default() },
        M { from: omar, to: me, cc: "Sara Lind <sara.lind@northwind.example>", subject: "Re: Q3 launch plan", ago: 95, id: "launch3", reply_to: "launch2", text: "Agree on the import tool. I checked with the store team: review usually takes 3 to 5 days, so one week of buffer is enough.\n\nI updated the plan with the new dates.\n\nOmar", flags: 0, keywords: &["launch"], attachments: &[("launch-plan-v2.pdf", "application/pdf"), ("timeline.png", "image/png")], extra_headers: AUTH_OK, ..Default::default() },
        M { from: ("ژیار ئەحمەد", "zhyar.ahmad@northwind.example"), to: me, subject: "کۆبوونەوەی هەفتانەی تیم", ago: 38, id: "ku1", text: "سڵاو ئەلێکس،\n\nکۆبوونەوەی هەفتانەی تیم بۆ ڕۆژی دووشەممە کاتژمێر ١٠ی بەیانی دانرا. تکایە ڕاپۆرتی پێشکەوتنی پرۆژەکە لەگەڵ خۆت بهێنە.\n\nسوپاس،\nژیار", flags: 0, keywords: &["$label1"], extra_headers: AUTH_OK, ..Default::default() },
        M { from: ("ليلى حسن", "layla.hassan@northwind.example"), to: me, subject: "تقرير المبيعات الشهري", ago: 60 * 5, id: "ar1", text: "مرحباً أليكس،\n\nأرفقت تقرير المبيعات لشهر نوفمبر. ارتفعت المبيعات بنسبة ١٢٪ مقارنة بالشهر الماضي.\n\nمع التحية،\nليلى", flags: store::SEEN, attachments: &[("sales-november.pdf", "application/pdf")], keywords: &["finance"], extra_headers: AUTH_OK, ..Default::default() },
        M { from: sara, to: me, subject: "Invitation: Design review: onboarding screens", ago: 140, id: "invite1", text: "Sara Lind invites you to a design review of the new onboarding screens.", calendar: Some(&inv), extra_headers: AUTH_OK, ..Default::default() },
        M { folder: "Newsletters", from: ("Field Notes Weekly", "news@fieldnotes.example"), to: me, subject: "Five ideas for calmer product launches", ago: 60 * 9, id: "news1", text: "This week: five ideas for calmer product launches, and a reading list.", html: Some("<html><body style=\"font-family:Georgia,serif;max-width:620px;margin:auto\"><img src=\"https://cdn.fieldnotes.example/header.png\" width=\"620\" alt=\"Field Notes\"><h1 style=\"color:#0f766e\">Five ideas for calmer launches</h1><p>Launches go wrong in predictable ways. This week we look at five habits that teams use to keep them boring.</p><ol><li><b>Freeze scope a week early.</b> Late features cause most launch-day bugs.</li><li><b>Rehearse the rollback.</b> If you have never undone a release, you cannot.</li><li><b>Write the announcement first.</b> It shows what actually matters.</li></ol><p><a href=\"https://fieldnotes.example/read?utm_source=newsletter&utm_campaign=w49\">Read the full issue</a></p><img src=\"https://t.mailstat.example/open/9f2c.gif\" width=\"1\" height=\"1\"></body></html>"), flags: 0, extra_headers: "List-Id: Field Notes <weekly.fieldnotes.example>\r\nList-Unsubscribe: <https://fieldnotes.example/unsub/abc>, <mailto:unsub@fieldnotes.example>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n", ..Default::default() },
        M { from: ("Account Security", "security@harb0r-support.example"), to: me, subject: "Action required: your mailbox will be closed", ago: 60 * 3, id: "phish1", text: "Your mailbox is over its limit and will be closed today. Confirm your password here to keep it.", html: Some("<p>Dear user,</p><p>Your mailbox is over its limit and <b>will be closed today</b>.</p><p><a href=\"https://harb0r-login.example/verify\">https://harbor.example/account</a></p><p>IT Service Desk</p>"), extra_headers: "Authentication-Results: mx.harbor.example; dkim=fail header.d=harb0r-support.example; spf=softfail; dmarc=fail header.from=harb0r-support.example\r\nReceived: from mail.harb0r-support.example by mx.harbor.example with ESMTP; Sat, 05 Dec 2026 09:00:00 +0000\r\n", ..Default::default() },
        M { folder: "Receipts", from: ("Corner Bakery", "orders@cornerbakery.example"), to: me, subject: "Your order #4821 is ready", ago: 60 * 30, id: "rcpt1", text: "Thank you for your order! Total: 18.40. Pick it up any time before 6 pm.", flags: store::SEEN, keywords: &["finance"], attachments: &[("receipt-4821.pdf", "application/pdf")], ..Default::default() },
        M { from: omar, to: me, subject: "Beta feedback summary", ago: 60 * 50, id: "beta1", text: "Hi Alex,\n\nHere is the summary of the beta feedback: 41 responses, mostly positive. The top requests are dark mode, better search and import from other apps. Details in the spreadsheet.\n\nOmar", flags: store::SEEN | store::FLAGGED, attachments: &[("beta-feedback.csv", "text/csv")], extra_headers: AUTH_OK, ..Default::default() },
        M { from: ("Build Server", "ci@harbor.example"), to: me, subject: "Nightly build 2026.12.04 passed", ago: 60 * 14, id: "ci1", text: "All 1,284 tests passed in 6m 12s.", flags: store::SEEN, ..Default::default() },
        M { folder: "Archive", from: sara, to: me, subject: "Offsite agenda", ago: 60 * 24 * 9, id: "off1", text: "Agenda for the offsite is in the shared folder.", flags: store::SEEN, extra_headers: AUTH_OK, ..Default::default() },
        M { folder: "Junk", from: ("Prize Desk", "win@prizes.example"), to: me, subject: "You have been selected!!!", ago: 60 * 7, id: "junk1", text: "Claim your free prize now.", flags: store::JUNK, ..Default::default() },
    ];
    let me2 = "Alex <alex@home.example>";
    let home_mail: Vec<M> = vec![
        M { from: ("Maya Rivera", "maya@family.example"), to: me2, subject: "Photos from the weekend", ago: 75, id: "fam1", text: "Here are the photos from the lake! The one with the boat is my favourite.\n\nMaya", flags: 0, attachments: &[("lake.png", "image/png"), ("boat.png", "image/png"), ("sunset.png", "image/png")], ..Default::default() },
        M { from: ("Rail Tickets", "tickets@rail.example"), to: me2, subject: "Your e-ticket: Lisbon → Porto, 14 Dec", ago: 60 * 6, id: "trip1", text: "Your seat: coach 4, seat 52. Departure 09:12 from Santa Apolónia.", flags: store::SEEN, attachments: &[("ticket.pdf", "application/pdf")], ..Default::default() },
        M { from: ("Hevi Karim", "hevi@friends.example"), to: me2, subject: "شەوی شەممە؟", ago: 60 * 2, id: "ku2", text: "سڵاو! شەوی شەممە دێیت بۆ نانی ئێوارە؟ دایکم دۆڵمە دروست دەکات 😊", flags: 0, ..Default::default() },
    ];
    for (a, list) in [(&work, work_mail), (&home, home_mail)] {
        for (i, m) in list.iter().enumerate() {
            let folder = store.folder_by_path(a.id, m.folder).ok_or("demo folder")?;
            let raw = build(m, now);
            let kws: Vec<String> = m.keywords.iter().map(|s| s.to_string()).collect();
            store.insert_message(&NewMessage { account_id: a.id, folder_id: folder.id, uid: i as i64 + 1, flags: m.flags, keywords: &kws, size: raw.len() as i64, internal_date: now - m.ago * 60, modseq: 0, raw: &raw, full: true })?;
        }
    }
    // A draft and a scheduled message.
    let mut d = crate::compose::new_draft(&work, 0);
    d.to = "Omar Haddad <omar.haddad@northwind.example>".into();
    d.subject = "Launch checklist".into();
    d.text = format!("Omar, a first cut of the checklist:\n\n- store listing\n- release notes\n- support macros\n{}", d.text);
    crate::sync::save_draft(&store, 0, &d)?;
    for (who, name) in [("sara.lind@northwind.example", "Sara Lind"), ("omar.haddad@northwind.example", "Omar Haddad"), ("zhyar.ahmad@northwind.example", "ژیار ئەحمەد"), ("layla.hassan@northwind.example", "ليلى حسن"), ("maya@family.example", "Maya Rivera")] {
        store.note_recipient(who, name);
        let c = crate::vcard::Contact { full_name: name.into(), emails: vec![who.into()], ..Default::default() };
        crate::contacts::save(&store, 0, &c)?;
    }
    store.allow_remote("alex.rivera@harbor.example", true);
    Ok(store)
}
